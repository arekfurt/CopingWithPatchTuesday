#!/usr/bin/env python3
"""Golden-count test: pins every figure the v4.1 gates produce against the
September 2026 document, revision 310.

This is the real safeguard for this project. The gates are a long list of
thresholds and metric conditions transcribed by hand from design decisions
made across several sessions; a mistranscribed floor or an inverted metric
produces a report that still looks plausible. A change here means either an
intended gate change (update the number, and the reason beside it, in a
commit that says why) or a mistake.

It is an internal tool. It is not shipped for a stranger to run against a
document they happen to have: it is for checking a new draft of the script
against a document whose every figure is already known.

HOW IT REPORTS, AND WHY
-----------------------
PASS means two things at once: every check ran, AND every check returned
exactly the expected value. A check that could not run is a FAILURE, not a
silent omission, and the exit status is non-zero.

Version 4.0 of this suite could not express that. Its sibling
`make_v4_fixtures.py` guarded two blocks with `if not os.path.exists(...):
continue`, so nine assertions that exercise the renderers against real
documents vanished whenever those documents were absent -- and the tally
still read "89 passed, 0 failed", which is indistinguishable from a run in
which they passed. That is how a safeguard stops being one without anybody
noticing. Every check below is therefore counted against EXPECTED_CHECKS,
and a count mismatch fails the run on its own.

THE DOCUMENT IS PINNED TOO, NOT JUST THE NUMBERS
------------------------------------------------
These figures change if the SCRIPT changes, which is the point. They also
change if the DOCUMENT changes, which is not. Microsoft revises these
documents continuously -- September 2026 has been observed at revision 254
(1170 entries), 310 (1228), 527 (1547) and 4152 (2776) -- so the revision
number and the file's SHA-256 are both pinned. A document that does not
match is reported as a changed document and exits 3, so it can never be
mistaken for a gate regression.

WHAT THIS DOCUMENT DOES NOT EXERCISE
------------------------------------
A green run here is NOT coverage of two of 4.1's changes:

  * The advisory-only funnel step. September 2026 contains zero ADV
    bulletins at every revision observed, so the step removes nothing and
    `main_body` is unaffected by it.
  * The widened virtualisation matcher (Hyper-V plus VMSwitch). September
    has no VMSwitch entry, so `vm_escape` is 3 under both 4.0 and 4.1.

Both are covered only by the synthetic fixtures in
`tests/make_v4_fixtures.py`. Do not read a passing golden test as evidence
about either.

Run:  python3 -I tests/test_golden.py [path/to/2026-Sep-rev310.xml]
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import parse_cvrf as p                                    # noqa: E402

# --------------------------------------------------------------------------
# The pinned document
# --------------------------------------------------------------------------
# Revision 310, current release date 2026-09-11T21:56:50. Chosen over the
# later revisions deliberately: it is the revision the original v4.0 pins
# were hand-verified against, and all 27 of those values reproduce from it
# exactly under 4.0, so this baseline is corroborated key by key rather than
# merely regenerated. Revision 4152 was rejected as the pin because its main
# body carries CVE-2026-70125, an Outlook entry Microsoft back-filled into
# September a month after release; pinning it would make this test partly a
# test of Microsoft's back-fill schedule.
DEFAULT_DOC = "/mnt/user-data/outputs/2026-Sep-rev310.xml"
PINNED_REVISION = "310"
PINNED_SHA256 = ("0488cd219b6ab97099ae2dc07c260ebcd79ab3cbb85c"
                 "87e8f9d26cd08215475c")

# For the record, and as the most compact evidence that the funnel does what
# it is for: across four observed revisions of this one document the entry
# count more than doubles while the main body moves by three.
#
#   revision   entries   MS-authored   main body   ADV bulletins
#        254      1170           975         893               0
#        310      1228           977         893               0
#        527      1547           980         894               0
#       4152      2776          1000         896               0
#
# 1581 of the 1606 entries added over that month are third-party
# pass-through; of the 25 Microsoft-authored additions, 18 are cloud entries
# requiring no customer action and 5 are Microsoft-authored Edge.

# --------------------------------------------------------------------------
# The pinned figures
# --------------------------------------------------------------------------
# 22 of these 27 are unchanged from the v4.0 pins, which were each verified
# against this document by hand when the gate was written. The 5 that moved
# in 4.1 carry the change that moved them. Nothing else in 4.1 touched this
# document: holding the document constant and running 4.0 against 4.1
# produces differences in exactly these five keys and no others, and the
# same five move on revisions 254 and 4152 as well.
GOLDEN = {
    "total_entries": 1228,
    "microsoft_authored": 977,
    "main_body": 893,
    "revision": "310",

    # special-note categories, narrow gates (initial report)
    # 4.1: 10 -> 13. The edge-exposure list gained RDP, DHCP Server,
    # Message Queuing, Reliable Multicast, RMCAST, Server Network driver
    # and Dynamics NAV, which widens both arms of the zero-click gate.
    "zero_click_narrow": 13,
    # 4.1.1: 5 -> 6. The identity term list carried the bare acronym "KDC",
    # which does not occur in Microsoft's "Windows Key Distribution Center"
    # tag, so CVE-2026-69712 -- Critical, 8.8, AV:N, a use-after-free RCE in
    # the KDC itself -- was absent from this selection at every September
    # revision. The term is now "Key Distribution". The old 5 recorded the
    # omission; 6 is the corrected count.
    "identity_narrow": 6,
    "vm_escape": 3,
    # 4.1: 18 -> 21. Downstream of zero_click_narrow.
    # 4.1.1: 21 -> 22. Downstream of identity_narrow.
    "initial_union_distinct": 22,

    # special-note categories, wide gates (Deep Dive report)
    # 4.1: 19 -> 28. Same edge-exposure additions as above.
    "zero_click_wide": 28,
    # 4.1.1: 11 -> 12. Same cause as identity_narrow.
    "identity_wide": 12,
    "signature": 3,
    "credential": 3,
    # 4.1.2: new Deep Dive category. September holds exactly one qualifying
    # entry, CVE-2026-65669 (SQL Server, 9.6, CWE-74) -- selected by the
    # text arm, not the CWE arm, which is the arm September happens to
    # exercise. The CWE arm is covered synthetically in make_v4_fixtures.
    "injection": 1,
    # 4.1: 38 -> 47. Downstream of zero_click_wide.
    # 4.1.1: 47 -> 48. Downstream of identity_wide.
    # 4.1.2: 48 -> 49. The new injection category contributes
    # CVE-2026-65669, which appears in no other full-report category, so the
    # distinct count rises by exactly one. The edge-exposure terms added in
    # 4.1.2 (".NET Framework", "ASP.NET") change nothing here: September's
    # zero-click counts are identical before and after, which is why no
    # other pin in this file moved.
    "full_union_distinct": 49,

    # pools and components
    "pool_a_entries": 270,
    "pool_a_components": 105,
    "pool_b_entries": 116,
    "pool_b_components": 54,
    "established_components": 17,
    "poola_top_rows": 6,
    # 4.1: 7 -> 9. GATES["attention_floor_auth_critical"] = 8.5 admits
    # entries at 8.5 or above where PR:L and Microsoft rates the entry
    # Critical, instead of the flat 9.0 floor.
    "attention": 9,

    # the authentication split
    "auth_total": 402,
    "no_auth": 218,
    "no_auth_common": 31,
    "no_auth_memcon": 187,
    "auth": 184,
    "auth_common": 49,
    "auth_memcon": 135,
}

# Entries whose own text or scoring contradicts their published fields, among
# the initial report's special-note union. Pinned by identifier because the
# asterisk convention is easy to break in either direction. Unchanged in 4.1:
# the two contradiction checks 4.1 added are counted but deliberately do not
# raise an asterisk.
GOLDEN_ASTERISKED = {"CVE-2026-47297", "CVE-2026-69525"}

# 28 pinned counts, each its own check, plus 7 structural properties.
# Asserted, so a check deleted or short-circuited in a future edit cannot
# pass unnoticed. Update this deliberately, never to make a run go green.
EXPECTED_CHECKS = len(GOLDEN) + 7


# --------------------------------------------------------------------------
# Document identity
# --------------------------------------------------------------------------
def check_document(path):
    """Returns a list of problems. Empty means this is the pinned document.

    Checked before any figure is computed, so that a changed document is
    never reported as a changed gate.
    """
    problems = []
    if not os.path.exists(path):
        return ["document not found: %s" % path]
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    got = h.hexdigest()
    if got != PINNED_SHA256:
        problems.append("SHA-256 does not match the pinned document\n"
                        "    pinned: %s\n    actual: %s"
                        % (PINNED_SHA256, got))
    return problems


# --------------------------------------------------------------------------
# Measurement
# --------------------------------------------------------------------------
def measure(path):
    out = p.run(path, "2026-Sep")
    recs = out["records"]
    body = p.report_body(recs)
    s = p.auth_split(body)
    narrow = p._special_groups(body, full=False)
    wide = p._special_groups(body, full=True)
    nu = {r["cve"] for g in narrow.values() for r in g}
    fu = {r["cve"] for g in wide.values() for r in g}
    pa = p.pool_a(body)
    pb = p.pool_b(body)
    return out, body, narrow, wide, nu, fu, {
        "total_entries": out["counts"]["total_entries"],
        "microsoft_authored": out["counts"]["microsoft_authored"],
        "main_body": out["counts"]["main_body"],
        "revision": out["document"]["revision"],
        "zero_click_narrow": len(narrow["zero_click"]),
        "identity_narrow": len(narrow["identity"]),
        "vm_escape": len(narrow["vm_escape"]),
        "initial_union_distinct": len(nu),
        "zero_click_wide": len(wide["zero_click"]),
        "identity_wide": len(wide["identity"]),
        "signature": len(wide.get("signature", [])),
        "credential": len(wide.get("credential", [])),
        "injection": len(wide.get("injection", [])),
        "full_union_distinct": len(fu),
        "pool_a_entries": len(pa),
        "pool_a_components": len({r["component"] for r in pa}),
        "pool_b_entries": len(pb),
        "pool_b_components": len({r["component"] for r in pb}),
        "established_components": len(p.established_interest(body)),
        "poola_top_rows": len(p.poola_top(body)),
        "attention": len(p.attention_rows(body)),
        "auth_total": s["total"],
        "no_auth": s["no_auth"]["total"],
        "no_auth_common": s["no_auth"]["more_commonly_exploited"]["total"],
        "no_auth_memcon": s["no_auth"]["memory_concurrency"]["total"],
        "auth": s["auth"]["total"],
        "auth_common": s["auth"]["more_commonly_exploited"]["total"],
        "auth_memcon": s["auth"]["memory_concurrency"]["total"],
    }


def main(path):
    # ---- the document, before anything else -----------------------------
    doc_problems = check_document(path)
    if doc_problems:
        print("DOCUMENT MISMATCH -- the gates were not tested.\n")
        for prob in doc_problems:
            print("  %s" % prob)
        print("\nThis is a statement about the input, not about the script.")
        print("September 2026 has been observed at revisions 254, 310, 527")
        print("and 4152, with entry counts from 1170 to 2776. Supply")
        print("revision %s, or re-pin deliberately." % PINNED_REVISION)
        return 3

    # ---- measurement ----------------------------------------------------
    # An exception here is a failure of the run, not a reason to report
    # nothing: a script that cannot parse the pinned document has already
    # failed the only question this file asks.
    try:
        out, body, narrow, wide, nu, fu, got = measure(path)
    except Exception as exc:                              # noqa: BLE001
        print("MEASUREMENT FAILED -- the script could not process the "
              "pinned document.\n")
        print("  %s: %s" % (type(exc).__name__, exc))
        return 1

    results = []     # (name, ok, detail)

    def record(name, ok, detail=""):
        results.append((name, bool(ok), detail))

    # ---- the pinned counts ----------------------------------------------
    for key in sorted(GOLDEN):
        exp = GOLDEN[key]
        act = got.get(key, "<not measured>")
        record("count %s" % key, exp == act,
               "want %r, got %r" % (exp, act))

    # ---- the structural properties, which matter more than any count ----
    properties = (
        ("narrow zero-click is a subset of wide",
         lambda: {r["cve"] for r in narrow["zero_click"]}
         <= {r["cve"] for r in wide["zero_click"]}),
        ("narrow identity is a subset of wide",
         lambda: {r["cve"] for r in narrow["identity"]}
         <= {r["cve"] for r in wide["identity"]}),
        ("initial report's union is a subset of the Deep Dive's",
         lambda: nu <= fu),
        ("the funnel accounts for every entry",
         lambda: out["report"]["funnel"]["reconciliation"]["difference"] == 0),
        ("pool B entries are a subset of pool A entries",
         lambda: {r["cve"] for r in p.pool_b(body)}
         <= {r["cve"] for r in p.pool_a(body)}),
        ("asterisks within the initial union are as pinned",
         lambda: {r["cve"] for g in narrow.values() for r in g
                  if p.asterisked(r)} == GOLDEN_ASTERISKED),
        ("every document renders without error",
         lambda: all(isinstance(fn(out), list) for fn in
                     (p.render_initial, p.render_full,
                      lambda o: p.render_methodology()))),
    )
    for name, fn in properties:
        # A property that raises is a failure. It is never skipped, and the
        # exception text is carried through so the run explains itself.
        try:
            record("property: %s" % name, fn())
        except Exception as exc:                          # noqa: BLE001
            record("property: %s" % name, False,
                   "raised %s: %s" % (type(exc).__name__, exc))

    # ---- report ---------------------------------------------------------
    for name, ok, detail in results:
        print("%-58s %s" % (name, "ok" if ok else "FAIL"))

    fails = [(n, d) for n, ok, d in results if not ok]
    ran = len(results)
    complete = ran == EXPECTED_CHECKS

    print()
    print("checks run: %d of %d expected" % (ran, EXPECTED_CHECKS))

    if not complete:
        print()
        print("GOLDEN TEST FAILED: the run was incomplete.")
        print("  %d checks ran, %d expected. A check was added, removed or"
              % (ran, EXPECTED_CHECKS))
        print("  short-circuited without EXPECTED_CHECKS being updated.")
        print("  An incomplete run is a failure whatever the checks said.")

    if fails:
        print()
        print("GOLDEN TEST FAILED: %d of %d checks did not return the "
              "expected value." % (len(fails), ran))
        for name, detail in fails:
            print("  - %s%s" % (name, ": " + detail if detail else ""))
        print()
        print("Each of these is either an intended gate change -- update the")
        print("pinned value and the reason beside it -- or a mistake.")

    if fails or not complete:
        return 1

    print()
    print("GOLDEN TEST PASSED: all %d checks ran and all returned the "
          "expected value." % ran)
    print("  document: revision %s, sha256 %s..."
          % (PINNED_REVISION, PINNED_SHA256[:16]))
    print("  not exercised by this document: the advisory-only funnel step,")
    print("  and the VMSwitch half of the virtualisation matcher.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.stderr.write(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1] if len(sys.argv) == 2 else DEFAULT_DOC))
