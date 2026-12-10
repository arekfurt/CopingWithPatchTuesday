#!/usr/bin/env python3
"""
Synthetic fixtures for the gates introduced or corrected in v4.0.

The September golden counts (tests/test_golden.py) prove the gates produce
the right numbers on one real document. They cannot prove *why*: a gate with
an inverted condition can still land on the right count by luck, and a
condition that never fires in September is untested by it entirely. These
fixtures exercise each v4.0 condition one at a time, including the ones that
September happens not to trigger.

    python3 -I tests/make_v4_fixtures.py
"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import parse_cvrf as P                                     # noqa: E402
from make_fixtures import product, vuln, build             # noqa: E402

PRODS = [product("1", "Windows 11 Version 24H2 for x64-based Systems")]
RESULTS = []

MEMCWE = ("CWE-122", "Heap-based Buffer Overflow")
LOGICWE = ("CWE-287", "Improper Authentication")
V = "CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:U/C:%s/I:%s/A:N"


def ok(name, condition, detail=""):
    RESULTS.append(("PASS  " + name) if condition
                   else ("FAIL  %s%s" % (name, ": " + detail if detail else "")))


SKIPPED = []


def skipped(count, reason):
    """Record checks that could not run, so the tally says so out loud.

    Some checks below need a real MSRC document, which is not shipped with
    this package -- the files are tens of megabytes, so an ordinary run
    performs fewer checks than this file holds. No figure is written down
    anywhere: the tally computes the total and names every skipped group,
    because a suite that prints only the number it ran invites a reader to
    conclude the documented total is wrong. Three did.
    """
    SKIPPED.append((count, reason))


def one(title, score, av="N", ac="L", pr="N", ui="N", c="H", i="H",
        cwe=MEMCWE, impacts=("Remote Code Execution",), severity="Critical",
        faqs=(), car="Yes"):
    """A single-entry document, parsed, returning (out, body, record)."""
    path = build(PRODS, [vuln("CVE-2099-9001", title=title, cwe=cwe,
                              impacts=impacts, severity=severity, faqs=faqs,
                              car=car,
                              scoresets=((str(score),
                                          V % (av, ac, pr, ui, c, i)),))])
    out = P.run(path)
    body = P.report_body(out["records"])
    return out, body, (body[0] if body else None)


def zc(**kw):
    out, body, _ = one(**kw)
    return len(P.zero_click_entry(body))


def zc_wide(**kw):
    out, body, _ = one(**kw)
    return len(P.zero_click_entry_wide(body))


# --- Zero-click initial entry, narrow gate --------------------------------
# "Windows DNS" is on EDGE_EXPOSURE, so each of these differs from a
# qualifying entry in exactly one condition.
BASE = dict(title="Windows DNS Test", score=9.8)

ok("zero-click: a fully qualifying entry is selected", zc(**BASE) == 1)
ok("zero-click: score below the floor is excluded",
   zc(**dict(BASE, score=8.0)) == 0)
ok("zero-click: score exactly at the floor is included",
   zc(**dict(BASE, score=8.1)) == 1)
ok("zero-click: low confidentiality impact is excluded",
   zc(**dict(BASE, c="L")) == 0)
ok("zero-click: low integrity impact is excluded",
   zc(**dict(BASE, i="L")) == 0)
ok("zero-click: privileges required is excluded",
   zc(**dict(BASE, pr="L")) == 0)
ok("zero-click: user interaction required is excluded",
   zc(**dict(BASE, ui="R")) == 0)
ok("zero-click: adjacent attack vector is excluded",
   zc(**dict(BASE, av="A")) == 0)
ok("zero-click: a component not on the edge list is excluded",
   zc(**dict(BASE, title="Windows NTFS Test")) == 0)

# The exclusion is a conjunction: memory-safety type AND high complexity.
# Neither alone excludes anything, which is the condition most likely to be
# mistranscribed as an OR.
ok("zero-click: memory-safety type with low complexity is kept",
   zc(**dict(BASE, cwe=MEMCWE, ac="L")) == 1)
ok("zero-click: high complexity on a logic type is kept",
   zc(**dict(BASE, cwe=LOGICWE, ac="H")) == 1)
ok("zero-click: memory-safety type AND high complexity is excluded",
   zc(**dict(BASE, cwe=MEMCWE, ac="H")) == 0)

# The credential arm is exempt from the integrity requirement and the floor:
# a disclosure-only flaw has no integrity impact and cannot reach 8.1 under
# these vector conditions, so without the exemption the arm is dead.
CRED_FAQ = ("What type of information could be disclosed by this "
            "vulnerability? An attacker could obtain user credentials "
            "and NTLM hashes.")
ok("zero-click: credential disclosure qualifies below the floor and with "
   "no integrity impact",
   zc(**dict(BASE, score=5.9, i="N", severity="Important",
             impacts=("Information Disclosure",), faqs=(CRED_FAQ,))) == 1)
ok("zero-click: ordinary information disclosure does not qualify",
   zc(**dict(BASE, score=5.9, i="N", severity="Important",
             impacts=("Information Disclosure",),
             faqs=("What type of information could be disclosed by this "
                   "vulnerability? Heap memory contents.",))) == 0)

# --- Zero-click initial entry, wide gate (the full report) ----------------
ok("zero-click wide: keeps what the narrow gate drops for score",
   zc_wide(**dict(BASE, score=5.0, severity="Important")) == 1)
ok("zero-click wide: keeps memory-safety type at high complexity",
   zc_wide(**dict(BASE, cwe=MEMCWE, ac="H")) == 1)
ok("zero-click wide: keeps low integrity impact",
   zc_wide(**dict(BASE, i="L")) == 1)
ok("zero-click wide: still requires no privileges",
   zc_wide(**dict(BASE, pr="L")) == 0)
ok("zero-click wide: still requires the component to be on the edge list",
   zc_wide(**dict(BASE, title="Windows NTFS Test")) == 0)

# --- Core identity infrastructure ----------------------------------------
IBASE = dict(title="Windows Kerberos Test", score=8.8)


def ident(**kw):
    out, body, _ = one(**kw)
    return len(P.identity_network(body))


def ident_wide(**kw):
    out, body, _ = one(**kw)
    return len(P.identity_network_wide(body))


ok("identity: a fully qualifying entry is selected", ident(**IBASE) == 1)
ok("identity: score below the floor is excluded",
   ident(**dict(IBASE, score=7.5, severity="Important")) == 0)
ok("identity: score exactly at the floor is included",
   ident(**dict(IBASE, score=8.0)) == 1)
ok("identity: user interaction required is excluded",
   ident(**dict(IBASE, ui="R")) == 0)
ok("identity: high privileges is excluded",
   ident(**dict(IBASE, pr="H")) == 0)
ok("identity: low privileges is included",
   ident(**dict(IBASE, pr="L")) == 1)
ok("identity: adjacent attack vector is excluded",
   ident(**dict(IBASE, av="A")) == 0)
ok("identity: a component not on the identity list is excluded",
   ident(**dict(IBASE, title="Windows NTFS Test")) == 0)
ok("identity: no severity restriction is applied",
   ident(**dict(IBASE, severity="Important")) == 1)
ok("identity wide: keeps the adjacent vector the narrow gate drops",
   ident_wide(**dict(IBASE, av="A")) == 1)
ok("identity wide: keeps a low score",
   ident_wide(**dict(IBASE, score=4.3, severity="Important")) == 1)
ok("identity wide: keeps user interaction required",
   ident_wide(**dict(IBASE, ui="R")) == 1)

# --- The two curated lists after the v4.0 correction ---------------------
# "Certificate Services" was removed from EDGE_EXPOSURE so that internal PKI
# reaches the identity section alone. The perimeter identity components stay
# on both lists deliberately.
ok("AD CS is no longer on the edge-exposure list",
   not P.edge_exposed("Active Directory Certificate Services"))
ok("AD CS is still on the identity list",
   P.identity_component("Active Directory Certificate Services"))
# These six are identity-adjacent services that deliberately stay on the
# edge list: Microsoft's component tag does not distinguish an
# Internet-facing proxy role from an internal server, so assuming
# internal-only would be wrong much of the time.
for term in ("Active Directory Federation Services", "Web Application Proxy",
             "Windows KDC Proxy Service (KPSSVC)", "Network Policy Server",
             "Microsoft Entra Connect",
             "Windows Online Certificate Status Protocol (OCSP)"):
    ok("perimeter identity service stays on the edge list: %s" % term,
       P.edge_exposed(term))

# Three of those six are NOT on the identity list, so a flaw in them reaches
# the zero-click section but never the identity section. Pinned as the
# current state, not endorsed as correct: whether RADIUS, the AD FS reverse
# proxy and revocation checking count as core identity infrastructure is the
# author's call, and changing it changes the identity selection's output.
ON_IDENTITY = {t: P.identity_component(t) for t in
               ("Active Directory Federation Services",
                "Web Application Proxy", "Windows KDC Proxy Service (KPSSVC)",
                "Network Policy Server", "Microsoft Entra Connect",
                "Windows Online Certificate Status Protocol (OCSP)")}
ok("identity-list membership of the perimeter six is as recorded",
   ON_IDENTITY == {"Active Directory Federation Services": True,
                   "Web Application Proxy": False,
                   "Windows KDC Proxy Service (KPSSVC)": True,
                   "Network Policy Server": False,
                   "Microsoft Entra Connect": True,
                   "Windows Online Certificate Status Protocol (OCSP)": False},
   repr(ON_IDENTITY))
# The Key Distribution Center itself, which the perimeter six above do not
# cover. Until 4.1.1 the list carried the bare acronym "KDC", absent from
# Microsoft's tag, so CVE-2026-69712 -- Critical, 8.8, AV:N use-after-free
# RCE in the KDC -- never reached the identity selection. The first attempt
# at a fix used "Key Distribution Cent", which the boundary-anchored matcher
# matches nowhere at all, and the whole suite stayed green because nothing
# here tested the tag the fix existed for. Both spellings are checked
# because the term is deliberately short enough to take either.
ok("identity list matches the Key Distribution Center, both spellings",
   P.identity_component("Windows Key Distribution Center")
   and P.identity_component("Windows Key Distribution Centre"),
   "Center=%r Centre=%r" % (P.identity_component("Windows Key Distribution Center"),
                            P.identity_component("Windows Key Distribution Centre")))
ok("that term does not reach past its own words",
   not P.identity_component("Windows Distribution Key Service")
   and not P.identity_component("Content Key Distributor"),
   "a short term must not become a wildcard")
ok("term matching is boundary-safe: Entra does not match concentrator",
   not P.identity_component("Widget Concentrator"))

# --- Certificate, key and signature validation screen -------------------
# CurveBall, CVE-2020-0601, carried no negating qualifier anywhere near
# "validates". A screen requiring one misses the canonical case of its own
# category, so the screen must fire on this sentence.
CURVEBALL = ("A spoofing vulnerability exists in the way Windows CryptoAPI "
             "(Crypt32.dll) validates Elliptic Curve Cryptography (ECC) "
             "certificates.")


def sig_groups(text):
    path = build(PRODS, [vuln("CVE-2099-9002", title="Windows CryptoAPI Test",
                              cwe=LOGICWE, impacts=("Spoofing",),
                              faqs=(text,))])
    body = P.report_body(P.run(path)["records"])
    hits = P.signature_screen(body)
    return hits[0][1] if hits else []


ok("signature screen: fires on CurveBall's wording, with no negating word",
   "signature and integrity validation" in sig_groups(CURVEBALL))
ok("signature screen: fires on certificate forgery",
   "certificate spoofing or forgery" in
   sig_groups("An attacker could forge a certificate chain."))
ok("signature screen: fires on key material disclosure",
   "key material disclosure" in
   sig_groups("An attacker could extract the private key from the store."))
ok("signature screen: does not fire on unrelated validation text",
   sig_groups("The server validates the length of the incoming buffer.")
   == [])
ok("signature screen: does not pair terms beyond the window",
   sig_groups("An attacker could spoof the display name. " + "x " * 120
              + "A certificate is issued at install time.") == [])

# --- The asterisk convention --------------------------------------------
ok("asterisk: fires on a contradiction flag",
   P.asterisked({"flags": ["severity_vs_score_divergence"]}))
ok("asterisk: does not fire on a missing acknowledgement",
   not P.asterisked({"flags": ["no_acknowledgment"]}))
ok("asterisk: does not fire on a missing FAQ",
   not P.asterisked({"flags": ["no_faq", "no_description"]}))
ok("asterisk: every contradiction flag is a flag the script emits",
   P.CONTRADICTION_FLAGS <= P.ALL_FLAGS,
   "orphans: %s" % sorted(P.CONTRADICTION_FLAGS - P.ALL_FLAGS))

# --- Pool B's information-disclosure rule -------------------------------
PB = dict(title="Windows DNS Test", score=8.8, severity="Important")


def in_pool_b(**kw):
    out, body, _ = one(**kw)
    return len(P.pool_b(body))


ok("pool B: an ordinary entry qualifies", in_pool_b(**PB) == 1)
# The author removed pool B's information-disclosure exclusion on
# 2026-10-14. These two now pin its ABSENCE: a disclosure-only entry that
# clears the floor is kept whether or not credentials leak. The exclusion
# had no effect on the October 2026 release and could only fire on a
# scope-changed disclosure flaw, which the author judged worth surfacing
# rather than filtering away.
ok("pool B: information disclosure alone is kept",
   in_pool_b(**dict(PB, impacts=("Information Disclosure",), i="N",
                    faqs=("What type of information could be disclosed by "
                          "this vulnerability? Heap memory.",))) == 1)
ok("pool B: information disclosure with a credential leak is kept",
   in_pool_b(**dict(PB, impacts=("Information Disclosure",), i="N",
                    faqs=(CRED_FAQ,))) == 1)
ok("pool B: user interaction required is excluded",
   in_pool_b(**dict(PB, ui="R")) == 0)
ok("pool B: below the floor is excluded",
   in_pool_b(**dict(PB, score=8.0)) == 0)
ok("pool A: has no reachability or interaction condition",
   (lambda r: len(P.pool_a(r)))(
       one(**dict(PB, av="L", ui="R", pr="H", score=8.0))[1]) == 1)

# --- Input hardening ----------------------------------------------------
fd, bomb = tempfile.mkstemp(suffix=".xml")
os.close(fd)
with open(bomb, "w") as fh:
    fh.write('<?xml version="1.0"?>\n'
             '<!DOCTYPE lolz [<!ENTITY lol "lol">'
             '<!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>\n'
             '<cvrfdoc>&lol2;</cvrfdoc>\n')
refused = False
try:
    P.read_xml(bomb)
except P.InputRefused:
    refused = True
ok("input hardening: a DOCTYPE/ENTITY document is refused", refused)

real = "/mnt/user-data/uploads/2026-Sep__1_.xml"
if os.path.exists(real):
    accepted = False
    try:
        P.read_xml(real)
        accepted = True
    except P.InputRefused:
        pass
    ok("input hardening: the real September document is accepted", accepted)
else:
    skipped(1, "input hardening against a real document -- %s not present"
               % real)

# --- Report layering ----------------------------------------------------
# The property the whole two-report design rests on.
out, body, _ = one(**BASE)
narrow = P._special_groups(body, full=False)
wide = P._special_groups(body, full=True)
ok("layering: the initial report's union is a subset of the full report's",
   {r["cve"] for g in narrow.values() for r in g}
   <= {r["cve"] for g in wide.values() for r in g})
ok("layering: the full report adds the signature category",
   "signature" in wide and "signature" not in narrow)

# =========================================================================
# Regressions from the two external reviews of v4.0. Each of these was
# reproduced by execution before it was fixed.
# =========================================================================

# --- The exploited special-note section could never fire -----------------
# _special_groups ran over the main body, which excludes exploited and
# disclosed entries by construction, so the first part of that section
# printed None in every month that has ever existed. Reproduced against
# March 2021, where it demoted ProxyLogon to "other".
def _exploited_doc(cve="CVE-2099-9100", **kw):
    kw.setdefault("title", "Windows DNS Test")
    path = build(PRODS, [vuln(cve,
                              exploit="Publicly Disclosed:No;Exploited:Yes",
                              **kw)])
    return P.run(path)


_ex = _exploited_doc(scoresets=((("9.8"), V % ("N", "L", "N", "N", "H", "H")),))
_ed = P.exploited_disclosed_rows(_ex["records"])
ok("exploited entries are their own category, not in the body",
   len(_ed) == 1 and not P.report_body(_ex["records"]))
_eg = P._special_groups(_ed, full=False)
ok("an exploited zero-click entry IS found by the special-note test",
   len(_eg["zero_click"]) == 1,
   "groups: %s" % {k: len(v) for k, v in _eg.items()})
_rendered = "\n".join(P.render_initial(_ex))
# The verdict moved onto a line of its own in 4.1, so these two pin the
# lead-in followed by a blank line and "None" rather than a parenthetical
# with "**None**" appended. The lead-in wording also changed: the VM-escape
# gate is Hyper-V plus a scored scope change, which Microsoft also assigns
# to guest-to-guest and nested-guest crossings, so the former "guest to
# host" promised a direction the selection never checked.
_NONE_VERDICT = "already exploited or disclosed:\n\nNone\n"
ok("the exploited special-note section does not print None when a "
   "qualifying entry exists",
   _NONE_VERDICT not in _rendered)
ok("the exploited special-note section names which test was met",
   "- Zero-Click Initial Entry: CVE-2099-9100" in _rendered)

_ex2 = _exploited_doc("CVE-2099-9120", title="Windows NTFS Test",
                      severity="Important",
                      scoresets=(("7.8", V % ("L", "L", "L", "N", "H", "H")),))
_rendered2 = "\n".join(P.render_initial(_ex2))
ok("it DOES print None when no exploited entry qualifies",
   _NONE_VERDICT in _rendered2)

# --- A score with no vector was discarded, including from the headline ---
_nv = build(PRODS, [vuln("CVE-2099-9101",
                         scoresets=(("9.8", None),))])
_nvout = P.run(_nv)
ok("a BaseScore with no Vector is kept",
   _nvout["records"][0]["base_score"] == 9.8)
ok("a BaseScore with no Vector still lands in missing_cvss",
   _nvout["records"][0]["category"] == "missing_cvss")
# Until 4.1 this read the at-a-glance "Highest CVSS base score" bullet,
# which the author removed from the report. The defect it guards against is
# a scoreset with no vector being dropped from the report's own figures, so
# it now checks the population the score table is built from instead.
ok("that score reaches the report's scored population",
   ("9.8 - 9.9", 1) in P.score_bins(
       [r for r in _nvout["records"] if r["category"] != "passthrough"]))
ok("it raises no_cvss_vector, not no_cvss_scoreset",
   "no_cvss_vector" in _nvout["records"][0]["flags"]
   and "no_cvss_scoreset" not in _nvout["records"][0]["flags"])

# --- --expect was not enforced without a parseable InitialReleaseDate ----
def _no_ird(replacement):
    path = build(PRODS, [vuln("CVE-2099-9102")])
    txt = open(path).read().replace(
        "<cvrf:InitialReleaseDate>2099-01-13T07:00:00"
        "</cvrf:InitialReleaseDate>", replacement)
    out_path = path + ".mod.xml"
    with open(out_path, "w") as fh:
        fh.write(txt)
    return out_path


ok("--expect is enforced when InitialReleaseDate is absent",
   P.run(_no_ird(""), "2099-Jun")["verify"]["ok"] is False)
ok("--expect is enforced when InitialReleaseDate will not parse",
   P.run(_no_ird("<cvrf:InitialReleaseDate>not-a-date"
                 "</cvrf:InitialReleaseDate>"), "2099-Jun")
   ["verify"]["ok"] is False)
ok("--expect still passes for the right month",
   P.run(build(PRODS, [vuln("CVE-2099-9103")]), "2099-Jan")["verify"]["ok"])

# --- A record with no component tag crashed the whole full report --------
_untagged = build(PRODS, [
    vuln("CVE-2099-9104", title="Windows DNS Test"),
    vuln("CVE-2099-9105", title="")])
_uout = P.run(_untagged)
try:
    _ulines = "\n".join(P.render_full(_uout))
    ok("the full report renders with an untagged record", True)
    # The component column specifically. "| None |" also occurs legitimately
    # as the CVSS Privileges Required value, so check the cell this code
    # writes rather than the whole document.
    _comp_cells = [ln.split("|")[1].strip()
                   for ln in _ulines.split("\n")
                   if ln.startswith("| CVE-") or
                   (ln.startswith("| ") and "| CVE-2099-9105" in ln)]
    ok("an untagged record is not rendered as the literal 'None'",
       "None" not in _comp_cells
       and "[component not stated]" in _ulines, repr(_comp_cells))
except TypeError as exc:
    ok("the full report renders with an untagged record", False, str(exc))
    ok("an untagged record is not rendered as the literal 'None'", False)

# --- An unexpected CVSS metric letter killed every mode, --verify too ----
_oddpath = build(PRODS, [vuln("CVE-2099-9106",
                              scoresets=(("9.8",
                                          "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/"
                                          "S:U/C:H/I:H/A:H"),))])
try:
    _oo = P.run(_oddpath)
    ok("an unexpected attack-vector letter does not raise in run()", True)
    ok("it renders rather than crashing",
       isinstance(P.render_full(_oo), list))
except KeyError as exc:
    ok("an unexpected attack-vector letter does not raise in run()",
       False, "KeyError %s" % exc)
    ok("it renders rather than crashing", False)

# --- The watchlist matched inside longer words ---------------------------
ok("watchlist: Concentrator is not identity infrastructure",
   P.watchlist_area("Concentrator") is None)
ok("watchlist: UDFS is not matched by the DFS term",
   P.watchlist_area("Windows Universal Disk Format File System Driver "
                    "(UDFS)") is None)
ok("watchlist: a real term still matches",
   P.watchlist_area("Windows DNS") == "Core network services")

# --- A DOCTYPE pushed past a fixed window slipped through ---------------
import tempfile as _tf
_fd, _late = _tf.mkstemp(suffix=".xml")
os.close(_fd)
with open(_late, "w") as fh:
    fh.write('<?xml version="1.0"?>\n<!--' + "x" * 80000 + '-->\n'
             '<!DOCTYPE cvrfdoc [<!ENTITY boom "BOOM">]>\n'
             '<cvrfdoc>&boom;</cvrfdoc>\n')
_refused = False
try:
    P.read_xml(_late)
except P.InputRefused:
    _refused = True
ok("a DOCTYPE beyond the first 64KB is still refused", _refused)

# --- Markdown cells were not escaped ------------------------------------
_t = P._md_table(["A", "B"], [["x | y", "p\\q"], ["only one cell"]])
_rows = [r for r in _t.split("\n")[2:]]
def _unescaped_pipes(row):
    """Count the pipes that actually delimit cells: a backslash-escaped pipe
    is content, not a delimiter."""
    return len(re.findall(r"(?<!\\)\|", row))


ok("a pipe in a cell does not add a column",
   all(_unescaped_pipes(r) == 3 for r in _rows), _t)
ok("a short row is padded to the header width",
   _rows[-1].endswith("| -- |"), _rows[-1])

# --- The DoS sentence asserted "none rated Critical" unconditionally ----
_dos = build(PRODS, [vuln("CVE-2099-9107", impacts=("Denial of Service",),
                          severity="Critical"),
                     vuln("CVE-2099-9108", title="Windows DNS Test")])
_dosout = P.run(_dos)
_dostxt = "\n".join(P.render_full(_dosout))
ok("a Critical denial-of-service entry is not described as absent",
   "none rated Critical" not in _dostxt, _dostxt.split("sole")[1][:160])
ok("the denial-of-service sentence pluralises",
   "1 entries met" not in _dostxt)

# --- De-duplication by CVE id alone dropped a distinct record -----------
_dup = build(PRODS, [
    vuln("CVE-2099-9109", title="Windows DNS Test"),
    vuln("CVE-2099-9109", title="Microsoft Exchange Server Test",
         scoresets=(("9.7", V % ("N", "L", "N", "N", "H", "H")),))])
_dupout = P.run(_dup)
_dupbody = P.report_body(_dupout["records"])
ok("two distinct records under one CVE id are both kept by the union",
   len(P.zero_click_entry(_dupbody)) == 2,
   "got %d" % len(P.zero_click_entry(_dupbody)))
ok("the duplicate identifier is still flagged",
   any("duplicate_cve_id" in r["flags"] for r in _dupout["records"]))

# --- preview-pane and VM escape silently required Critical/Important ----
_mod = build(PRODS, [
    vuln("CVE-2099-9110", title="Microsoft Office Outlook Test",
         severity="Moderate", cwe=LOGICWE,
         faqs=("Is the Preview Pane an attack vector for this "
               "vulnerability? Yes",)),
    vuln("CVE-2099-9111", title="Windows Hyper-V Test", severity="Moderate",
         scoresets=(("9.0", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),))])
_modbody = P.report_body(P.run(_mod)["records"])
ok("a Moderate preview-pane RCE reaches the zero-click union",
   len(P.zero_click_entry(_modbody)) == 1)
ok("a Moderate Hyper-V scope change reaches VM escape",
   len(P.vm_escape(_modbody)) == 1)

# --- Empty tables were emitted as a header with no rows -----------------
_empty = build(PRODS, [])
_emptyout = P.run(_empty)
_emptytxt = "\n".join(P.render_full(_emptyout))
_elines = _emptytxt.split("\n")
_headerless = [i for i in range(len(_elines) - 1)
               if _elines[i].startswith("|---")
               and not _elines[i + 1].startswith("|")]
ok("no table is emitted as a header with no rows", not _headerless,
   "at lines %s" % _headerless)
ok("the asterisk footnote is not printed when nothing is asterisked",
   P.ASTERISK_NOTE not in _emptytxt)

# --- Every mode renders on both real documents --------------------------
_MODES = (("initial", P.render_initial),
          ("full", P.render_full),
          ("methodology", lambda _: P.render_methodology()),
          ("triage", P.analyst_dump))
for _name in ("2026-Sep__1_.xml", "2021-Mar.xml"):
    _p = "/mnt/user-data/uploads/" + _name
    if not os.path.exists(_p):
        skipped(len(_MODES), "every mode rendering against %s -- not present "
                             "at /mnt/user-data/uploads/" % _name)
        continue
    _o = P.run(_p)
    for _label, _fn in _MODES:
        try:
            _lines = _fn(_o)
            ok("%s renders %s" % (_name, _label),
               isinstance(_lines, list) and len(_lines) > 5)
        except Exception as exc:                        # noqa: BLE001
            ok("%s renders %s" % (_name, _label), False,
               "%s: %s" % (type(exc).__name__, exc))


# --- Curated-list terms that can never match -----------------------------
# 4.1.1. The matcher is boundary-anchored, which means a term truncated
# mid-word matches nothing at all and says nothing about it: the selection
# simply comes back one entry short, with no flag and no failing test. That
# is how "KDC" hid a Critical KDC RCE for three releases, and how the first
# attempt at fixing it -- "Key Distribution Cent" -- passed this whole suite
# while matching nowhere. A term is an assertion that something exists; a
# term that cannot match anything is a silent lie.
#
# Two checks. The first is unconditional and catches a term that cannot even
# match itself: an empty string, stray whitespace, or a regex metacharacter
# the matcher does not expect. The second needs a real document and reports
# terms that matched no component tag in it -- those are not necessarily
# wrong, since Microsoft may simply not have shipped that component this
# month, but a term that matches nothing across several months is more
# likely a typo than evidence the component is safe.
_LISTS = (("IDENTITY_COMPONENTS", P.IDENTITY_COMPONENTS, P.identity_component),
          ("EDGE_EXPOSURE", P.EDGE_EXPOSURE, P.edge_exposed),
          ("WATCHLIST", P.WATCHLIST, None))
_self_fail = []
for _lname, _terms, _fn in _LISTS:
    for _t in _terms:
        if not _t or _t != _t.strip():
            _self_fail.append("%s: %r is empty or carries stray space"
                              % (_lname, _t))
            continue
        if _fn is not None and not _fn(_t):
            _self_fail.append("%s: %r does not match itself" % (_lname, _t))
ok("every curated term matches the term itself", not _self_fail,
   "; ".join(_self_fail))

_dead_doc = "/mnt/user-data/uploads/2026-Sep__1_.xml"
if os.path.exists(_dead_doc):
    _tags = {r["component"] for r in P.run(_dead_doc)["records"] if r["component"]}
    _dead = {}
    for _lname, _terms, _fn in _LISTS:
        if _fn is None:
            continue
        _dead[_lname] = sorted(t for t in _terms
                               if not any(_fn(tag) and t.lower() in tag.lower()
                                          for tag in _tags))
    # Recorded, not asserted empty: a term may legitimately match nothing in
    # one month. The value is in seeing the list change.
    ok("dead-term census against a real document ran",
       isinstance(_dead, dict) and _dead != {},
       repr(_dead))
    print("    dead terms this document: %s"
          % {k: len(v) for k, v in _dead.items()})
else:
    skipped(1, "dead-term census against a real document -- %s not present"
               % _dead_doc)

# ---------------------------------------------------------------------------
# 4.1.2: the two new edge terms, the code-injection category, and the
# Special Alert gate.
#
# The edge-term checks exist because of a specific past failure: a curated
# term truncated mid-word ("Key Distribution Cent") matched nothing, and the
# suite stayed green because nothing tested the target. Here both new terms
# are asserted against the component tags they are meant to catch AND
# against the tags they must not, so a later "simplification" of ".NET
# Framework" down to ".NET" fails the suite instead of quietly admitting a
# month's worth of low-importance entries.
# ---------------------------------------------------------------------------

INJCWE = ("CWE-94", "Improper Control of Generation of Code ('Code "
                    "Injection')")

ok(".NET Framework tag is edge-exposed", P.edge_exposed(".NET Framework"))
ok("ASP.NET Core tag is edge-exposed", P.edge_exposed("ASP.NET Core"))
ok("bare .NET is NOT edge-exposed", not P.edge_exposed(".NET"),
   "the bare family term was considered and rejected; it admits volume")
ok(".NET and Visual Studio is NOT edge-exposed",
   not P.edge_exposed(".NET and Visual Studio"),
   "the combined family tag must not reach the zero-click gate")
ok("both 4.1.2 edge terms are on the list verbatim",
   ".NET Framework" in P.EDGE_EXPOSURE and "ASP.NET" in P.EDGE_EXPOSURE)

# The NemesIIS shape: 9.8, AV:N, PR:N, UI:N, RCE, on a .NET Framework tag.
_, _nem_body, _ = one(title=".NET Framework Remote Code Execution "
                            "Vulnerability",
                      score=9.8, cwe=INJCWE)
ok("the NemesIIS shape reaches the narrow zero-click gate",
   len(P.zero_click_entry(_nem_body)) == 1,
   "this is the 4.1.1 miss the two terms were added for")
_, _noedge_body, _ = one(title="Microsoft Office Visio Remote Code Execution "
                               "Vulnerability",
                         score=9.8, cwe=INJCWE)
ok("the same shape off the edge list does not reach it",
   len(P.zero_click_entry(_noedge_body)) == 0,
   "edge exposure must still be doing work")

ok("INJECTION_CWES holds exactly the seven intended members",
   P.INJECTION_CWES == {"CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95",
                        "CWE-917", "CWE-1336"},
   repr(sorted(P.INJECTION_CWES)))
ok("INJECTION_CWES excludes the four deliberate near neighbours",
   not (P.INJECTION_CWES & {"CWE-89", "CWE-79", "CWE-502", "CWE-74"}),
   "SQL injection, XSS, deserialization and the injection pillar are out "
   "on purpose")

ok("injection text arm matches the word",
   bool(P.INJECTION_TEXT_RE.search("a code injection flaw"))
   and bool(P.INJECTION_TEXT_RE.search("Injection of untrusted input")))
ok("injection text arm is boundary-anchored",
   not P.INJECTION_TEXT_RE.search("multiple injections")
   and not P.INJECTION_TEXT_RE.search("reinjection"),
   "an unbounded substring would match compounds")

_, _inj_hi, _ = one(title="Contoso Widget Remote Code Execution "
                          "Vulnerability", score=9.0, cwe=INJCWE)
ok("code_injection_high selects an injection CWE at the floor",
   len(P.code_injection_high(_inj_hi)) == 1)
_, _inj_lo, _ = one(title="Contoso Widget Remote Code Execution "
                          "Vulnerability", score=8.9, cwe=INJCWE)
ok("code_injection_high rejects an injection CWE below the floor",
   len(P.code_injection_high(_inj_lo)) == 0,
   "the floor is what keeps this category readable")
_, _inj_text, _ = one(title="Contoso Widget Remote Code Execution "
                           "Vulnerability",
                      score=9.8, cwe=LOGICWE,
                      faqs=("The flaw is a code injection in the template "
                            "handler.",))
ok("code_injection_high selects via the text arm alone",
   len(P.code_injection_high(_inj_text)) == 1,
   "an entry can be injection in prose and something else in its CWE")
_, _inj_none, _ = one(title="Contoso Widget Remote Code Execution "
                            "Vulnerability", score=9.8, cwe=LOGICWE)
ok("code_injection_high rejects a high score with neither arm",
   len(P.code_injection_high(_inj_none)) == 0)
_noscore = [dict(_inj_none[0], base_score=None)] if _inj_none else []
try:
    _n_none = len(P.code_injection_high(_noscore))
    ok("code_injection_high tolerates a missing base score", _n_none == 0)
except Exception as _e:                                    # noqa: BLE001
    ok("code_injection_high tolerates a missing base score", False, repr(_e))

ok("full groups carry the injection category when non-empty",
   "injection" in P._special_groups(_inj_hi, full=True))
ok("full groups omit the injection category when empty",
   "injection" not in P._special_groups(_inj_none, full=True),
   "an always-present empty heading trains the reader to skip it")
ok("initial groups never carry the injection category",
   "injection" not in P._special_groups(_inj_hi, full=False),
   "4.1.2 adds this to the Deep Dive only")
ok("the injection category has a heading and a blurb",
   any(k == "injection" for k, _ in P.CATEGORY_HEADS)
   and P.CATEGORY_BLURBS.get("injection"))

# Special Alerts. The gate is keyed on the CVE appearing in the document, so
# that running a later month cannot surface a stale alert.
_alert_cves = [a["cve"] for a in P.SPECIAL_ALERTS]
ok("every special alert is keyed on a well-formed CVE id",
   all(re.match(r"^CVE-\d{4}-\d{4,}$", c) for c in _alert_cves),
   repr(_alert_cves))
ok("every special alert names its own CVE in its text",
   all(a["cve"] in a["text"] for a in P.SPECIAL_ALERTS))
ok("special alert text names w3wp.exe and never w3cp.exe",
   all("w3cp.exe" not in a["text"] for a in P.SPECIAL_ALERTS),
   "w3cp.exe is a typo for the IIS worker process and would be followed "
   "literally")
if _alert_cves:
    _fake = [{"cve": _alert_cves[0]}]
    ok("an alert fires when its CVE is in the document",
       len(P.special_alerts(_fake)) == 1)
    ok("an alert renders rules around itself when it fires",
       P._special_alert_block(_fake)[0] == "---")
else:
    skipped(2, "alert-fires checks -- no special alerts are defined")
ok("no alert fires on a document without its CVE",
   P.special_alerts([{"cve": "CVE-1999-0001"}]) == []
   and P._special_alert_block([{"cve": "CVE-1999-0001"}]) == [],
   "January must not print December's alert")
ok("no alert fires on a document with no CVEs at all",
   P.special_alerts([{"cve": None}]) == [])

for r in RESULTS:
    print(r)
bad = sum(1 for r in RESULTS if r.startswith("FAIL"))
print("\n%d passed, %d failed" % (len(RESULTS) - bad, bad))
if SKIPPED:
    _n = sum(count for count, _ in SKIPPED)
    print("%d checks did not run. This suite has %d checks in total; %d ran "
          "here." % (_n, len(RESULTS) + _n, len(RESULTS)))
    for count, reason in SKIPPED:
        print("  skipped %d: %s" % (count, reason))
    print("  These need a real MSRC document, which is too large to ship "
          "with the package.\n  Their absence is expected, not a defect.")
sys.exit(1 if bad else 0)
