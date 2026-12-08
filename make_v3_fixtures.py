#!/usr/bin/env python3
"""
tests/make_v3_fixtures.py -- regression tests for the v3 additions.

The v2 suite (make_fixtures.py) covers v2.1 behaviour only. Every defect
found in the three external reviews of the v3 draft was found by executing
against synthetic input, and none of them could have been caught by that
suite. These are the tests that would have caught them.

Run:  python3 tests/make_v3_fixtures.py
"""

import copy
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import parse_cvrf as P  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print("%-5s %s%s" % ("PASS" if cond else "FAIL", name,
                         "" if cond else "  -- " + str(detail)))


def rec(cve, component, **kw):
    """A minimal record with the shape parse_vuln produces."""
    r = {
        "cve": cve, "title": component + " Vulnerability",
        "component": component, "cwe_id": "CWE-416",
        "cwe_name": "Use After Free",
        "impacts": ["Remote Code Execution"], "severity": "Critical",
        "severities_raw": ["Critical"], "exploit_status": "",
        "exploit_status_count": 0, "exploited": False,
        "publicly_disclosed": False, "base_score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "av": "N", "ac": "L", "pr": "N", "ui": "N", "scope": "U",
        "scoreset_count": 1, "unparseable_base": False,
        "distinct_base_scores": 1, "distinct_vector_count": 1,
        "products": [component], "product_count": 1, "cna": "Microsoft",
        "customer_action_required": "Yes", "description": "",
        "faqs": [], "acknowledgments": [], "flags": [],
    }
    r.update(kw)
    r["vuln_type"] = P.vuln_type(r)
    r["category"], r["category_note"] = P.categorise(r)
    return r


def tables(records):
    return P.report_tables(records, {"title": "Test Security Updates",
                                     "InitialReleaseDate": "2026-09-08T07:00:00",
                                     "CurrentReleaseDate": "2026-09-11T00:00:00",
                                     "revised": True},
                           {"ok": True, "problems": [], "warnings": []})


# ---------------------------------------------------------------------------
# 1. The Edge carve-out. An earlier draft matched the bare substring "edge"
#    across every category: mobile and exploited Edge entries were counted a
#    second time on the Edge line, and Azure IoT Edge left the funnel with no
#    line and no bucket.
# ---------------------------------------------------------------------------

edge_set = [
    rec("CVE-T-001", "Microsoft Edge (Chromium-based)"),
    rec("CVE-T-002", "Microsoft Edge for Android"),
    rec("CVE-T-003", "Azure IoT Edge"),
    rec("CVE-T-004", "Azure Stack Edge"),
    rec("CVE-T-005", "Microsoft Edge (Chromium-based)", exploited=True),
    rec("CVE-T-006", "Microsoft Edge (Chromium-based)", cna="Chrome"),
]
cats = {r["cve"]: r["category"] for r in edge_set}
check("Microsoft-authored Edge lands in its own category",
      cats["CVE-T-001"] == "microsoft_edge", cats)
check("Edge mobile app stays mobile", cats["CVE-T-002"] == "mobile", cats)
check("Azure IoT Edge is NOT an Edge carve-out",
      cats["CVE-T-003"] == "network", cats)
check("Azure Stack Edge is NOT an Edge carve-out",
      cats["CVE-T-004"] == "network", cats)
check("exploited Edge stays exploited",
      cats["CVE-T-005"] == "exploited_disclosed", cats)
check("Chromium-relayed Edge stays pass-through",
      cats["CVE-T-006"] == "passthrough", cats)

t = tables(edge_set)
check("Edge funnel line counts only the carve-out",
      t["funnel"]["edge"]["total"] == 1, t["funnel"]["edge_cves"])
check("Azure Edge products remain in the report body",
      t["funnel"]["report_body"]["total"] == 2,
      t["funnel"]["report_body"])

# ---------------------------------------------------------------------------
# 2. Funnel reconciliation. The check that would have caught the above
#    without a reviewer.
# ---------------------------------------------------------------------------

check("funnel reconciles on a clean set", t["funnel"]["reconciles"] is True,
      t["funnel"]["reconciliation"])

broken = copy.deepcopy(edge_set)
broken[0]["category"] = "not_a_category"
tb = tables(broken)
check("funnel reports a discrepancy when a record is unaccounted for",
      tb["funnel"]["reconciles"] is False, tb["funnel"]["reconciliation"])

# ---------------------------------------------------------------------------
# 3. Defender. Engine and platform only; other Defender products are
#    ordinary Windows components.
# ---------------------------------------------------------------------------

defender_set = [
    rec("CVE-T-010", "Microsoft Malware Protection Engine"),
    rec("CVE-T-011", "Microsoft Defender Antimalware Platform"),
    rec("CVE-T-012", "Windows Defender Firewall Service"),
    rec("CVE-T-013", "Microsoft Defender for Endpoint"),
]
dcats = {r["cve"]: r["category"] for r in defender_set}
check("Malware Protection Engine is a Defender set-aside",
      dcats["CVE-T-010"] == "defender", dcats)
check("Defender Antimalware Platform is a Defender set-aside",
      dcats["CVE-T-011"] == "defender", dcats)
check("Defender Firewall is NOT a Defender set-aside",
      dcats["CVE-T-012"] == "network", dcats)
check("Defender for Endpoint is NOT a Defender set-aside",
      dcats["CVE-T-013"] == "network", dcats)

# ---------------------------------------------------------------------------
# 4. Exploited zero-click. Computed against the exploited records, not by
#    intersecting a body that has already excluded them -- which returned
#    nothing by construction.
# ---------------------------------------------------------------------------

zc_set = [
    rec("CVE-T-020", "Windows DNS", exploited=True),
    rec("CVE-T-021", "Windows NTFS", exploited=True),
    rec("CVE-T-022", "Windows DNS"),
]
tz = tables(zc_set)
hit = [x["cve"] for x in tz["selections"]["zero_click_exploited"]]
check("exploited entry on the edge list is reported as zero-click",
      hit == ["CVE-T-020"], hit)
check("exploited entry off the edge list is not",
      "CVE-T-021" not in hit, hit)

# ---------------------------------------------------------------------------
# 5. Tie handling, including the degenerate case where every row is tied and
#    collapsing would leave an empty table.
# ---------------------------------------------------------------------------

rows5 = [("C%d" % i, 5) for i in range(5)]
kept, tied, collapsed = P._tie_marked(rows5, 5, lambda kv: kv[1])
check("exactly-target ties need no marking",
      len(kept) == 5 and not tied and collapsed is None,
      (len(kept), len(tied), collapsed))

rows7 = [("A", 9), ("B", 8)] + [("C%d" % i, 5) for i in range(5)]
kept, tied, collapsed = P._tie_marked(rows7, 5, lambda kv: kv[1])
check("a small overrun is shown and marked",
      len(kept) == 2 and len(tied) == 5 and collapsed is None,
      (len(kept), len(tied), collapsed))

rows9 = [("C%d" % i, 4) for i in range(9)]
kept, tied, collapsed = P._tie_marked(rows9, 5, lambda kv: kv[1])
check("all-tied shows its rows rather than an empty table",
      len(tied) == 9 and not kept, (len(kept), len(tied)))
check("all-tied returns no collapse tuple, so the contract stays two-element",
      collapsed is None, collapsed)

# More-commonly-exploited type, so they populate the top-five table: with
# memory-safety CWEs that table is empty and the flag cannot fire.
all_tied_set = [rec("CVE-T-05%d" % i, "Component %d" % i,
                    cwe_id="CWE-502", cwe_name="Deserialization")
                for i in range(9)]
tat = tables(all_tied_set)["components"]
check("all_tied is flagged for the report's wording",
      tat["top5_all_tied"] is True and tat["top10_all_tied"] is False,
      (tat["top5_all_tied"], tat["top10_all_tied"]))

# ---------------------------------------------------------------------------
# 6. Report data completeness -- the keys the report's prose depends on.
# ---------------------------------------------------------------------------

for key in ("document", "quality", "funnel", "general", "buckets",
            "bucket_by_type", "components", "selections", "appendix"):
    check("report data carries '%s'" % key, key in t, sorted(t))
for key in ("title", "initial_release", "current_release", "revised"):
    check("document block carries '%s'" % key, key in t["document"],
          t["document"])
check("quality flags are split structural / textual / unclassified",
      set(t["quality"]) == {"structural", "textual", "unclassified"},
      t["quality"])

# ---------------------------------------------------------------------------
# 6a. The flag split must name flags the script actually emits. An earlier
#     draft invented ten names, so every structural defect was filed as
#     textual and the opening health sentence would have called a broken
#     release clean. The old test passed because it only checked that the
#     keys existed -- a test that could not fail for the right reason.
# ---------------------------------------------------------------------------

check("every structural flag name is one the script emits",
      P.STRUCTURAL_FLAGS <= P.ALL_FLAGS,
      sorted(P.STRUCTURAL_FLAGS - P.ALL_FLAGS))

emitted = set(re.findall(r'flags\.append\(\s*"([a-z0-9_]+)"',
                         open(os.path.join(os.path.dirname(
                             os.path.dirname(os.path.abspath(__file__))),
                             "parse_cvrf.py")).read()))
check("ALL_FLAGS covers every flags.append() in the script",
      emitted <= P.ALL_FLAGS, sorted(emitted - P.ALL_FLAGS))

planted = [
    rec("CVE-T-040", "Windows DNS", vector=None, base_score=None,
        flags=["no_cvss_scoreset"]),
    rec("CVE-T-041", "Windows DNS", flags=["base_score_unparseable"]),
    rec("CVE-T-042", "Windows DNS", flags=["unmapped_product_id"]),
    rec("CVE-T-043", "Windows DNS", flags=["customer_action_required_unclear"]),
    rec("CVE-T-044", "Windows DNS", flags=["duplicate_cve_id"]),
    rec("CVE-T-045", "Windows DNS", flags=["severity_varies_by_product"]),
    rec("CVE-T-046", "Windows DNS", flags=["no_acknowledgment"]),
    rec("CVE-T-047", "Windows DNS", flags=["a_flag_nobody_declared"]),
]
tq = tables(planted)["quality"]
for name in ("no_cvss_scoreset", "base_score_unparseable",
             "unmapped_product_id", "customer_action_required_unclear",
             "duplicate_cve_id", "severity_varies_by_product"):
    check("planted %s is reported as structural" % name,
          name in tq["structural"], tq)
check("a prose flag stays textual",
      "no_acknowledgment" in tq["textual"], tq)
check("an undeclared flag is surfaced, not filed as textual",
      "a_flag_nobody_declared" in tq["unclassified"], tq)

passthrough_only = [rec("CVE-T-048", "Some Third Party Thing",
                        cna="Other", products=["Some Third Party Thing"],
                        flags=["no_cvss_scoreset"])]
if passthrough_only[0]["category"] == "passthrough":
    tp = tables(passthrough_only)["quality"]
    check("pass-through flags are excluded from the quality counts",
          not tp["structural"] and not tp["textual"], tp)
check("below-Important carries a severity split",
      "by_severity" in t["buckets"]["below_important"],
      t["buckets"]["below_important"])
check("denial-of-service line carries severity and max score",
      {"count", "critical", "max_score"} <= set(t["funnel"]["denial_of_service"]),
      t["funnel"]["denial_of_service"])

# ---------------------------------------------------------------------------
# 7. Curated-list matching is boundary-safe. "entra" is a substring of
#    "central" and "concentrator".
# ---------------------------------------------------------------------------

check("Entra ID matches the identity list",
      P.identity_component("Microsoft Entra ID"))
check("Central does not match the identity list",
      not P.identity_component("Central Management Service"))
check("Concentrator does not match the identity list",
      not P.identity_component("Windows Concentrator Service"))
check("client tags are excluded from the edge list",
      not P.edge_exposed("Remote Desktop Client"))
check("SMB Server is on the edge list", P.edge_exposed("Windows SMB Server"))

# ---------------------------------------------------------------------------
# 8. Severity and data buckets are mutually exclusive and reconcile.
# ---------------------------------------------------------------------------

bucket_set = [
    rec("CVE-T-030", "Windows Widget Service", severity="Moderate"),
    rec("CVE-T-031", "Windows Widget Service", severity="Low"),
    rec("CVE-T-032", "Windows Widget Service", severity=None),
    rec("CVE-T-033", "Windows DNS"),
]
tbk = tables(bucket_set)
b = tbk["buckets"]
check("Moderate and Low land in below-Important",
      b["below_important"]["total"] == 2, b["below_important"])
check("severity-less entry lands in missing data",
      b["missing_data"]["cves"] == ["CVE-T-032"], b["missing_data"])
check("buckets account for the whole body",
      b["accounted_for"] == tbk["funnel"]["report_body"]["total"],
      (b["accounted_for"], tbk["funnel"]["report_body"]))

print("\n%d passed, %d failed" % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
