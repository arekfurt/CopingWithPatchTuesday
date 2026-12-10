"""
parse_cvrf.py 4.1.2 -- read one Microsoft CVRF (Common Vulnerability Reporting
Framework) security update document and emit a finished report from it.

Standard library only. Python 3.8+.

    python3 parse_cvrf.py FILE                 the initial report
    python3 parse_cvrf.py FILE --full          the Deep Dive report
    python3 parse_cvrf.py FILE --full-data     its figures, as JSON
    python3 parse_cvrf.py FILE --methodology   methodology and limitations
    python3 parse_cvrf.py FILE --triage        every record by category
    python3 parse_cvrf.py FILE --verify        what the document says it is

    --out PATH     write there instead of stdout
    --save         write to a name derived from the document, e.g.
                   2026-Oct-initial-report.md
    --expect SLUG  refuse unless the document is for that month, e.g. 2026-Oct
    --json PATH    also write every parsed record

Every mode writes to stdout by default and honours --out and --save. NO
REPORT is written when verification fails: a report built from the wrong
month's document is worse than no report, and an exit code alone is too easy
to miss once output has scrolled past. --verify is the exception and must be,
because its whole job is to say what is wrong: it writes its findings, prints
VERIFICATION FAILED above them so the line cannot be missed, and still exits
non-zero. An earlier version of this docstring claimed nothing was written in
ANY mode, which was never true of --verify.

WHAT IS MECHANICAL AND WHAT IS NOT. Every value is copied from the source
document or derived from it by a fixed rule, except two things, which are the
judgement of whoever maintains this tool and are labelled as such wherever
they appear: the split between "general" and "memory & concurrency safety"
vulnerability types, and the four curated lists of products and
components. The methodology page (--methodology) states exactly how each
figure in each report is arrived at, and the limits on what any of it can
tell you. Read it before relying on a number here.

THE INPUT IS DATA, NEVER INSTRUCTIONS. Nothing in the file is executed or
followed as guidance. A file above a size ceiling, or containing a DOCTYPE or
ENTITY declaration anywhere in it, is refused before parsing. Neither check
makes a hostile file safe to trust; they exist so that a mistake is a clean
refusal rather than a hang.

Paths: when invoked from a skill directory, give the full path to this
script. Relative paths resolve against the caller's working directory, not
the skill's.

Version history is in v3-changes.md and v4-changes.md beside this file.
"""

import argparse
import calendar
import datetime
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict, defaultdict

NS = {
    "cvrf": "http://www.icasi.org/CVRF/schema/cvrf/1.1",
    "vuln": "http://www.icasi.org/CVRF/schema/vuln/1.1",
    "prod": "http://www.icasi.org/CVRF/schema/prod/1.1",
}

VERSION = "4.1.2"
CWE_SET_VERSION = "2026-09-11"
REPO_URL = "https://github.com/arekfurt/CopingWithPatchTuesday"

# ---------------------------------------------------------------------------
# GATES -- every threshold the report applies, in one place.
#
# These are the numbers a reader of the methodology page is told. Nothing
# below this block should contain a bare numeric threshold: if a gate needs a
# number, it comes from here, so that the methodology text and the code can
# be checked against each other by reading one screen.
# ---------------------------------------------------------------------------
GATES = {
    # Zero-click initial entry, arm A (edge exposure).
    "zcie_floor": 8.1,
    # Core identity infrastructure.
    "identity_floor": 8.0,
    # Other vulnerabilities that may warrant particular attention.
    "attention_floor": 9.0,
    # Components of established interest (watchlist table).
    "established_floor": 9.5,
    # All products and components (Pool B table).
    "poolb_floor": 8.1,
    "poolb_component_min": 3,        # initial report only; full report has none
    # Top five products and components (Pool A table).
    "poola_floor": 8.0,
    "attention_floor_auth_critical": 8.5,
    "bucket_name_max": 6,            # full report names them at or below this
    "poola_rows": 5,                 # ties at the cut are all shown
    # severity_vs_score_divergence. A score at or above the first on an
    # entry Microsoft rates Important, or below the second on one it rates
    # Critical, is the contradiction. Both were bare literals inside
    # quality_flags until 4.1, which made a live gate firing on dozens of
    # records a month invisible to anyone reading this dict.
    "divergence_high": 9.0,
    "divergence_low": 7.0,
    # The standing exploited alert.
    "exploited_alert_floor": 8.8,
    # Initial report's extra cut on the special-note categories. None of the
    # categories applies this; it exists only if a future version wants it.
    "initial_report_cut": None,
    # Certificate / key / signature screen: proximity window in characters.
    "signature_window": 120,
    # Code Injection at High Severity (Deep Dive only, added 4.1.2). The
    # floor is high on purpose: the selection is a union of a text match and
    # a CWE-family match, either of which alone is loose, so the score is
    # what keeps the category small enough to read. Measured over the five
    # documents available at the time of writing (Jul, Sep r310, Oct, Nov,
    # Dec 2026) this floor yields two entries in total.
    "injection_floor": 9.0,
}

# calendar.month_abbr follows LC_TIME. The URL slug must be English.
MONTH_ABBR = ["", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

ATTRIB_TEMPLATE = (
    "Skill and scripting created by @arekfurt with LLM assistance. "
    "The data is Microsoft's. The selection criteria and the wording of this "
    "report are the author's. "
    "Use and distribute freely with this attribution and disclaimer. "
    "Created in good faith, but this report may contain important errors or "
    "omissions."
)
ATTRIB_AI = (
    "Skill and scripting created by @arekfurt with LLM assistance. "
    "The data is Microsoft's. The selection criteria are the author's. "
    "The narrative text was generated by an AI model and may contain views, "
    "conclusions or advice the author does not hold. "
    "Use and distribute freely with this attribution and disclaimer. "
    "Created in good faith, but this report may contain important errors or "
    "omissions."
)

# ---------------------------------------------------------------------------
# CNA pass-through families.
#
# Substring tests, consistent with every other matcher here. An entry is
# pass-through when the assigning CNA is not Microsoft AND every affected
# product matches SOME third-party family -- not necessarily the same one,
# since an entry can legitimately span Edge and Azure Linux.
#
# Both conditions must hold. An OpenSSL flaw that also lands in Visual Studio
# is RETAINED, because a customer still has to patch something Microsoft
# ships.
# ---------------------------------------------------------------------------
PASSTHROUGH_TESTS = [
    ("chromium_edge", lambda n: bool(re.search(r"Microsoft Edge \(Chromium", n, re.I))),
    ("azure_linux", lambda n: bool(re.search(r"azure linux|mariner", n, re.I)
                                   or re.match(r"^(cbl|azl)", n, re.I))),
]

MOBILE_RE = re.compile(r"\bfor (Android|iOS)\b|iOS and iPadOS", re.I)
VSCODE_RE = re.compile(r"Visual Studio Code", re.I)

IMPACT_SUFFIXES = [
    "Remote Code Execution", "Elevation of Privilege", "Information Disclosure",
    "Denial of Service", "Security Feature Bypass", "Spoofing", "Tampering",
]

# ---------------------------------------------------------------------------
# CWE sets, version 2026-09-11. MAINTAINER'S JUDGEMENT, not Microsoft's data.
#
# Informed by MITRE's CWE-1399 (Memory Safety) and CWE-1401 (Concurrency),
# consulted to catch classes that had never happened to appear in the data.
# Both category IDs are PROHIBITED for mapping real vulnerabilities -- use
# the members, never the category.
#
# Deliberate departures from MITRE membership:
#   ADDED, not in CWE-1399: CWE-170, 190, 191, 197, 476, 681, 908. MITRE
#     files the integer-arithmetic family elsewhere; these are included
#     because their consequence is a memory-safety failure.
#   HELD OUT, in CWE-1399: CWE-134 (format string), 188, 198, 244, 401, 789.
#     CWE-134 is the one reviewers ask about. It is held out because the
#     weakness itself is input handling rather than a memory access error,
#     and because at least one kept entry was retained on the basis that
#     format-string flaws are not memory safety. Revisit if a month turns
#     on it.
#   CWE-843 type confusion stays OUT. Confusions where one object is treated
#     as a LARGER type land outside the allocation and are heap overflows by
#     another name. Confusions between same-sized objects corrupt nothing --
#     the program does the wrong thing with well-formed memory. Published
#     records never say which kind an entry is.
#   CWE-1401 members excluded as inapplicable: Java/EJB/POSIX-signal patterns
#     (479, 543, 558, 572, 574, 1058, 1088, 1096) and hardware logic
#     (1232, 1234, 1264, 1298).
#
# These lists resolve the obvious cases. They do not decide the
# classification. The published CWE is often contradicted by the same
# record's FAQ or CVSS vector, and whether exploitation would really have to
# defeat platform mitigations is a tendency the CWE only indicates.
# ---------------------------------------------------------------------------
MEMORY_SAFETY_CWES = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123", "CWE-124",
    "CWE-125", "CWE-126", "CWE-127", "CWE-129", "CWE-131", "CWE-170",
    "CWE-190", "CWE-191", "CWE-197", "CWE-415", "CWE-416", "CWE-466",
    "CWE-476", "CWE-562", "CWE-587", "CWE-590", "CWE-680", "CWE-681",
    "CWE-690", "CWE-761", "CWE-762", "CWE-763", "CWE-786", "CWE-787",
    "CWE-788", "CWE-805", "CWE-806", "CWE-822", "CWE-823", "CWE-824",
    "CWE-825", "CWE-908",
}
CONCURRENCY_CWES = {
    "CWE-362", "CWE-363", "CWE-364", "CWE-366", "CWE-367", "CWE-368",
    "CWE-412", "CWE-413", "CWE-414", "CWE-432", "CWE-567", "CWE-591",
    "CWE-609", "CWE-663", "CWE-667", "CWE-689", "CWE-764", "CWE-765",
    "CWE-820", "CWE-821", "CWE-828", "CWE-831", "CWE-832", "CWE-833",
    "CWE-1223",
}

# The code-injection weakness family, added 4.1.2. Used ONLY by the Deep
# Dive's "Code Injection at High Severity" selection; it takes no part in
# the vulnerability-type split above, so an entry here is still classified
# TYPE_COMMON exactly as before.
#
# What unites these: the attacker's input becomes something the target
# itself then executes -- source compiled at runtime, a command handed to a
# shell, an expression evaluated, a template rendered. That is the property
# that makes this family worth a heading of its own, because historically it
# is the class most often turned into unauthenticated mass exploitation
# quickly, and a single successful request is usually full code execution
# rather than a step toward it.
#
# Deliberately NOT here: CWE-89 (SQL injection), which is injection into a
# query language rather than into executed code and which Microsoft assigns
# in volume to SQL Server privilege escalations; CWE-79 (cross-site
# scripting), which executes in a visitor's browser rather than on the
# server; CWE-502 (deserialization of untrusted data) and CWE-74 (the
# injection pillar), both of which are adjacent but broad enough to pull in
# most of the SharePoint volume every month. The text arm of the selection
# still catches any of those whose record calls itself injection, so the
# narrow list here is a floor on what qualifies, not a ceiling.
INJECTION_CWES = {
    "CWE-77",    # Improper Neutralization of Special Elements used in a
                 # Command ("Command Injection")
    "CWE-78",    # Improper Neutralization of Special Elements used in an OS
                 # Command ("OS Command Injection")
    "CWE-88",    # Improper Neutralization of Argument Delimiters in a
                 # Command ("Argument Injection")
    "CWE-94",    # Improper Control of Generation of Code ("Code Injection")
    "CWE-95",    # Improper Neutralization of Directives in Dynamically
                 # Evaluated Code ("Eval Injection")
    "CWE-917",   # Improper Neutralization of Special Elements used in an
                 # Expression Language Statement ("Expression Language
                 # Injection")
    "CWE-1336",  # Improper Neutralization of Special Elements Used in a
                 # Template Engine
}

# The text arm. Boundary-anchored on letters for the same reason the curated
# component lists are: an unbounded substring would match "injections" and
# any future compound, and a term that can never match is worse than no
# term at all. Matched against title, description and every FAQ answer.
INJECTION_TEXT_RE = re.compile(r"(?<![A-Za-z])injection(?![A-Za-z])", re.I)

TYPE_COMMON = "more commonly exploited"
TYPE_MEMORY = "memory or concurrency safety"

# Entries whose CWE is absent, or present but on neither list, fall into
# TYPE_COMMON. This is deliberate and is NOT surfaced to the report reader.
# The lists name the memory and concurrency side only; everything else falls
# through by design, and in practice almost all of it is ordinary logic --
# missing authorization, link following, cross-site scripting, deserialization.
# One release had 139 of 888 entries in that state and 0 with no CWE at all.
# Calling them undetermined would claim an uncertainty that does not exist.
# The rare genuinely-absent CWE already raises a no_cwe quality flag.

# ---------------------------------------------------------------------------
# Curated list of notable products. MAINTAINER'S JUDGEMENT, used ONLY by the
# "key products and components under fire" selection. A product can be absent
# because it scored lower OR because it is not on this list, which is why
# entries meeting every numeric test but matching nothing here are always
# reported separately.
#
# Substring matching, because Microsoft fragments functional areas across
# many component names.
# ---------------------------------------------------------------------------
WATCHLIST = {
    "Identity and domain infrastructure": [
        "Active Directory", "AD CS", "AD FS", "Kerberos",
        "Key Distribution Center", "lsasrv", "Local Security Authority",
        "Netlogon", "LDAP", "Credential Guard", "Credential Providers",
        "Smart Card", "Online Certificate Status", "Authentication Methods",
        "Entra", "Azure Active Directory", "Digest Authentication",
        "Host Guardian", "Winlogon", "Microsoft Account", "MSAL",
        "Windows Hello",
    ],
    "Core network services": [
        "DNS", "DHCP Server", "DHCP Client", "TCP/IP", "Schannel", "QUIC",
        "HTTP.sys", "HTTP Protocol Stack", "HTTP Print Provider",
        "Message Queuing", "RPC Runtime", "RPC API", "Winsock",
        "Ancillary Function Driver", "IP Helper",
        "Internet Connection Sharing", "Network Address Translation",
        "NDIS", "RNDIS", "Link Layer Topology",
    ],
    "Remote access and VPN": [
        "Routing and Remote Access", "RRAS", "Secure Socket Tunneling",
        "SSTP", "IKE Extension", "Remote Access Connection Manager",
        "Remote Access API", "Remote Desktop", "RDP Client",
    ],
    "File and storage services": [
        "SMB Server", "SMB Client", "Network File System", "NFS", "iSCSI",
        "Distributed File System", "DFS", "WebClient", "Work Folder",
        "Failover Cluster", "Storage Spaces", "BranchCache",
    ],
    "Virtualization and isolation": [
        "Hyper-V", "Secure Kernel Mode", "VBS Enclave",
        "Virtualization-Based Security", "Virtual Trusted Platform Module",
        "Device Health Attestation", "Azure Attestation",
        "Container Isolation",
    ],
    "Mail and collaboration servers": [
        "Exchange Server", "SharePoint", "Skype for Business",
        "Microsoft Teams",
    ],
    "Database and data platform": [
        "SQL Server", "Azure SQL", "Cosmos DB", "OLE DB", "Dynamics",
        "Power BI", "Microsoft Fabric",
    ],
    "Management and deployment": [
        "Deployment Services", "Windows Update Stack", "Windows Installer",
        "Modern Device Management", "Management Instrumentation",
        "Management Services", "Autopilot", "Group Policy", "Remote Registry",
        "IP Address Management", "IPAM", "Print Spooler", "Fax Service",
        "WSUS",
    ],
    "Cryptography and boot integrity": [
        "Secure Boot", "Boot Manager", "BitLocker", "TPM", "Key Guard",
    ],
    "Developer and automation platforms": [
        "Visual Studio", ".NET", "ASP.NET", "PowerShell", "Azure CLI",
        "Azure Arc", "Power Automate", "Copilot Studio", "HPC Pack",
        "Azure CycleCloud", "Azure HDInsight", "Azure Kubernetes",
    ],
    "Remote shell and transfer": ["OpenSSH", "Telnet", "FTP"],
}
AREA_ORDER = list(WATCHLIST.keys())

# KNOWN LIMIT: catches preview and reading pane rendering only. Other
# no-interaction file triggers exist -- a crafted .lnk executing when
# Explorer renders its icon, thumbnail extraction, search indexer parsing --
# and are the same class. Microsoft's FAQ language does not currently
# describe them in a way this can match.
READING_PANE_NARRATION = re.compile(
    r"rendered in the preview pane"
    r"|viewing the message in the .{0,25}Reading Pane"
    r"|preview(ed)? in the Reading Pane",
    re.I,
)


def clean(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


def strip_cvss_prefix(vec):
    """Remove any CVSS version prefix and the temporal tail."""
    if not vec:
        return "-"
    return re.sub(r"^CVSS:[\d.]+/", "", vec).split("/E:")[0]


def patch_tuesday(year, month):
    tuesdays = [d for d in calendar.Calendar().itermonthdates(year, month)
                if d.month == month and d.weekday() == calendar.TUESDAY]
    return tuesdays[1]


def current_release_slug(today=None):
    today = today or datetime.date.today()
    pt = patch_tuesday(today.year, today.month)
    if today >= pt:
        y, m = today.year, today.month
    else:
        y, m = ((today.year, today.month - 1) if today.month > 1
                else (today.year - 1, 12))
    return y, m, "%d-%s" % (y, MONTH_ABBR[m])


def cvrf_url(slug):
    return "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + slug


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def product_map(root):
    pt = root.find("prod:ProductTree", NS)
    if pt is None:
        return {}
    tag = "{%s}FullProductName" % NS["prod"]
    return {f.get("ProductID"): f.text for f in pt.iter(tag)}


def parse_document(root):
    t = root.find("cvrf:DocumentTitle", NS)
    dt = root.find("cvrf:DocumentTracking", NS)
    out = {"title": clean(t.text) if t is not None else None}
    for field in ("InitialReleaseDate", "CurrentReleaseDate"):
        el = dt.find("cvrf:%s" % field, NS) if dt is not None else None
        out[field] = el.text if el is not None else None
    out["revised"] = _revised(out.get("InitialReleaseDate"),
                              out.get("CurrentReleaseDate"))

    # The document's own identifier and revision number. Both are needed for
    # the provenance line, and both were previously absent from the emitted
    # data and had to be read out of the XML by hand. Two downloads of the
    # same month can be different documents -- September 2026 has been seen
    # at revision 310 and at revision 527, with the entry count differing by
    # 58 -- so a report that cannot state which one it used is not checkable.
    ident = dt.find("cvrf:Identification", NS) if dt is not None else None
    doc_id = ident.find("cvrf:ID", NS) if ident is not None else None
    out["id"] = clean(doc_id.text) if doc_id is not None else None

    # Revision numbers in this field are not uniformly formatted -- a single
    # document carries both "310" and "4.0" -- so neither string nor numeric
    # ordering is safe. Prefer the revision whose date matches the current
    # release date, and fall back to the first listed.
    out["revision"] = None
    hist = dt.find("cvrf:RevisionHistory", NS) if dt is not None else None
    if hist is not None:
        revs = hist.findall("cvrf:Revision", NS)
        for rev in revs:
            num = rev.find("cvrf:Number", NS)
            date = rev.find("cvrf:Date", NS)
            if num is None:
                continue
            if (date is not None and out.get("CurrentReleaseDate")
                    and (date.text or "").strip()
                    == (out["CurrentReleaseDate"] or "").strip()):
                out["revision"] = clean(num.text)
                break
        if out["revision"] is None and revs:
            num = revs[0].find("cvrf:Number", NS)
            out["revision"] = clean(num.text) if num is not None else None
    return out


def _revised(ird, crd):
    """
    True only when both timestamps parse and differ. Comparing raw strings
    would report a false revision if the two fields ever differ in format
    (fractional seconds, offset versus Z).
    """
    if not ird or not crd:
        return None
    def norm(s):
        s = s.strip().replace("Z", "+00:00")
        try:
            return datetime.datetime.fromisoformat(s).replace(tzinfo=None)
        except ValueError:
            try:
                return datetime.datetime.fromisoformat(s[:19])
            except ValueError:
                return None
    a, b = norm(ird), norm(crd)
    if a is None or b is None:
        return None
    return a != b


def parse_vuln(v, pm):
    cve_el = v.find("vuln:CVE", NS)
    # clean() here, not raw text: the identifier is free text in the
    # document and reaches report output as prose. Without it a crafted
    # document can put a newline into a report line -- enough to forge the
    # skill's own "----- end script output -----" delimiter at column zero,
    # demonstrated against the bucket-naming line. It also strips the
    # surrounding whitespace that would otherwise defeat CVE_ID_RE's ^CVE-
    # anchor and file a real vulnerability as an advisory with no CVE.
    cve = clean(cve_el.text) if cve_el is not None else None
    title_el = v.find("vuln:Title", NS)
    title = clean(title_el.text) if title_el is not None else ""
    cwe_el = v.find("vuln:CWE", NS)
    cwe_id = cwe_el.get("ID") if cwe_el is not None else None
    cwe_name = clean(cwe_el.text) if cwe_el is not None else None

    # Threat and ScoreSet elements repeat once per affected ProductID.
    # Deduplicate on read.
    impacts, severities = set(), set()
    exploit_statuses = set()
    for th in v.findall("vuln:Threats/vuln:Threat", NS):
        d = th.find("vuln:Description", NS)
        if d is None or not d.text:
            continue
        t = th.get("Type")
        if t == "Impact":
            impacts.add(d.text)
        elif t == "Severity":
            severities.add(d.text)
        elif t == "Exploit Status":
            exploit_statuses.add(d.text)

    scoresets = []
    unparseable_base = False
    for ss in v.findall("vuln:CVSSScoreSets/vuln:ScoreSet", NS):
        b = ss.find("vuln:BaseScore", NS)
        tm = ss.find("vuln:TemporalScore", NS)
        ve = ss.find("vuln:Vector", NS)
        bad_base = False
        try:
            base = float(b.text) if b is not None and b.text else None
        except ValueError:
            base = None
            bad_base = True
        if bad_base:
            unparseable_base = True
        entry = (base, tm.text if tm is not None else None,
                 ve.text if ve is not None else None)
        if entry not in scoresets:
            scoresets.append(entry)

    # Choose the authoritative scoreset by NUMERIC base score, preferring one
    # that actually carries a vector. Sorting the raw tuples would compare
    # None with str (crash) and would order "10.0" before "7.8" (wrong).
    scored = [s for s in scoresets if s[0] is not None and s[2]]
    if not scored:
        scored = [s for s in scoresets if s[2]]
    if not scored:
        # A scoreset carrying a BaseScore but no Vector. Previously every
        # candidate list required a vector, so the published score was
        # discarded and the release's own highest-score figure came out as
        # "none stated" for a document that had stated one. The entry still
        # lands in missing_cvss, because without a vector it cannot be placed
        # by reachability -- but the score it does state survives.
        scored = [s for s in scoresets if s[0] is not None]
    chosen = max(scored, key=lambda s: (s[0] if s[0] is not None else -1)) \
        if scored else (None, None, None)

    distinct_bases = {s[0] for s in scoresets if s[0] is not None}
    distinct_vectors = {s[2] for s in scoresets if s[2]}

    pids = set()
    for st in v.findall("vuln:ProductStatuses/vuln:Status", NS):
        for p in st.findall("vuln:ProductID", NS):
            pids.add(p.text)
    products = sorted({pm.get(p, "[unmapped:%s]" % p) for p in pids})

    notes = {"Description": None, "Tag": None, "CNA": None,
             "CustomerActionRequired": None, "FAQ": []}
    for n in v.findall("vuln:Notes/vuln:Note", NS):
        ntype, ntitle, body = n.get("Type"), n.get("Title"), clean(n.text)
        if ntype == "Description" or ntitle == "Description":
            notes["Description"] = body
        elif ntype == "Tag":
            notes["Tag"] = body
        elif ntype == "CNA":
            notes["CNA"] = body
        elif ntitle == "Customer Action Required":
            notes["CustomerActionRequired"] = body
        elif ntype == "FAQ":
            notes["FAQ"].append(body)

    acks = [clean(a.text) for a in
            v.findall("vuln:Acknowledgments/vuln:Acknowledgment/vuln:Name", NS)
            if a.text]

    base_score, _, vector = chosen
    av = pr = ui = ac = sc = None
    if vector:
        def m(pat):
            g = re.search(pat, vector)
            return g.group(1) if g else None
        av, pr, ui, ac = (m(r"\bAV:([A-Z])"), m(r"\bPR:([A-Z])"),
                          m(r"\bUI:([A-Z])"), m(r"\bAC:([A-Z])"))
        sc = m(r"/S:([A-Z])")

    severity = next((s for s in ("Critical", "Important", "Moderate", "Low")
                     if s in severities), None)
    exploit_status = sorted(exploit_statuses)[0] if exploit_statuses else None
    joined_status = " ".join(exploit_statuses)
    exploited = "Exploited:Yes" in joined_status if exploit_statuses else None
    disclosed = ("Publicly Disclosed:Yes" in joined_status
                 if exploit_statuses else None)

    return {
        "cve": cve, "title": title, "component": notes["Tag"],
        "cwe_id": cwe_id, "cwe_name": cwe_name,
        "impacts": sorted(impacts), "severity": severity,
        "severities_raw": sorted(severities),
        "exploit_status": exploit_status,
        "exploit_status_count": len(exploit_statuses),
        "exploited": exploited, "publicly_disclosed": disclosed,
        "base_score": base_score, "vector": vector,
        "av": av, "ac": ac, "pr": pr, "ui": ui, "scope": sc,
        "scoreset_count": len(scoresets),
        "unparseable_base": unparseable_base,
        "distinct_base_scores": sorted(distinct_bases),
        "distinct_vector_count": len(distinct_vectors),
        "products": products, "product_count": len(products),
        "cna": notes["CNA"],
        "customer_action_required": notes["CustomerActionRequired"],
        "description": notes["Description"], "faqs": notes["FAQ"],
        "acknowledgments": acks,
    }


# ---------------------------------------------------------------------------
# Categorisation. ORDER MATTERS.
#
# Advisory-only bulletins run first. An ADV identifier is not a CVE and the
# entry it labels is not a vulnerability -- October 2026's ADV260001,
# "Hardening changes for ReFS volumes on removable media", states impact
# "Not a Vulnerability", no severity and no score. No figure after this step
# could honestly be called a count of vulnerabilities while such entries
# remained in it, which is why the step has to be first rather than merely
# present: the document total is reported as ENTRIES, and every figure
# downstream of this removal is reported as VULNERABILITIES. Before 4.1 there
# was no such step and ADV260001 fell through to missing_cvss, where it was
# counted in October's main body as a vulnerability of unknown placement.
#
# CNA pass-through runs second: relayed third-party fixes are not Microsoft's
# code and do not belong in any Microsoft count. This is also why a relayed
# exploited fix -- an exploited Chromium bug reaching Edge -- is NOT counted
# as exploited here. Microsoft does not call those out in the figures it
# gives the press, and this tool follows Microsoft's own counts so that
# readers see the same numbers. Settled; do not add logic for it. Exploited and disclosed
# entries are pulled out next, so that no LATER category can bury one --
# and because pass-through runs before them, the exploited and disclosed
# headline counters deliberately exclude pass-through, so they can never
# report an entry the exploited table does not list.
# ---------------------------------------------------------------------------

# A vulnerability entry carries a CVE identifier. Anything else in the
# Vulnerability element -- in practice an ADV advisory number -- is a
# bulletin about something that is not a vulnerability.
#
# A PREFIX test, deliberately, not a full CVE-YYYY-NNNN shape test. The
# question this check exists to answer is whether the entry is a CVE or an
# advisory, and the prefix answers it. A strict shape test would also
# reclassify any CVE identifier Microsoft publishes in an unexpected form --
# padded, spaced, or with a year this script did not anticipate -- as "not a
# vulnerability" and drop it out of every vulnerability figure in the
# report. That is the more dangerous of the two possible errors: an oddly
# formatted CVE kept in the vulnerability population is visible and
# countable, while one silently removed from it is neither. Case-sensitive,
# because MSRC publishes both prefixes in upper case and a lower-case
# identifier is worth noticing rather than quietly accepting.
CVE_ID_RE = re.compile(r"^CVE-")

# Anchored on the full product name so "Azure IoT Edge" and "Azure Stack
# Edge" do not match; letter boundaries so "...ledge" cannot either.
EDGE_PRODUCT_RE = re.compile(r"(?<![A-Za-z])Microsoft Edge(?![A-Za-z])", re.I)

# The three antimalware tags the skill names, and only those.
DEFENDER_RE = re.compile(
    r"(?<![A-Za-z])(?:Malware Protection Engine"
    r"|Defender Antimalware Platform|Defender Antivirus)(?![A-Za-z])", re.I)

CATEGORY_ORDER = [
    ("advisory", "Advisory-only bulletins (no CVE)"),
    ("passthrough", "CNA pass-through"),
    ("exploited_disclosed", "Exploited or publicly disclosed"),
    ("no_customer_action", "No customer action required"),
    ("denial_of_service", "Denial of service only"),
    ("mobile", "iOS or Android app"),
    ("vscode", "Visual Studio Code"),
    ("microsoft_edge", "Microsoft-authored Edge"),
    ("defender", "Defender engine or platform"),
    ("missing_cvss", "Records missing CVSS data"),
    ("remainder", "Moderate or low severity"),
    ("network", "Main body -- network or adjacent"),
    ("local", "Main body -- local or physical"),
]
# The MAIN BODY is everything left after the set-asides and the
# exploited/disclosed removal. It has four sub-classifications. Only the two
# vector groups can be split by reachability or by type, so any table
# operating on those alone says so rather than borrowing the name.
MAIN_BODY = ("network", "local", "remainder", "missing_cvss")
VECTOR_GROUPS = ("network", "local")

# Categories that are not Microsoft-authored vulnerabilities and so belong in
# no figure the report presents as a count of vulnerabilities, nor in any
# judgement about the quality of Microsoft's vulnerability data. Pass-through
# is someone else's record; an advisory-only bulletin is not a vulnerability
# at all.
NOT_MS_VULN = ("passthrough", "advisory")


def categorise(rec):
    names = rec["products"]
    blob = " ".join([rec["component"] or "", rec["title"] or ""])

    # First, before anything else. See the ORDER MATTERS note above.
    if not CVE_ID_RE.match(rec["cve"] or ""):
        return "advisory", "advisory-only bulletin, no CVE identifier"

    if rec["cna"] and rec["cna"] != "Microsoft" and names:
        if all(any(test(n) for _, test in PASSTHROUGH_TESTS) for n in names):
            return "passthrough", "third-party product only"

    if rec["exploited"] or rec["publicly_disclosed"]:
        return "exploited_disclosed", None

    # Explicit "No" only. An absent or unexpected value is NOT treated as
    # already-fixed cloud infrastructure; it stays in and is flagged.
    car = (rec["customer_action_required"] or "").strip().lower()
    if car == "no":
        return "no_customer_action", None

    # Only when denial of service is the SOLE impact. A Critical Hyper-V
    # guest-to-host escape carrying a secondary DoS label must not be
    # discarded as a DoS.
    if rec["impacts"] and set(rec["impacts"]) == {"Denial of Service"}:
        return "denial_of_service", None

    if MOBILE_RE.search(blob) or (names and all(MOBILE_RE.search(n) for n in names)):
        return "mobile", None

    if VSCODE_RE.search(blob):
        return "vscode", None

    # Microsoft-authored Edge. Chromium code is already gone as pass-through
    # and an exploited Edge entry was claimed further up, so what reaches
    # here is Microsoft's own, delivered by browser auto-update. Mobile is
    # tested first, so "Microsoft Edge for Android" stays mobile.
    #
    # Boundary-safe and anchored on the full product name, NOT the substring
    # "edge": an earlier draft matched any component containing "edge" and
    # swallowed "Azure IoT Edge" and "Azure Stack Edge", dropping them out of
    # the funnel entirely while double-counting mobile and exploited Edge
    # entries on the Edge line.
    if EDGE_PRODUCT_RE.search(rec["component"] or ""):
        return "microsoft_edge", None

    # Antimalware engine and platform only. Judge by tag: no field in the
    # record confirms automatic delivery, and these do NOT carry "no customer
    # action required" -- an organisation distributing engine updates itself
    # still has to push them. Defender Firewall, Defender for Endpoint and
    # Defender for Identity are ordinary Windows components and stay out.
    if DEFENDER_RE.search(rec["component"] or ""):
        return "defender", None

    if not rec["vector"]:
        return "missing_cvss", None

    if rec["severity"] not in ("Critical", "Important"):
        return "remainder", None

    return ("network" if rec["av"] in ("N", "A") else "local"), None


def vuln_type(rec):
    if rec["cwe_id"] in MEMORY_SAFETY_CWES or rec["cwe_id"] in CONCURRENCY_CWES:
        return TYPE_MEMORY
    return TYPE_COMMON


# ---------------------------------------------------------------------------
# Data-quality flags -- mechanical checks on Microsoft's published data
#
# Every check here is mechanical: it compares two fields Microsoft published
# and fires when they cannot both be true, or when a field that should be
# present is absent. None of them encodes a view about what Microsoft ought
# to have concluded. A defect found here is a defect in one revision of one
# document and is usually corrected in a later revision of the same
# document, which is why the report states these as the current state of
# the data rather than as a settled property of the vulnerability.
# ---------------------------------------------------------------------------

# "According to the CVSS metric, the attack complexity is high (AC:H)" and
# its siblings. Matches the metric token itself rather than the sentence, so
# a reworded preamble still trips it.
FAQ_CVSS_METRIC_RE = re.compile(r"\b(?:AV|AC|PR|UI|S|C|I|A):[A-Z]\b")

# The literal placeholder Microsoft's description template emits when its
# weakness-name lookup fails.
DESC_NO_CWE_RE = re.compile(r"\bno cwe for this issue\b", re.I)

# Impacts that map onto exactly one CVSS impact metric, so a record stating
# the impact and scoring that metric None contradicts itself. Spoofing is
# absent on purpose; see the note at the check itself.
IMPACT_REQUIRES_METRIC = {
    "Information Disclosure": "C",
    "Tampering": "I",
    "Denial of Service": "A",
}


def quality_flags(rec):
    flags = []
    faq = " ".join(rec["faqs"])
    desc = rec["description"] or ""

    # Two different problems, previously reported as one. A record can state
    # a score with no vector, and a record can state neither.
    if not rec["vector"] and rec["base_score"] is None:
        flags.append("no_cvss_scoreset")
    elif not rec["vector"]:
        flags.append("no_cvss_vector")
    # A BaseScore that will not parse leaves base_score None while the vector
    # survives, so the entry is categorised normally but drops out of every
    # score gate. Every other data problem here raises a flag; so does this.
    if rec.get("unparseable_base") or (rec["vector"] and rec["base_score"] is None):
        flags.append("base_score_unparseable")
    if not rec["cwe_id"]:
        flags.append("no_cwe")
    if not rec["acknowledgments"]:
        flags.append("no_acknowledgment")
    if not rec["faqs"]:
        flags.append("no_faq")
    if not rec["description"]:
        flags.append("no_description")
    if any(n.startswith("[unmapped:") for n in rec["products"]):
        flags.append("unmapped_product_id")
    if len(rec["severities_raw"]) > 1:
        flags.append("severity_varies_by_product")
    if len(rec["distinct_base_scores"]) > 1:
        flags.append("score_varies_by_product")
    if rec["distinct_vector_count"] > 1:
        flags.append("vector_varies_by_product")
    if rec["exploit_status_count"] > 1:
        flags.append("exploit_status_varies_by_product")

    car = (rec["customer_action_required"] or "").strip().lower()
    if car not in ("yes", "no"):
        flags.append("customer_action_required_unclear")

    for suffix in IMPACT_SUFFIXES:
        if rec["title"].endswith(suffix + " Vulnerability"):
            if rec["impacts"] and suffix not in rec["impacts"]:
                flags.append("title_impact_mismatch")
            break

    if rec["av"] == "L" and re.search(r"over a network", desc, re.I):
        flags.append("desc_network_but_vector_local")
    if rec["av"] == "N" and re.search(r"\blocally\b", desc, re.I):
        flags.append("desc_local_but_vector_network")

    if rec["ui"] == "N" and re.search(
            r"convince|entice|persuade|open a specially crafted", faq, re.I):
        flags.append("ui_none_but_faq_describes_user_action")
    if rec["ui"] == "R" and re.search(
            r"no user interaction|without user interaction", faq, re.I):
        flags.append("ui_required_but_faq_says_none")

    if rec["pr"] == "N" and re.search(
            r"\ban? authenticated attacker|\ban authorized attacker",
            faq + " " + desc, re.I):
        flags.append("pr_none_but_text_says_authenticated")
    if rec["pr"] in ("L", "H") and re.search(
            r"\ban? unauthenticated attacker|\ban unauthorized attacker",
            desc, re.I):
        flags.append("pr_required_but_desc_says_unauthenticated")

    stems = defaultdict(set)
    for f in rec["faqs"]:
        if "?" in f:
            stem, _, body = f.partition("?")
            stems[stem.strip().lower()].add(body.strip())
    if any(len(v) > 1 for v in stems.values()):
        flags.append("contradictory_duplicate_faq")

    if rec["exploited"] and rec["vector"] and "/E:U" in rec["vector"]:
        flags.append("exploited_but_temporal_says_unproven")

    bs = rec["base_score"]
    if bs is not None and rec["severity"]:
        if (bs >= GATES["divergence_high"]
                and rec["severity"] == "Important") or \
           (bs < GATES["divergence_low"]
                and rec["severity"] == "Critical"):
            flags.append("severity_vs_score_divergence")

    # MSRC's FAQ boilerplate is generated from the score, so a FAQ that
    # quotes a CVSS metric by name proves a vector existed when the advisory
    # was written. A published record with no vector and such a FAQ is a
    # different defect from a record Microsoft never scored: the vector was
    # lost between authoring and publication, which usually means a later
    # revision of the same document will carry it. The quoted metrics are
    # also the only reachability information such a record holds.
    if not rec["vector"] and FAQ_CVSS_METRIC_RE.search(faq):
        flags.append("faq_cites_absent_cvss")

    # Microsoft's description template fills the weakness name from the CWE
    # field. When that lookup fails it emits its literal placeholder, so the
    # description names no weakness at all -- e.g. "No cwe for this issue in
    # Azure Managed Grafana allows an unauthorized attacker to elevate
    # privileges over a network" on a record whose CWE field reads CWE-918.
    #
    # NO `rec["cwe_id"] and` guard, as of 4.1. The guard was here on the
    # reasoning that a record with no CWE already raises no_cwe, so flagging
    # both would file one gap under two names. That was wrong: they are two
    # different defects. no_cwe says Microsoft published no weakness class.
    # This says the DESCRIPTION is a nonsense sentence a reader sees. A
    # missing CWE does not tell you the prose is broken, and three October
    # 2026 records -- CVE-2026-96044, CVE-2026-105008 and CVE-2026-108131 --
    # had exactly that shape and went unflagged here. Dropping the guard
    # takes October from 1 to 4; November stays 4 and July 0.
    if DESC_NO_CWE_RE.search(desc):
        flags.append("description_template_failure")

    # A stated impact the vector denies outright. Only the three impacts that
    # map onto exactly one CVSS impact metric are tested, and only when
    # EVERY stated impact is contradicted -- a record carrying a second,
    # untested impact may be scored on that one instead.
    #
    # Spoofing is deliberately NOT tested, though it maps onto integrity.
    # Microsoft scores a credential-leaking spoofing flaw C:H/I:N as a
    # matter of routine, treating the disclosure as the impact and the
    # impersonation as its consequence: 15 entries across July, October and
    # November 2026 are scored exactly C:H/I:N, and 16 are I:N. Flagging a convention that heavily
    # would make the flag worthless and would not be evidence of an error.
    # The cost is real and should be understood rather than forgotten:
    # CVE-2026-124194, November's only exploited entry, is a Spoofing record
    # scored C:H/I:N/A:N whose CWE describes a missing UI warning and whose
    # FAQ describes an NTLMv2 hash leak -- three fields disagreeing about
    # what the bug is -- and this flag does not catch it.
    imps = rec["impacts"] or []
    if rec["vector"] and imps and all(i in IMPACT_REQUIRES_METRIC
                                      for i in imps):
        if all(metric(rec, IMPACT_REQUIRES_METRIC[i]) == "N" for i in imps):
            flags.append("impact_vs_vector_mismatch")

    return flags


# ---------------------------------------------------------------------------
# Verification
#
# There is NO entry-count plausibility check. Version 1.0 had one; it fired
# spuriously on perfectly good files. Monthly volume has changed too far too
# fast for any threshold to carry information. Do not reintroduce it.
#
# Only two conditions STOP the run: an "Early" preview document, and a
# month mismatch against --expect. Everything else is a warning. The skill
# prose must say the same.
# ---------------------------------------------------------------------------


def verify_document(doc, expected_slug=None):
    out = {"ok": True, "problems": [], "warnings": []}
    title = doc.get("title") or ""

    if re.search(r"\bEarly\b", title, re.I):
        out["ok"] = False
        out["problems"].append(
            "DocumentTitle contains 'Early' (%r). This is the "
            "pre-Patch-Tuesday preview document, not the monthly release. "
            "Re-download." % title)

    # The month check is a STOP condition, so it must not be reachable only
    # when the date parses. Previously the slug comparison lived inside both
    # `if ird:` and the try, so a document with a missing or unparseable
    # InitialReleaseDate passed --expect silently and a wrong-month report
    # was written with exit 0.
    ird = doc.get("InitialReleaseDate")
    slug = None
    if ird:
        try:
            d = datetime.date.fromisoformat(ird[:10])
            slug = "%d-%s" % (d.year, MONTH_ABBR[d.month])
            pt = patch_tuesday(d.year, d.month)
            if d != pt:
                out["warnings"].append(
                    "InitialReleaseDate %s is not the second Tuesday of its "
                    "month (%s). Out-of-band or revised release? This is a "
                    "warning, not a stop condition." % (d, pt))
        except ValueError:
            out["warnings"].append(
                "InitialReleaseDate %r is not parseable." % ird)
    else:
        out["warnings"].append("No InitialReleaseDate in the document.")

    # Fall back to the document's own identification, which carries the same
    # slug Microsoft uses in the download URL.
    if slug is None:
        slug = doc.get("id")

    if expected_slug:
        if slug is None:
            out["ok"] = False
            out["problems"].append(
                "%s was requested but the document states neither a "
                "parseable InitialReleaseDate nor an Identification/ID, so "
                "the month cannot be confirmed. Re-download." % expected_slug)
        elif slug != expected_slug:
            out["ok"] = False
            out["problems"].append(
                "Document is for %s but %s was requested."
                % (slug, expected_slug))
    return out


# ---------------------------------------------------------------------------
# Selections.
#
# These OVERLAP by design. They answer different questions, and an entry
# qualifying for two is a signal rather than a duplication. An earlier
# version made them mutually exclusive, which meant the broad first
# selection claimed entries the narrow third one existed to surface.
# ---------------------------------------------------------------------------


_WATCHLIST_MATCH = {}


def watchlist_area(component):
    """The watchlist functional area a component tag falls in, or None.

    Boundary-safe, like the other two curated lists. An unbounded substring
    test filed "Concentrator" under identity infrastructure (via "Entra")
    and a UDF filesystem driver under file and storage services (via
    "DFS"), and the functional area is a published column in two tables.
    Compiled on first use so this can sit above _term_matcher.
    """
    if not component:
        return None
    if not _WATCHLIST_MATCH:
        _WATCHLIST_MATCH.update((area, _term_matcher(terms))
                                for area, terms in WATCHLIST.items())
    for area in WATCHLIST:
        if _WATCHLIST_MATCH[area].search(component):
            return area
    return None


def _preview_pane(rec):
    m = re.search(
        r"preview pane an attack vector for this vulnerability\?\s*(Yes|No)",
        " ".join(rec["faqs"]), re.I)
    return m.group(1).upper() if m else None


def preview_rce(rows):
    """Content parsed without a click: Microsoft's own preview-pane FAQ
    answering Yes, or a FAQ narrating a reading-pane trigger.

    Takes the row set as an argument. The v3 `selections()` version below
    runs over VECTOR_GROUPS, which silently requires Critical or Important
    severity because `categorise` sends everything else to `remainder`
    first. That made "no severity restriction" false for this arm of the
    zero-click union, contrary to the published methodology, and it would
    have dropped a Moderate preview-pane RCE without a trace.
    """
    return [r for r in rows
            if r["av"] == "N" and r["ui"] == "N"
            and "Remote Code Execution" in r["impacts"]
            and (_preview_pane(r) == "YES"
                 or READING_PANE_NARRATION.search(" ".join(r["faqs"])))]


def vm_escape(rows):
    """A virtualisation component with a scope change.

    No score floor and no severity restriction, which is why this takes the
    row set rather than reading the VECTOR_GROUPS-based selection.
    """
    return [r for r in rows
            if r["component"] and VM_COMPONENT_MATCH.search(r["component"])
            and r["scope"] == "C"]


def attention_rows(rows):
    """Network-reachable, at or above the attention floor, of a more
    commonly exploited type, Critical or Important.

    One definition, used by both the rendered table and the figures in
    --full-data. Those previously came from two different expressions over
    two different row sets and could disagree with each other.
    """
    out = []
    for r in rows:
        if r["av"] != "N" or r["vuln_type"] != TYPE_COMMON:
            continue
        if r["severity"] not in ("Critical", "Important"):
            continue
        # Until 4.1 a single floor applied. The section is nominally blind to
        # privileges, but every entry it selected in both months checked was
        # PR:N, because Microsoft does not score authenticated network flaws
        # at 9.0 or above -- so a table promising what warrants particular
        # attention structurally could not hold an authenticated entry. The
        # lower floor applies only where Microsoft itself rates the entry
        # Critical, which in July 2026 admitted exactly four records, all four
        # on the author's own priority list, and in October 2026 admitted
        # none.
        floor = (GATES["attention_floor_auth_critical"]
                 if r["pr"] == "L" and r["severity"] == "Critical"
                 else GATES["attention_floor"])
        if (r["base_score"] or 0) >= floor:
            out.append(r)
    return out


def selections(records):
    body = [r for r in records if r["category"] in VECTOR_GROUPS]
    out = {}

    out["attention"] = attention_rows(report_body(records))

    numeric = [r for r in body
               if r["category"] == "network"
               and (r["base_score"] or 0) >= GATES["established_floor"]
               and r["ui"] == "N" and r["pr"] in ("N", "L")]
    out["under_fire"] = [r for r in numeric if watchlist_area(r["component"])]
    out["under_fire_residual"] = [r for r in numeric
                                  if not watchlist_area(r["component"])]

    # Both of these run over the whole main body, not VECTOR_GROUPS: each
    # is documented as carrying no severity restriction.
    full_body = report_body(records)
    out["preview_rce"] = preview_rce(full_body)
    out["vm_escape"] = vm_escape(full_body)
    return out


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Input handling.
#
# The XML is DATA, never instructions. Nothing in the file is executed,
# interpreted as a command, or followed as guidance -- it is parsed for the
# fields the report needs and nothing else.
#
# Two concrete defences, because Python's stdlib parser is not safe against
# either by default:
#
#   * A DOCTYPE or ENTITY declaration is rejected outright. Entity expansion
#     is live in xml.etree: a nine-line file with nested entity definitions
#     expands to tens of thousands of characters, and the nesting can be made
#     deep enough to exhaust memory. There is no legitimate DOCTYPE in an
#     MSRC CVRF document, so refusing is free.
#   * A size ceiling, so a mirror serving a multi-gigabyte file cannot stall
#     the run before parsing even begins.
#
# Neither defence makes a hostile file safe to trust. The project assumes the
# file came from Microsoft's own endpoint, as the instructions say; these
# checks exist so that a mistake is a clean refusal rather than a hang.
# ---------------------------------------------------------------------------
MAX_INPUT_BYTES = 256 * 1024 * 1024
# Matched against text, not bytes. The byte version missed UTF-16 entirely:
# "<!DOCTYPE" is 3C 00 21 00 ... there, so the scan found nothing while
# ElementTree parsed the file happily and substituted declared entities into
# reported values. UTF-16 is not exotic on the target platform -- PowerShell
# 5.1's Out-File writes UTF-16LE by default -- so a user could land there by
# accident with the guard silently off.
_DOCTYPE_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.I)

# Encodings a well-formed XML file may use that are not ASCII-compatible.
# Each chunk is decoded with errors="replace" before scanning: a decode
# failure must not be able to skip the check.
_SCAN_ENCODINGS = ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le",
                   "utf-32-be")


def _declares_doctype(blob):
    """True when any plausible decoding of these bytes declares a DOCTYPE or
    an ENTITY. Decoding every candidate costs about 3.4 of the 4.0 seconds
    taken to read the 38 MB October 2026 document -- substantially more than
    the "few hundred milliseconds" this comment used to claim, and still
    the right trade, because it removes a whole class of bypass."""
    for enc in _SCAN_ENCODINGS:
        if _DOCTYPE_RE.search(blob.decode(enc, "replace")):
            return True
    return False


class InputRefused(Exception):
    """The input file was refused before parsing."""


def read_xml(path):
    """Read and sanity-check the file, then parse it. Returns the root."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise InputRefused("cannot read %s: %s" % (path, exc))
    if size > MAX_INPUT_BYTES:
        raise InputRefused(
            "%s is %.1f MB, above the %.0f MB ceiling. An MSRC CVRF document "
            "is a few megabytes; refusing to parse this."
            % (path, size / 1048576.0, MAX_INPUT_BYTES / 1048576.0))
    # The WHOLE file, in chunks with an overlap, not just the first 64KB.
    # A declaration preceded by enough leading comment to push it past a
    # fixed window slipped through, and entity substitution was live: a
    # probe file had its DocumentTitle rewritten by a declared entity. The
    # overlap is what stops a declaration straddling a chunk boundary from
    # being missed.
    # 64 bytes was enough for a UTF-8 declaration straddling a boundary.
    # UTF-32 uses four bytes per character, so the same declaration needs
    # four times the window; 256 covers it with room to spare.
    overlap = 256
    with open(path, "rb") as fh:
        tail = b""
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            if _declares_doctype(tail + chunk):
                raise InputRefused(
                    "%s contains a DOCTYPE or ENTITY declaration. A genuine "
                    "MSRC CVRF document has neither, and entity expansion is "
                    "an available denial-of-service vector. Refusing to "
                    "parse this file. Download it again from Microsoft's own "
                    "endpoint." % path)
            tail = chunk[-overlap:]
    try:
        return ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise InputRefused("%s is not well-formed XML: %s" % (path, exc))


def run(path, expected_slug=None):
    root = read_xml(path)
    pm = product_map(root)
    doc = parse_document(root)

    records, seen = [], Counter()
    for v in root.findall("vuln:Vulnerability", NS):
        rec = parse_vuln(v, pm)
        if not rec["cve"]:
            continue
        seen[rec["cve"]] += 1
        rec["category"], rec["category_note"] = categorise(rec)
        rec["vuln_type"] = vuln_type(rec)
        rec["flags"] = quality_flags(rec)
        records.append(rec)
    dupes = [c for c, n in seen.items() if n > 1]
    for rec in records:
        if rec["cve"] in dupes:
            rec["flags"].append("duplicate_cve_id")

    verify = verify_document(doc, expected_slug)
    by_cat = Counter(r["category"] for r in records)
    body = [r for r in records if r["category"] in MAIN_BODY]
    vec = [r for r in records if r["category"] in VECTOR_GROUPS]
    ms = [r for r in records if r["category"] not in NOT_MS_VULN]

    counts = {
        "total_entries": len(records),
        "microsoft_authored": len(ms),
        "by_category": dict(by_cat),
        "main_body": len(body),
        "vector_groups": len(vec),
        "duplicate_cve_ids": dupes,
        # Counted over Microsoft-authored entries only, so these can never
        # report entries the exploited/disclosed table does not list.
        "exploited": [r["cve"] for r in ms if r["exploited"]],
        "publicly_disclosed": [r["cve"] for r in ms if r["publicly_disclosed"]],
        "impacts_main_body": Counter(
            i for r in body for i in r["impacts"]).most_common(),
        "severity_all_microsoft": dict(Counter(r["severity"] for r in ms)),
    }
    for cat in VECTOR_GROUPS:
        sub = [r for r in records if r["category"] == cat]
        counts[cat + "_by_severity"] = dict(Counter(r["severity"] for r in sub))
        counts[cat + "_by_type"] = dict(Counter(
            "%s / %s" % (r["severity"], r["vuln_type"]) for r in sub))
        counts[cat + "_components"] = Counter(
            r["component"] or "[no tag]" for r in sub).most_common(6)

    flags = defaultdict(list)
    for r in records:
        if r["category"] in NOT_MS_VULN:
            continue
        for f in r["flags"]:
            flags[f].append(r["cve"])

    return {"document": doc, "verify": verify, "counts": counts,
            "flags": dict(flags), "records": records,
            "selections": selections(records), "version": VERSION,
            "report": report_tables(records, doc, verify),
            "cwe_set_version": CWE_SET_VERSION}



# ---------------------------------------------------------------------------
# v3.0 ADDITIONS -- report data for the single-report structure.
#
# Everything below feeds the report the model assembles; the v2 report
# generator above is retained unchanged so --markdown still works.
#
# MAINTAINER'S JUDGEMENT applies to both curated lists below. Substring
# matching against Microsoft's component tag, because Microsoft fragments
# functional areas across many component names.
# ---------------------------------------------------------------------------

# Components commonly exposed at the network edge. Used ONLY by the
# zero-click entry selection. TODO(v3): eleven of these terms have never
# been seen in a real MSRC record -- they are from the maintainer's memory
# of tag wording and need confirming against --analyst tag output:
# FTP, Telnet Server, Network Policy Server, NPS, Web Application Proxy,
# Entra Connect, KDC Proxy, Internet Information Services, IIS, QUIC, SNMP,
# Power BI Report Server, Reporting Services.
EDGE_EXPOSURE = [
    # mail and collaboration
    "Exchange Server", "SharePoint", "Skype for Business",
    # remote access and VPN
    "Routing and Remote Access", "Secure Socket Tunneling", "IKE Extension",
    "Remote Desktop Services", "Remote Desktop Protocol",
    "Remote Desktop Gateway", "Remote Desktop Licensing",
    "Windows Remote Desktop", "OpenSSH", "FTP", "Telnet Server",
    # Identity services at the edge. These are the identity components whose
    # job is to sit at or near the perimeter, so they stay here as well as on
    # IDENTITY_COMPONENTS -- an entry matching both appears in both sections,
    # which is intended. AD FS is the clearest case: Microsoft's component tag
    # does not distinguish the Internet-facing proxy role from the internal
    # federation server, so assuming internal-only would be wrong half the
    # time. "Certificate Services" is deliberately NOT here: AD CS is internal
    # PKI and belongs to the identity selection alone.
    "Federation Services", "Web Application Proxy", "Entra Connect",
    "Online Certificate Status", "KDC Proxy",
    "Network Policy Server", "NPS",
    # protocol stacks present on any exposed host
    "TCP/IP", "HTTP.sys", "Schannel", "Internet Information Services",
    "IIS", "QUIC", "SNMP",
    # DNS
    "Windows DNS", "Role: DNS Server",
    # data and application servers
    "SQL Server", "Dynamics 365", "Power BI Report Server",
    "Reporting Services",
    # file and inbound-content services
    "SMB Server", "srvnet", "Fax",
    # Added in 4.1 after a hand comparison against the author's own July 2026
    # priority list found nine entries that satisfied every numeric condition
    # of the zero-click gate and were excluded only because Microsoft's
    # component tag was spelled differently from anything above. "Dynamics
    # NAV" is the clearest: the list already carried "Dynamics 365" while
    # Microsoft tagged a 9.8 unauthenticated RCE "Microsoft Dynamics NAV".
    # "RDP" likewise, against the existing "Remote Desktop Protocol".
    # "Reliable Multicast" and "RMCAST" are inert at the time of writing --
    # the one observed entry is excluded by the hard-memory test, not by this
    # list -- and are included for the next one that is not AC:H.
    "Dynamics NAV", "RDP", "DHCP Server", "Message Queuing",
    "Server Network driver", "Reliable Multicast", "RMCAST",

    # Azure Front Door is a reverse proxy and web application firewall whose
    # entire function is to sit on the public Internet in front of an origin,
    # and it was absent from this list until 4.1. November 2026's
    # CVE-2026-118742 -- 8.6, AV:N, PR:N, UI:N, elevation of privilege --
    # could not reach the zero-click gate for want of this term. It appears
    # in the Deep Dive's component table either way, so the omission was
    # visible but not obvious.
    #
    # Application Gateway, API Management and Traffic Manager are the
    # obvious neighbours and are deliberately NOT added: none has been
    # tested against real data, and this list has a demonstrated
    # false-positive problem -- the bare term "SQL Server" matches the JDBC
    # and ODBC client drivers and SQL Server Management Studio. Adding
    # untested family terms is how that happened.
    "Azure Front Door",

    # Added in 4.1.2 after CVE-2026-142748 ("NemesIIS") -- a 9.8 CWE-94 code
    # injection in the ASP.NET runtime compilation pipeline, unauthenticated
    # and requiring no user interaction, added to CISA KEV the day after
    # release -- satisfied every numeric condition of the zero-click gate
    # and was excluded only because Microsoft tagged the component ".NET
    # Framework", which was on no list here.
    #
    # The bare term ".NET" was considered and rejected: across the five
    # documents available at the time of writing it admits nine entries,
    # only one of them Critical, which is the low-importance volume that
    # kept .NET off this list in the first place. ".NET Framework" admits
    # two across the same five documents, one of which is CVE-2026-142748.
    # That distinction -- the specific framework tag rather than the family
    # prefix -- is the whole reason these terms are now here.
    #
    # Measured cost of both terms together against the shipped 4.1.1 gates:
    # four added entries to the narrow zero-click selection and three to the
    # wide one, across Jul, Sep r310, Oct, Nov and Dec 2026.
    #
    # Note what "ASP.NET" actually reaches: the only component tags either
    # term matches in those documents are ".NET Framework" and "ASP.NET
    # Core". ASP.NET Core is NOT affected by CVE-2026-142748 -- it is here
    # on its own merits as a web framework that terminates Internet traffic,
    # and the entries it admits are HTTP request smuggling and password
    # recovery weaknesses. The term that catches NemesIIS is ".NET
    # Framework".
    ".NET Framework", "ASP.NET",
]

# Client-side tags that would otherwise match a term above. A client
# connecting out to a hostile server is not initial entry.
EDGE_EXCLUDE = re.compile(
    r"Remote Desktop Client|SMB Client|Telnet Client|OLE DB provider", re.I)

# Identity and authentication components. Used ONLY by the identity
# selection. Deliberately includes the internal-by-design services that
# EDGE_EXPOSURE excludes (Kerberos, Netlogon, AD DS, LSASS), because what
# matters here is what an attacker gets, not where it is exposed.
# TODO(v3): this list is new and has been exercised against one month only.
IDENTITY_COMPONENTS = [
    "Active Directory", "AD DS", "AD CS", "AD FS", "Certificate Services",
    "Kerberos", "NTLM", "Netlogon", "LSASS", "Local Security Authority",
    "Credential", "Entra", "Identity", "Federation", "Authentication",
    # Both terms, deliberately. The bare "KDC" that stood here until 4.1 did
    # not match Microsoft's "Windows Key Distribution Center" tag at all --
    # the acronym is not in it -- so the domain controller's own KDC was
    # absent from this list. It did match "Windows KDC Proxy Service
    # (KPSSVC)", which is the only reason the Proxy was ever on the list.
    # Replacing one term with the other therefore fixed one omission and
    # created another; the fixtures caught it.
    #
    # "Key Distribution" and not "Key Distribution Cent": the matcher is
    # boundary-anchored, so a term truncated mid-word matches nothing at
    # all. The short form catches Center and Centre alike without relying
    # on which spelling Microsoft uses. "KDC Proxy" is also on the
    # edge-exposure list, for a different reason.
    "Windows Hello", "Key Distribution", "KDC Proxy",
    "LDAP", "Security Account",
]

# Impacts that constitute entry or a step directly enabling it.
ENTRY_IMPACTS = {"Remote Code Execution", "Elevation of Privilege",
                 "Security Feature Bypass"}

# Matched ONLY against Microsoft's answer to "what type of information could
# be disclosed", never the whole record. A whole-record match pulls in
# memory-read disclosures on incidental wording.
CRED_TERMS = re.compile(
    r"credential|password|hash|NTLM|token|secret|private key|ticket", re.I)
INFO_TYPE_FAQ = re.compile(
    r"what (?:type|kind) of information could be disclosed[^?]*\?\s*(.*)",
    re.I)

SCORE_BINS = [
    ("10.0", lambda s: s == 10.0),
    ("9.8 - 9.9", lambda s: 9.8 <= s < 10.0),
    ("9.5 - 9.7", lambda s: 9.5 <= s < 9.8),
    ("9.0 - 9.4", lambda s: 9.0 <= s < 9.5),
    ("8.5 - 8.9", lambda s: 8.5 <= s < 9.0),
    ("8.0 - 8.4", lambda s: 8.0 <= s < 8.5),
    ("7.0 - 7.9", lambda s: 7.0 <= s < 8.0),
    ("Below 7.0", lambda s: s < 7.0),
]

# Every flag name the script emits. Kept here so the split below can be
# checked against reality rather than against memory: an earlier draft of
# STRUCTURAL_FLAGS invented ten names that quality_flags() never appends, so
# real structural defects were filed as textual and the report would have
# called a broken release clean. Names below are copied from the
# flags.append() calls in quality_flags() plus duplicate_cve_id, which the
# driver appends. If you add a flag, add it here too -- anything emitted and
# not listed shows up under quality["unclassified"] rather than vanishing.
ALL_FLAGS = {
    "base_score_unparseable", "contradictory_duplicate_faq",
    "customer_action_required_unclear", "desc_local_but_vector_network",
    "desc_network_but_vector_local", "description_template_failure",
    "duplicate_cve_id",
    "exploit_status_varies_by_product",
    "exploited_but_temporal_says_unproven", "faq_cites_absent_cvss",
    "impact_vs_vector_mismatch",
    "no_acknowledgment",
    "no_cvss_scoreset", "no_cvss_vector", "no_cwe", "no_description",
    "no_faq",
    "pr_none_but_text_says_authenticated",
    "pr_required_but_desc_says_unauthenticated", "score_varies_by_product",
    "severity_varies_by_product", "severity_vs_score_divergence",
    "title_impact_mismatch", "ui_none_but_faq_describes_user_action",
    "ui_required_but_faq_says_none", "unmapped_product_id",
    "vector_varies_by_product",
}

# Flags that bear on whether the RECORDS are sound, as opposed to whether
# Microsoft's prose contradicts itself. Only these feed the opening health
# sentence; the rest are appendix material, because they fire on ordinary
# releases and would make every month read as malformed.
#
# The per-product variance flags are structural: they describe the shape of
# Microsoft's data (one CVE carrying several different scores, vectors,
# severities or exploitation statuses), not a contradiction in its prose.
#
# faq_cites_absent_cvss is structural rather than textual. It is not a
# disagreement in Microsoft's prose: it is evidence that the metrics needed
# to place the record existed and were not published, which is a statement
# about the record's soundness. It is a subset of the union of
# no_cvss_scoreset and no_cvss_vector -- it fires whenever a vector is
# absent, with or without a published BaseScore -- so it is named by record
# for the same reason those are.
STRUCTURAL_FLAGS = {
    "no_cvss_scoreset", "no_cvss_vector", "base_score_unparseable",
    "faq_cites_absent_cvss",
    "unmapped_product_id",
    "customer_action_required_unclear", "duplicate_cve_id",
    "severity_varies_by_product", "score_varies_by_product",
    "vector_varies_by_product", "exploit_status_varies_by_product",
}

assert STRUCTURAL_FLAGS <= ALL_FLAGS, (
    "STRUCTURAL_FLAGS names flags the script never emits: %s"
    % sorted(STRUCTURAL_FLAGS - ALL_FLAGS))

# Flags that earn an asterisk beside an individual vulnerability in a report
# table. Scope settled 2026-09-17: the flags that mean Microsoft contradicts
# ITSELF about how the vulnerability behaves, not the flags that mean the
# record is merely thin. Gaps -- no acknowledgment, no FAQ, no CWE -- are
# absences rather than contradictions, and starring them would put an
# asterisk on a large share of every release.
#
# exploited_but_temporal_says_unproven is deliberately NOT here. It is a
# contradiction, but it can only fire on exploited entries, which are handled
# in their own section, and it has not been reviewed for this use.
#
# impact_vs_vector_mismatch and description_template_failure are deliberately
# NOT here either. Both are real contradictions, and both were added in 4.1
# and counted rather than asterisked so that a new check cannot change what
# the asterisk has meant since 2026-09-17 before anyone has seen a few
# months of it firing. Revisit once there is a run of releases to judge by.
CONTRADICTION_FLAGS = {
    "pr_none_but_text_says_authenticated",
    "pr_required_but_desc_says_unauthenticated",
    "ui_none_but_faq_describes_user_action",
    "ui_required_but_faq_says_none",
    "desc_network_but_vector_local",
    "desc_local_but_vector_network",
    "contradictory_duplicate_faq",
    "severity_vs_score_divergence",
    "title_impact_mismatch",
}

assert CONTRADICTION_FLAGS <= ALL_FLAGS, (
    "CONTRADICTION_FLAGS names flags the script never emits: %s"
    % sorted(CONTRADICTION_FLAGS - ALL_FLAGS))

ASTERISK_NOTE = (
    "As currently published, MSRC's bulletin on this vulnerability is "
    "self-contradictory, confusing, and/or erroneous in one or more "
    "important respects. Defects of this kind are usually corrected in a "
    "later revision of the same document."
)


def asterisked(rec):
    """True when this record's own text or scoring contradicts its published
    vector or severity, and the row therefore carries an asterisk."""
    return bool(set(rec["flags"]) & CONTRADICTION_FLAGS)

AV_NAMES = {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}
PR_NAMES = {"N": "None", "L": "Low", "H": "High"}


def _term_matcher(terms):
    """Compile curated terms with letter boundaries on both sides.

    Plain substring matching is unsafe for short terms: "Entra" is a
    substring of "Central" and of "Concentrator", "IIS" and "NPS" and "FTP"
    and "QUIC" are short enough to appear inside longer words, and a future
    Microsoft component name could collide silently. Boundaries are on
    LETTERS only, so punctuation still matches -- "srvnet" hits
    "srvnet.sys", "Certificate Services" hits "...Certificate Services
    (AD CS)". Note the deliberate consequence: "FTP" no longer matches
    "SFTP"; SFTP on Windows is OpenSSH's sftp-server and is covered by the
    OpenSSH term."""
    return re.compile(
        "|".join(r"(?<![A-Za-z])%s(?![A-Za-z])" % re.escape(t)
                 for t in terms), re.I)


EDGE_MATCH = _term_matcher(EDGE_EXPOSURE)
IDENTITY_MATCH = _term_matcher(IDENTITY_COMPONENTS)
# The virtualisation component family, boundary-matched for the same reason
# as the curated lists. "Hyper-V" alone was the whole list until 4.1, which
# missed CVE-2026-57092 -- a 9.9 use-after-free that Microsoft's own FAQ
# describes as running code in a guest and gaining privileges on the host
# past the guest boundary -- because Microsoft tagged it "Windows VMSwitch".
# Not included: VHD Miniport Driver and Container Isolation FS Filter Driver
# (every instance observed is S:U, so they never reach the gate), and
# Virtualization-Based Security (VBS) Enclave (a different isolation
# boundary; folding it in would make the category mean two things).
VM_COMPONENT_MATCH = _term_matcher(("Hyper-V", "VMSwitch"))


def edge_exposed(component):
    """True when the component tag is on the curated edge list."""
    if not component or EDGE_EXCLUDE.search(component):
        return False
    return bool(EDGE_MATCH.search(component))


def identity_component(component):
    if not component:
        return False
    return bool(IDENTITY_MATCH.search(component))


def credential_leak(rec):
    """Credential-class information disclosure, judged ONLY on Microsoft's
    'what type of information' FAQ answer."""
    for f in rec["faqs"]:
        m = INFO_TYPE_FAQ.search(f)
        if m:
            return bool(CRED_TERMS.search(m.group(1)))
    return False


def report_body(records):
    """The set of concern to the report. Everything the v3 funnel sets
    aside is excluded: pass-through, exploited/disclosed (covered once at
    the top), cloud no-customer-action, mobile, VS Code, Microsoft-authored
    Edge, and denial-of-service-only entries.

    MAIN_BODY, not VECTOR_GROUPS. The two extra categories -- `remainder`
    (Moderate or low severity) and `missing_cvss` -- are part of the body,
    not set aside: the four-bucket table has a row for each, and gating the
    body on VECTOR_GROUPS made both rows permanently empty by construction
    rather than by the data. It also dropped a Moderate non-Edge entry out
    of the funnel entirely, visible on no set-aside line and in no bucket."""
    return [r for r in records if r["category"] in MAIN_BODY]


def edge_entries(records):
    """Microsoft-authored Edge, carved out for its own funnel line.

    A category lookup, not a component scan. Scanning was the bug: it
    matched across categories, so a mobile Edge entry and an exploited Edge
    entry were each counted twice, and it matched the bare substring
    "edge", so Azure IoT Edge left the funnel silently."""
    return [r for r in records if r["category"] == "microsoft_edge"]


def defender_entries(records):
    """Antimalware engine and platform updates. Usually ship outside Patch
    Tuesday, so this is empty most months."""
    return [r for r in records if r["category"] == "defender"]


def _split_by_type(rows):
    return {
        "more_commonly_exploited": [r for r in rows
                                    if r["vuln_type"] == TYPE_COMMON],
        "memory_concurrency": [r for r in rows
                               if r["vuln_type"] == TYPE_MEMORY],
    }


def metric(rec, key):
    """One CVSS base metric from the record's vector, or None."""
    for part in (rec["vector"] or "").split("/"):
        if ":" in part and not part.startswith("CVSS"):
            k, v = part.split(":", 1)
            if k == key:
                return v
    return None


def _hard_memory(rec):
    """The zero-click exclusion: an entry is set aside when it is BOTH of a
    memory or concurrency safety type AND rated high attack complexity.

    Neither condition excludes anything on its own, which is the point. High
    complexity and memory safety are two independent reasons exploitation
    tends to be hard; requiring both before excluding means a logic bug
    survives high complexity and a memory bug survives low complexity.

    This is also the only place in the report where attack complexity is used
    at all. Microsoft's AC ratings have proven unreliable -- Zerologon shipped
    at 8.8 and was revised to 10.0 the same day -- so AC is never a gate on
    its own and never lowers an entry's rank.
    """
    return rec["vuln_type"] == TYPE_MEMORY and metric(rec, "AC") == "H"


def _zero_click_arm_a(rows):
    """Arm A applied to any row set. Factored out so the exploited records
    can be tested against the same criteria as the body -- intersecting the
    body's result with the exploited set returned nothing by construction,
    because the body excludes exploited entries.

    Network vector, no privileges, no user interaction, on a component from
    EDGE_EXPOSURE, and then one of two sub-conditions:

      * an entry-enabling impact with high confidentiality AND high integrity
        impact, scoring at or above the floor; or
      * information disclosure where Microsoft's own "what type of
        information" FAQ names credentials or tokens.

    The credential arm is exempt from the integrity requirement and from the
    floor. A disclosure-only flaw is I:N and A:N by nature and tops out at
    7.5 under these vector conditions, so applying either test to it would
    make the arm dead code.
    """
    out = []
    for r in rows:
        if not (r["av"] == "N" and r["pr"] == "N" and r["ui"] == "N"):
            continue
        if not edge_exposed(r["component"]):
            continue
        # The impact test is a disjunction as of 4.1: an entry-enabling
        # impact, OR any other impact at all where Microsoft rates the entry
        # Critical, denial of service alone excepted.
        #
        # The second path exists because the impact label is the one field
        # these records show to be unreliable. October 2026 held five
        # Spoofing entries meeting every other condition here, including
        # CVE-2026-96252 -- AD FS, 9.1, AC:L, unauthenticated, no user
        # interaction, whose FAQ describes relaying a validly signed SAML
        # response to create a session and obtain tokens. That is initial
        # entry by any reading except the word in the impact field.
        #
        # It is expected to fire rarely: zero added records across July,
        # October and November 2026, because all five of those are rated
        # Important rather than Critical. That is the trade as ruled -- the
        # Critical requirement is what keeps this path narrow, and the five
        # stay out. What it buys is that an impact label Microsoft has not
        # used this way before cannot keep a Critical entry-point flaw out
        # of this list.
        #
        # "Denial of service alone" is the exclusion, not "mentions denial
        # of service". A Critical record labelled both DoS and something
        # else still qualifies; a crash that also achieves something is not
        # a denial-of-service vulnerability. The set comparison matches the
        # funnel's own test for a DoS-only entry, so the two places that
        # decide what DoS-only means cannot drift apart. In practice a
        # DoS-only record is set aside by the funnel long before this gate
        # sees it; the guard states the intent where a reader of the gate
        # will look for it.
        #
        # Everything else is unchanged on both paths: C:H, I:H, the score
        # floor, AV:N, PR:N, UI:N, the edge-exposure list and the
        # hard-memory exclusion above.
        impact_ok = ((set(r["impacts"]) & ENTRY_IMPACTS)
                     or (r["severity"] == "Critical"
                         and set(r["impacts"]) != {"Denial of Service"}))
        standard = (
            impact_ok
            and metric(r, "C") == "H" and metric(r, "I") == "H"
            and (r["base_score"] or 0) >= GATES["zcie_floor"])
        credential = ("Information Disclosure" in r["impacts"]
                      and credential_leak(r))
        if not (standard or credential):
            continue
        if _hard_memory(r):
            continue
        out.append(r)
    return out


def _dedupe(rows):
    """One row per distinct record, ordered by score then component.

    Keyed on the CVE id, the component tag and the score together, not on
    the id alone. Microsoft does occasionally publish two different records
    under one identifier -- the parser raises duplicate_cve_id when it sees
    it -- and keying on the id alone silently dropped the second one from
    every table it belonged in, which is worse than showing both.
    """
    seen, out = set(), []
    for r in sorted(rows, key=lambda r: (-(r["base_score"] or 0),
                                         r["component"] or "", r["cve"])):
        key = (r["cve"], r["component"], r["base_score"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def exploited_disclosed_rows(records):
    """The exploited-or-disclosed category, as a row set the selection
    functions can be applied to."""
    return [r for r in records if r["category"] == "exploited_disclosed"]


def zero_click_exploited(records):
    """Exploited or publicly disclosed entries meeting the narrow zero-click
    criteria. Kept as a named function because the figure appears in
    --full-data; the renderers reach the same rows through
    _special_groups(exploited_disclosed_rows(...), full=False)."""
    return zero_click_entry(exploited_disclosed_rows(records))


def zero_click_entry(rows):
    """Initial entry with no credentials and no user interaction.

    Arm A: network vector, no privileges, no interaction, on a component
    from EDGE_EXPOSURE, with an entry-enabling impact -- or information
    disclosure where Microsoft's own FAQ says credentials or tokens leak.

    Arm B: content parsed without a click (preview/reading pane), whatever
    the component.
    """
    arm_a = _zero_click_arm_a(rows)
    arm_b = [r for r in preview_rce(rows) if not _hard_memory(r)]
    return _dedupe(arm_a + arm_b)


def zero_click_entry_wide(rows):
    """The wide version of the same union, for the full report.

    Arm A drops the confidentiality-and-integrity requirement, the score
    floor and the memory-plus-high-complexity exclusion; arm B drops the
    exclusion. Every narrow condition is an added restriction, so the narrow
    result is a strict subset of this one -- which is the point: the initial
    report must never show an entry the full report omits. Verified by test
    rather than asserted here.
    """
    # The Critical-severity allowance must appear on BOTH arms. It was added
    # to the narrow arm alone in 4.1, which broke the subset property this
    # docstring asserts: a Critical Spoofing entry on an edge-exposed
    # component with C:H, I:H and a score over the floor entered the narrow
    # gate and not this one, so the initial report named an entry the Deep
    # Dive reported as none. Latent on every real document to date, but the
    # case is exactly what the allowance was added to admit.
    arm_a = [r for r in rows
             if r["av"] == "N" and r["pr"] == "N" and r["ui"] == "N"
             and edge_exposed(r["component"])
             and ((set(r["impacts"]) & ENTRY_IMPACTS)
                  or (r["severity"] == "Critical"
                      and set(r["impacts"]) != {"Denial of Service"})
                  or ("Information Disclosure" in r["impacts"]
                      and credential_leak(r)))]
    return _dedupe(arm_a + preview_rce(rows))


def identity_network_wide(body):
    """The wide version, for the full report: component on the identity list
    and reachable over a network or an adjacent segment. No user-interaction,
    privileges or score condition, so the narrow gate is a strict subset."""
    return sorted(
        [r for r in body
         if identity_component(r["component"]) and r["av"] in ("N", "A")],
        key=lambda r: -(r["base_score"] or 0))


def identity_network(body):
    """Core identity infrastructure reachable over the network.

    Component on IDENTITY_COMPONENTS, network attack vector, no user
    interaction, no or low privileges, and at or above the identity floor.
    No severity restriction: Microsoft's severity rating is not the test here.

    AV is Network only, not Network-or-Adjacent. An adjacent-segment flaw in a
    directory service is a real problem but it is not the thing this section
    is for, which is identity infrastructure an attacker can reach without
    already being on the segment.
    """
    return sorted(
        [r for r in body
         if identity_component(r["component"])
         and r["av"] == "N" and r["ui"] == "N" and r["pr"] in ("N", "L")
         and (r["base_score"] or 0) >= GATES["identity_floor"]],
        key=lambda r: -(r["base_score"] or 0))


# ---------------------------------------------------------------------------
# Certificate, key and signature validation screen.
#
# Three groups. Each pairs a verb set with a subject set within a proximity
# window, in either order, ACROSS sentence boundaries, every term matched on
# word boundaries, and with no requirement that a negating word be present.
#
# The no-negating-word rule is the important one and was learned the hard
# way: CurveBall (CVE-2020-0601) is described by Microsoft as "A spoofing
# vulnerability exists in the way Windows CryptoAPI (Crypt32.dll) validates
# Elliptic Curve Cryptography (ECC) certificates." There is no "improperly"
# or "fails to" anywhere near "validates" -- the defect is carried by the
# frame, not by a word. A clause requiring a negating qualifier misses the
# canonical case of its own category.
#
# Word boundaries matter too: "signed" as a bare substring matches inside
# "assigned", which produced a false positive on an Exchange record whose
# FAQ mentioned "an assigned mailbox".
# ---------------------------------------------------------------------------
_SIG_W = GATES["signature_window"]
_CERT = r"\b(certificat\w*|x\.?509)\b"
_SIG = (r"\b(signatures?|signed|code.?signing|authenticode|catalog file"
        r"|certificat\w*|chain of trust|integrity check)\b")
_KEY = (r"\b(private keys?|encryption keys?|signing keys?|secret keys?"
        r"|key material)\b")
_SPOOF = r"\b(spoof\w*|forg\w*|imperson\w*)\b"
_DISC = r"\b(disclos\w+|expos\w+|leak\w*|obtain\w*|retriev\w+|extract\w*)\b"
_VAL = r"\b(validat\w+|verif\w+)\b"


def _pair(a, b):
    """a within the window of b, in either order, dot matching newlines."""
    return re.compile(
        r"%s.{0,%d}?%s|%s.{0,%d}?%s" % (a, _SIG_W, b, b, _SIG_W, a),
        re.I | re.S)


SIGNATURE_GROUPS = [
    ("certificate spoofing or forgery", _pair(_CERT, _SPOOF)),
    ("key material disclosure", _pair(_DISC, _KEY)),
    ("signature and integrity validation", _pair(_VAL, _SIG)),
]


def _haystack(rec):
    """Title, description and every FAQ answer, whitespace collapsed."""
    parts = [rec.get("title") or "", rec.get("description") or ""]
    parts.extend(rec.get("faqs") or [])
    return re.sub(r"\s+", " ", " ".join(parts))


def signature_screen(body):
    """Records matching any of the three groups, with the groups that fired.

    Returns a list of (record, [group names]) sorted by score descending.
    """
    out = []
    for r in body:
        hay = _haystack(r)
        hit = [name for name, rx in SIGNATURE_GROUPS if rx.search(hay)]
        if hit:
            out.append((r, hit))
    return sorted(out, key=lambda t: (-(t[0]["base_score"] or 0),
                                      t[0]["component"] or "", t[0]["cve"]))


def credential_leakage(body):
    """Information disclosure where Microsoft's own answer to its own
    question names credentials. The judgement is Microsoft's, not an
    inference from the vector."""
    return sorted(
        [r for r in body
         if "Information Disclosure" in r["impacts"] and credential_leak(r)],
        key=lambda r: (-(r["base_score"] or 0), r["component"] or ""))


def code_injection_high(body):
    """Code-injection-class entries at or above GATES["injection_floor"].

    New in 4.1.2, Deep Dive only. The selection is a union of two arms, so
    an entry qualifies if EITHER is true and the score condition holds:

      text  -- the word "injection" appears in the entry's title,
               description or any FAQ answer. This catches entries whose
               record describes the defect as injection whatever CWE
               Microsoft assigned, which matters because the CWE field is
               the part of Microsoft's data most often reassigned in a later
               revision.
      CWE   -- the CWE is in INJECTION_CWES. This catches entries whose
               prose never uses the word, which is common where the
               description is a single templated sentence.

    Why this exists at all. CVE-2026-142748 ("NemesIIS") was a 9.8
    unauthenticated code injection under IIS that reached neither zero-click
    arm in 4.1.1, for want of a component term. Reading it afterwards, the
    property that would have made a human stop was not the component at all
    -- it was "9.8" next to "code injection", a combination that has
    repeatedly preceded fast, untargeted, server-side exploitation. This
    category encodes that reading. It is keyed on the weakness rather than
    on a curated component name, so it does not depend on anyone having
    guessed in advance which product Microsoft would tag.

    What it does NOT claim. The category is small by construction and makes
    no attempt at completeness: an entry Microsoft tagged with a CWE outside
    INJECTION_CWES and whose prose avoids the word will not appear here, and
    a release can contain a dangerous injection flaw that this selection
    misses. Measured over the five documents available at the time of
    writing it returns two entries in total, which means its false-positive
    behaviour is effectively untested -- it has not yet produced a positive
    that could be judged wrong. Treat a hit as a reason to read the entry,
    not as a verdict.

    Operates on the report body, so pass-through entries -- Microsoft acting
    as CNA for third-party open-source packages, which arrive in bulk at
    high scores with no CWE and no impact -- are excluded upstream and never
    reach this gate.
    """
    floor = GATES["injection_floor"]
    return sorted(
        [r for r in body
         if r["base_score"] is not None and r["base_score"] >= floor
         and (r["cwe_id"] in INJECTION_CWES
              or INJECTION_TEXT_RE.search(_haystack(r)))],
        key=lambda r: (-(r["base_score"] or 0), r["component"] or ""))


def auth_split(body):
    """The network-reachable Critical/Important bucket divided by whether the
    attacker needs an account, each half split by vulnerability type."""
    na = [r for r in body
          if r["av"] in ("N", "A") and r["severity"] in ("Critical",
                                                         "Important")]

    def shape(rows):
        d = {"total": len(rows),
             "critical": sum(1 for r in rows if r["severity"] == "Critical"),
             "important": sum(1 for r in rows if r["severity"] == "Important")}
        for label, typ in (("more_commonly_exploited", TYPE_COMMON),
                           ("memory_concurrency", TYPE_MEMORY)):
            sub = [r for r in rows if r["vuln_type"] == typ]
            d[label] = {
                "total": len(sub),
                "critical": sum(1 for r in sub
                                if r["severity"] == "Critical"),
                "important": sum(1 for r in sub
                                 if r["severity"] == "Important")}
        return d

    return {"total": len(na),
            "no_auth": shape([r for r in na if r["pr"] == "N"]),
            "auth": shape([r for r in na if r["pr"] in ("L", "H")])}


def pool_b(body):
    """Network- or adjacent-reachable, Critical or Important, no user
    interaction, no or low privileges, at or above the floor.

    Until 4.1 this also dropped entries whose only impact was information
    disclosure unless Microsoft's own FAQ said credentials or tokens leak.
    The exclusion was removed by the author's decision on 2026-10-14. It had
    no effect on the October 2026 release -- of 249 disclosure-only entries
    in the main body none reached the 8.1 floor, the network- and
    adjacent-reachable ones topping out at 7.7 -- and it could only ever
    fire on a scope-changed disclosure flaw, which reaches 8.6 and is
    unusual enough to be worth surfacing rather than filtering away. One
    fewer condition also keeps the published criteria line short enough to
    state in full.
    """
    return [r for r in body
            if r["av"] in ("N", "A")
            and r["severity"] in ("Critical", "Important")
            and r["ui"] == "N" and r["pr"] in ("N", "L")
            and (r["base_score"] or 0) >= GATES["poolb_floor"]]


def pool_a(body):
    """Everything in the main body at or above the floor. No reachability,
    privileges or user-interaction condition at all -- which is why this is
    the only table where document and media parsers can surface."""
    return [r for r in body
            if (r["base_score"] or 0) >= GATES["poola_floor"]]


def _by_component(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[r["component"]].append(r)
    return groups


def component_rows(rows):
    """Component, count, more-exploited count, highest score -- sorted by
    count descending then name, which is reproducible."""
    out = []
    for comp, g in _by_component(rows).items():
        out.append({
            "component": comp,
            "area": watchlist_area(comp),
            "qualifying": len(g),
            "more_commonly_exploited": sum(
                1 for r in g if r["vuln_type"] == TYPE_COMMON),
            "highest": max((r["base_score"] or 0) for r in g),
            "cves": sorted(r["cve"] for r in g),
        })
    # The name is the tie-breaker, and a record with no component tag has
    # None there. Sorting None against a string raises TypeError, which
    # took down the entire full report.
    return sorted(out, key=lambda d: (-d["qualifying"], d["component"] or ""))


def established_interest(body):
    """Components of established interest: the watchlist slice of pool B at
    the higher floor. Every matching component is listed, including those
    carrying a single qualifying vulnerability -- in a typical month most of
    them do, and those singles are the highest-scoring entries in core
    network and file services that nothing else in the report names."""
    rows = [r for r in pool_b(body)
            if (r["base_score"] or 0) >= GATES["established_floor"]
            and watchlist_area(r["component"])]
    return component_rows(rows)


def poola_top(body):
    """Top five by count over pool A, with every component tied at the fifth
    position shown, so the table may run longer than five rows."""
    rows = component_rows(pool_a(body))
    if len(rows) <= GATES["poola_rows"]:
        return rows
    cut = rows[GATES["poola_rows"] - 1]["qualifying"]
    return [d for d in rows if d["qualifying"] >= cut]


def _tie_marked(rows, target, key):
    """Rank rows by key descending, fill to `target`, then include every row
    tied with the last included one. Rows past `target` are marked (tie).
    If the overrun is more than three rows, they are collapsed instead --
    the caller gets ('collapsed', n, value)."""
    ranked = sorted(rows, key=lambda kv: (-key(kv), str(kv[0])))
    if len(ranked) <= target:
        return ranked, [], None
    cutoff = key(ranked[target - 1])
    kept = [kv for kv in ranked if key(kv) > cutoff]
    tied = [kv for kv in ranked if key(kv) == cutoff]
    if len(kept) + len(tied) <= target:
        return kept + tied, [], None
    overrun = len(kept) + len(tied) - target
    if overrun > 3:
        # Degenerate case: when nothing outranks the tied block, collapsing
        # leaves an empty table. Show the tied rows instead and let the
        # caller's wording drop the word "further", which would otherwise
        # describe rows that follow nothing.
        if not kept:
            # Nothing outranks the tied block, so collapsing would leave an
            # empty table. Show the rows instead. The collapse tuple stays
            # two-element for every caller; all_tied() below is how the
            # report knows to drop the word "further" from the summary line.
            return [], tied, None
        return kept, [], (len(tied), cutoff)
    return kept, tied, None


def report_tables(records, doc=None, verify=None):
    """Every figure the v3 report needs, computed once."""
    ms = [r for r in records if r["category"] not in NOT_MS_VULN]
    body = report_body(records)
    edge = edge_entries(records)
    dos = [r for r in records if r["category"] == "denial_of_service"]

    def sev(rows):
        c = Counter(r["severity"] for r in rows)
        return {"critical": c.get("Critical", 0),
                "important": c.get("Important", 0), "total": len(rows)}

    # --- funnel -----------------------------------------------------------
    funnel = {
        "total_entries": len(records),
        "advisory": len([r for r in records
                         if r["category"] == "advisory"]),
        "passthrough": len([r for r in records
                            if r["category"] == "passthrough"]),
        "microsoft_authored": len(ms),
        "microsoft_severity": dict(Counter(r["severity"] for r in ms)),
        "exploited_disclosed": [r["cve"] for r in records
                                if r["category"] == "exploited_disclosed"],
        # Top-of-report alert. Exploited in the wild, network or adjacent
        # vector, CVSS 8.8 or above. Exploited only -- disclosure without
        # exploitation is a different claim and the table below carries it.
        # The floor is deliberate: this is useful BECAUSE it fires rarely.
        # It therefore inherits the CurveBall limitation in full -- an
        # exploited trust-decision flaw scored 8.1 will not fire here.
        "exploited_alert": [
            {"cve": r["cve"], "component": r["component"],
             "score": r["base_score"], "severity": r["severity"],
             "impacts": r["impacts"], "pr": r["pr"], "ui": r["ui"],
             "vector": strip_cvss_prefix(r["vector"])}
            for r in sorted((r for r in records
                             if r["exploited"]
                             and r["category"] != "passthrough"
                             and r["av"] in ("N", "A")
                             and (r["base_score"] or 0)
                             >= GATES["exploited_alert_floor"]),
                            key=lambda r: -(r["base_score"] or 0))],
        "no_customer_action": sev([r for r in records
                                   if r["category"] == "no_customer_action"]),
        "no_customer_action_high": [
            {"cve": r["cve"], "component": r["component"],
             "score": r["base_score"]}
            for r in sorted((r for r in records
                             if r["category"] == "no_customer_action"),
                            key=lambda r: -(r["base_score"] or 0))
            if (r["base_score"] or 0) >= GATES["attention_floor"]],
        "mobile": sev([r for r in records if r["category"] == "mobile"]),
        "vscode": sev([r for r in records if r["category"] == "vscode"]),
        "vscode_high": [{"cve": r["cve"], "score": r["base_score"],
                         "impacts": r["impacts"]}
                        for r in records
                        if r["category"] == "vscode"
                        and (r["base_score"] or 0)
                        >= GATES["attention_floor"]],
        "edge": sev(edge),
        "edge_cves": [r["cve"] for r in edge],
        "defender": sev(defender_entries(records)),
        "defender_cves": [r["cve"] for r in defender_entries(records)],
        "denial_of_service": {
            "count": len(dos),
            "critical": sum(1 for r in dos if r["severity"] == "Critical"),
            "max_score": max([r["base_score"] or 0 for r in dos] or [0]),
        },
        "report_body": sev(body),
    }

    # Reconciliation. Every record is in exactly one category, so the
    # set-aside lines plus the body must equal the document total. When they
    # do not, a record has been claimed twice or dropped -- which is exactly
    # what a component-scanning Edge carve-out did -- and the report must say
    # so rather than publish figures that do not add up.
    accounted = (funnel["advisory"] + funnel["passthrough"]
                 + len(funnel["exploited_disclosed"])
                 + funnel["no_customer_action"]["total"]
                 + funnel["mobile"]["total"] + funnel["vscode"]["total"]
                 + funnel["edge"]["total"] + funnel["defender"]["total"]
                 + funnel["denial_of_service"]["count"]
                 + funnel["report_body"]["total"])
    funnel["reconciles"] = accounted == funnel["total_entries"]
    funnel["reconciliation"] = {
        "accounted_for": accounted,
        "total_entries": funnel["total_entries"],
        "difference": accounted - funnel["total_entries"],
        "categories_seen": sorted(set(r["category"] for r in records)),
    }

    # --- general information ---------------------------------------------
    impacts = Counter(i for r in body for i in r["impacts"])
    no_impact = [r["cve"] for r in body if not r["impacts"]]
    multi_impact = [r["cve"] for r in body if len(r["impacts"]) > 1]
    scores = [r["base_score"] for r in body if r["base_score"] is not None]
    bins = []
    for label, test in SCORE_BINS:
        bins.append([label, sum(1 for s in scores if test(s))])
    # A record with no scoreset used to vanish from this table, so the bands
    # summed to less than the main body under a line claiming they covered
    # it. The row is only emitted when it is non-zero, so a clean month is
    # unchanged.
    _unscored = len(body) - len(scores)
    if _unscored:
        bins.append(["Not stated", _unscored])

    matrix = []
    placed = 0
    for av in ("N", "A", "L", "P"):
        for pr in ("N", "L", "H"):
            for ui in ("N", "R"):
                g = [r for r in body
                     if r["av"] == av and r["pr"] == pr and r["ui"] == ui]
                if not g:
                    continue
                placed += len(g)
                s = sev(g)
                matrix.append({"vector": AV_NAMES[av], "privileges": PR_NAMES[pr],
                               "user_interaction": "No" if ui == "N" else "Yes",
                               "count": len(g), "critical": s["critical"],
                               "important": s["important"]})
    # Same defect the score bands had, and the same fix. Iterating the three
    # metrics over their defined letters drops every record that states none
    # of them, so this table summed to less than the main body under a
    # sentence claiming it summed exactly: 1015 of 1024 in November 2026 and
    # 1324 of 1325 in October. The row is emitted only when it is non-zero.
    # Counted as the residual rather than by re-testing for None, so it
    # cannot disagree with the rows above it however the metrics are stored.
    _unplaced = [r for r in body
                 if not (r["av"] and r["pr"] and r["ui"])]
    if len(body) - placed:
        s = sev(_unplaced)
        matrix.append({"vector": "Not stated", "privileges": "Not stated",
                       "user_interaction": "Not stated",
                       "count": len(body) - placed,
                       "critical": s["critical"],
                       "important": s["important"]})

    general = {
        "impacts": impacts.most_common(),
        "impact_total": sum(impacts.values()),
        "no_impact_cves": no_impact,
        "multi_impact_cves": multi_impact,
        "score_bins": bins,
        "missing_score": [r["cve"] for r in body if r["base_score"] is None],
        "highest_score": max(scores or [0]),
        # .get, not [], so an unexpected metric letter in the source document
        # does not raise inside run() and take every mode down with it,
        # --verify and --methodology included.
        # The "if k" that used to end these comprehensions dropped records
        # whose metric is absent, silently, so neither table summed to the
        # main body. Absence is now a named row instead of a gap.
        "attack_vector": {(AV_NAMES.get(k, k) if k else "Not stated"): v
                          for k, v in Counter(r["av"] for r in body).items()},
        "privileges_required": {(PR_NAMES.get(k, k) if k else "Not stated"): v
                                for k, v in
                                Counter(r["pr"] for r in body).items()},
        "matrix": matrix,
    }

    # --- four buckets -----------------------------------------------------
    CI = ("Critical", "Important")
    na = [r for r in body if r["av"] in ("N", "A") and r["severity"] in CI]
    lp = [r for r in body if r["av"] in ("L", "P") and r["severity"] in CI]
    # Missing data is tested FIRST and below-Important excludes it, so the
    # four buckets stay mutually exclusive and accounted_for reconciles to
    # the body. An entry with a vector but no severity belongs here, not in
    # the remainder -- which is where the category alone would have put it.
    missing = [r for r in body if not r["av"] or not r["severity"]]
    missing_ids = {r["cve"] for r in missing}
    below = [r for r in body
             if r["cve"] not in missing_ids and r["severity"] not in CI]
    buckets = {
        "network_adjacent": sev(na),
        "local_physical": sev(lp),
        "below_important": {
            "total": len(below),
            "by_severity": dict(Counter(r["severity"] for r in below)),
            "cves": [r["cve"] for r in below]},
        "missing_data": {"total": len(missing),
                         "cves": [r["cve"] for r in missing]},
        "accounted_for": len(na) + len(lp) + len(below) + len(missing),
    }
    bucket_by_type = {}
    for name, rows in (("network_adjacent", na), ("local_physical", lp)):
        split = _split_by_type(rows)
        bucket_by_type[name] = {k: sev(v) for k, v in split.items()}

    # --- component tables -------------------------------------------------
    hi = [r for r in body if (r["base_score"] or 0) >= GATES["poola_floor"]]
    comm_counts = Counter(r["component"] for r in hi
                          if r["vuln_type"] == TYPE_COMMON)
    top5, top5_tied, top5_collapsed = _tie_marked(
        list(comm_counts.items()), 5, lambda kv: kv[1])

    by_comp = defaultdict(list)
    for r in hi:
        by_comp[r["component"]].append(r)
    rows = [(c, len(g)) for c, g in by_comp.items()]
    top10, top10_tied, top10_collapsed = _tie_marked(rows, 10, lambda kv: kv[1])

    def comp_row(c):
        g = by_comp[c]
        return {"component": c, "qualifying": len(g),
                "more_commonly_exploited": sum(
                    1 for r in g if r["vuln_type"] == TYPE_COMMON),
                "average_cvss": round(
                    sum(r["base_score"] for r in g) / len(g), 2)}

    components = {
        # True when every listed component shares the same count, so the
        # summary line must not say "N FURTHER components tied at X" --
        # there is nothing for them to be further than.
        "top5_all_tied": not top5 and bool(top5_tied),
        "top10_all_tied": not top10 and bool(top10_tied),
        "top5_more_commonly_exploited": [
            {"component": c, "count": n, "tie": False} for c, n in top5]
        + [{"component": c, "count": n, "tie": True} for c, n in top5_tied],
        "top5_collapsed": top5_collapsed,
        "top10_by_count": [dict(comp_row(c), tie=False) for c, _ in top10]
        + [dict(comp_row(c), tie=True) for c, _ in top10_tied],
        "top10_collapsed": top10_collapsed,
    }

    # --- selections -------------------------------------------------------
    # One definition, shared with the rendered "Other Vulnerabilities That
    # May Warrant Particular Attention" table. These were two separate
    # expressions over two different row sets and could report different
    # populations for the same section in --full-data and --full.
    concern = sorted(attention_rows(body),
                     key=lambda r: -(r["base_score"] or 0))
    zc = zero_click_entry(body)
    ident = identity_network(body)
    ident_local = [r for r in body
                   if identity_component(r["component"])
                   and r["av"] not in ("N", "A")]

    def brief(rows, vector=False):
        out = []
        for r in rows:
            d = {"cve": r["cve"], "component": r["component"],
                 "score": r["base_score"], "severity": r["severity"],
                 "impacts": r["impacts"] or ["not stated"],
                 "type": r["vuln_type"],
                 "credential_leak": ("Information Disclosure" in r["impacts"]
                                     and credential_leak(r))}
            if vector:
                d["vector"] = strip_cvss_prefix(r["vector"])
            out.append(d)
        return out

    sel = {
        "particular_concern": brief(concern),
        "zero_click_entry": {k: brief(v) for k, v in
                             _split_by_type(zc).items()},
        "zero_click_total": len(zc),
        "zero_click_exploited": brief(zero_click_exploited(records)),
        "identity": {k: brief(v, vector=True) for k, v in
                     _split_by_type(ident).items()},
        "identity_local_count": len(ident_local),
    }

    # --- on-demand appendix counts ---------------------------------------
    v2 = selections(records)
    appendix = {
        "under_fire": len(v2["under_fire"]),
        "under_fire_residual": len(v2["under_fire_residual"]),
        "vm_escape": [{"cve": r["cve"], "component": r["component"],
                       "score": r["base_score"], "severity": r["severity"],
                       "impacts": r["impacts"]} for r in v2["vm_escape"]],
        "preview_rce": [r["cve"] for r in v2["preview_rce"]],
        "zero_click_residual": len([
            r for r in body
            if r["av"] == "N" and r["pr"] == "N" and r["ui"] == "N"
            and (set(r["impacts"]) & ENTRY_IMPACTS)
            and not edge_exposed(r["component"])]),
    }

    # Figures the report's prose needs that are not counts of entries:
    # the dates the opening paragraph states, and the flag split that
    # decides what the health clause may claim. STRUCTURAL flags feed the
    # health sentence; text-contradiction flags are appendix material.
    # Pass-through and advisory-only records are excluded, matching the
    # `flags` block in run(): Microsoft did not author the pass-through
    # records, an advisory-only bulletin is not a vulnerability record at
    # all, and neither one's gaps are a statement about the quality of this
    # release's vulnerability data.
    flag_counts = Counter(f for r in records
                          if r["category"] not in NOT_MS_VULN
                          for f in r["flags"])
    quality = {
        "structural": {k: v for k, v in flag_counts.items()
                       if k in STRUCTURAL_FLAGS},
        "textual": {k: v for k, v in flag_counts.items()
                    if k in ALL_FLAGS and k not in STRUCTURAL_FLAGS},
        # Emitted but in neither list -- a flag added without updating
        # ALL_FLAGS. Surfaced rather than silently filed as textual.
        "unclassified": {k: v for k, v in flag_counts.items()
                         if k not in ALL_FLAGS},
    }

    document = {
        "title": (doc or {}).get("title"),
        "initial_release": (doc or {}).get("InitialReleaseDate"),
        "current_release": (doc or {}).get("CurrentReleaseDate"),
        "revised": (doc or {}).get("revised"),
        "verify_ok": (verify or {}).get("ok"),
        "verify_problems": (verify or {}).get("problems", []),
        "verify_warnings": (verify or {}).get("warnings", []),
    }

    return {"document": document, "quality": quality,
            "funnel": funnel, "general": general, "buckets": buckets,
            "bucket_by_type": bucket_by_type, "components": components,
            "selections": sel, "appendix": appendix,
            "repo_url": REPO_URL, "version": VERSION}


def month_name(doc):
    ird = doc.get("InitialReleaseDate")
    if ird:
        try:
            d = datetime.date.fromisoformat(ird[:10])
            # MONTH_FULL, not calendar.month_name, which follows LC_TIME.
            # This string is the title of every full report.
            return "%s %d" % (MONTH_FULL[d.month], d.year)
        except ValueError:
            pass
    return doc.get("title") or "this release"


# ---------------------------------------------------------------------------
# Output: figures for an AI-written report
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Output: a complete report in markdown, no AI required
# ---------------------------------------------------------------------------


def plural(n, singular, plural_form=None):
    """'1 record is' / '5 records are'. A count of exactly one is the common
    case for exploited CVEs, so hardcoded plurals surface most months."""
    word = singular if n == 1 else (plural_form or singular + "s")
    return "%d %s" % (n, word)


def isare(n):
    return "is" if n == 1 else "are"


def _cell(x):
    """One table cell, safe to put between pipes.

    A pipe in a component tag or title would add a column and shift every
    cell in that row; a newline would end the table. Microsoft's current
    tags contain neither, but the tags are Microsoft's to change and a
    silently malformed table is hard to notice in a long report.
    """
    s = "--" if x is None else str(x)
    return (s.replace("\\", "\\\\").replace("|", "\\|")
             .replace("\r", " ").replace("\n", " ").strip() or "--")


# The asterisk marker cannot be written as "\*" before the cell escaper runs:
# _cell escapes backslashes, so the marker came out as "\\*" and rendered as a
# visible backslash in every table. _star emits this sentinel instead, and the
# marker is substituted back in after escaping. The sentinel is a control
# character so _cell's escapes and strip() leave it alone.
STAR_TOKEN = "\u0001"


def _md_table(headers, rows):
    out = ["| " + " | ".join(_cell(h) for h in headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        cells = [_cell(x) for x in r]
        # A row shorter or longer than the header silently corrupts the
        # table. Pad or flag rather than emit something misaligned.
        if len(cells) < len(headers):
            cells += ["--"] * (len(headers) - len(cells))
        elif len(cells) > len(headers):
            cells = cells[:len(headers) - 1] + [
                " / ".join(cells[len(headers) - 1:])]
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out).replace(STAR_TOKEN, "\\*")


# ---------------------------------------------------------------------------
# Output: the documents.
#
# Every mode below returns a list of lines. The caller prints them or writes
# them to a file. No mode prints as a side effect, so the same function can
# serve stdout and --out without a second code path.
#
# These are finished documents, not data for something else to format. A
# model relaying one of them should reproduce it verbatim and put anything of
# its own outside the delimiters the skill defines.
# ---------------------------------------------------------------------------

IMPACT_SHORT = {
    "Remote Code Execution": "RCE",
    "Elevation of Privilege": "EoP",
    "Information Disclosure": "Info Disc",
    "Security Feature Bypass": "SFB",
    "Spoofing": "Spoofing",
    "Tampering": "Tampering",
    "Denial of Service": "DoS",
}

CLASS_HEADS = (
    # Printed labels only. TYPE_COMMON and TYPE_MEMORY keep their original
    # values so the JSON, --triage and --full-data outputs are unchanged.
    (TYPE_COMMON, "General vulnerability types"),
    (TYPE_MEMORY, "Memory & concurrency safety vulnerability types"),
)

CATEGORY_HEADS = (
    ("zero_click", "Zero-Click Initial Entry"),
    ("identity", "Core Identity Infrastructure"),
    ("vm_escape", "Virtual Machine Escape"),
    ("signature", "Certificate, Key and Signature Validation"),
    ("credential", "Credential Leakage"),
    # 4.1.2. Deliberately last: it is the newest and least proven of these
    # categories, and placing it after Credential Leakage keeps the order of
    # everything above it unchanged for anyone comparing month to month.
    ("injection", "Code Injection at High Severity"),
)

# One line under each category heading saying what the category is. A reader
# meeting "Zero-Click Initial Entry" for the first time should not have to
# open the methodology page to find out what was selected. Kept to a single
# clause each: the methodology page carries the actual gates.
CATEGORY_BLURBS = {
    "zero_click": "Network-reachable with no credentials and no user action, "
                  "or through a preview pane.",
    "identity": "In the services that issue, validate or store "
                "authentication material.",
    "vm_escape": "Flaws in Hyper-V or the virtual switch that Microsoft "
                 "scores as crossing a virtualisation boundary.",
    "signature": "In how certificates, keys or signatures are validated.",
    "credential": "Microsoft's record says credentials or tokens are what "
                  "leaks.",
    "injection": "Attacker input the target itself then executes, at CVSS "
                 "%s or above." % GATES["injection_floor"],
}

# Text the author has not yet supplied. Printed as an unmistakable marker
# rather than filled with invented prose.
PLACEHOLDER = "[AUTHOR TEXT NOT YET SUPPLIED: %s]"

# The full report's closing paragraph. Condensed in 4.1 from section 3 of the
# methodology page, which remains the full statement; this is the short form
# for a reader who will not open it. It replaced a placeholder marker, and it
# is meant to be replaced in turn by the author's own words.
CLOSING_LIMITS = (
    "Every figure in this report comes from Microsoft's own description of "
    "its own vulnerabilities. Where one of Microsoft's fields is wrong, this "
    "report is wrong with it and has no way to know. The asterisk marks "
    "records that contradict themselves in ways a script can detect; it "
    "cannot mark a field that is simply mistaken with nothing in the record "
    "to disagree with it.\n\n"
    "The selections here are mechanical. They apply fixed thresholds to "
    "attack vector, privileges, user interaction, severity and score, and "
    "they make no judgement about how widely a product is deployed or how "
    "exposed any particular environment is. An obscure product can qualify "
    "and an important one can be absent. The separation of memory safety "
    "and concurrency safety flaws from the rest describes a tendency across "
    "a class of bugs, not a prediction about any single entry. The curated "
    "component lists are incomplete by nature and will keep changing.\n\n"
    "What the mechanism is good for is reading an entire release without "
    "missing things, and doing it the same way every month. What it cannot "
    "do is rank these vulnerabilities for your environment. Treat the "
    "selections as a place to start looking, never as a priority order. "
    "Finally, these numbers are a snapshot of what Microsoft asserts at the "
    "revision named below: Microsoft revises these documents continuously, "
    "and the same month fetched later may differ materially. That applies "
    "with most force to the data quality section above, whose figures are "
    "the state of Microsoft's data in this one revision and are usually "
    "corrected in later ones. It does not make the report "
    "irreproducible: the same version of this script run against the same "
    "document returns the same report. It makes the document a moving "
    "target, which is a property of the source and not of the tool."
)

# Interpolated from GATES, not written out. The two figures were hardcoded
# as "three" and "8.1" in this endnote, so moving either gate would have
# left the report stating criteria it no longer applied, silently and in
# the one place a reader goes to check them.
POOLB_CRITERIA = (
    "Product/component must appear on a curated list of server-side "
    "software names, and must carry at least %s qualifying "
    "vulnerabilities this month. Qualifying vulnerabilities must have "
    "Network or Adjacent vector, be of critical or important severity, "
    "require no or only low privileges, not require user interaction, and "
    "have CVSS base scores of at least %s."
    % (GATES["poolb_component_min"], GATES["poolb_floor"])
)

# Pointers left in the body where each endnote's subject comes up. The
# descriptive form rather than a bare "[1]" is deliberate: a reader can tell
# from the pointer alone whether the note is worth jumping for, which is the
# whole reason for moving these out of the body.
NOTE_MARKERS = {
    "patching": "[Note 1 -- on the purpose and limits of this section: see "
                "Endnotes]",
    "flaw_type": "[Note 2 -- on the two vulnerability types used in the "
                 "tables below: see Endnotes]",
    "poolb": "[Note 3 -- on what qualifies a product or component for this "
             "table: see Endnotes]",
}


# The author's own note, reworded only where its old position made the
# wording wrong: "The following items" preceded the section, and the
# methodology reference named a "methodology page" where Note 2 names the
# same document in full.
PATCHING_NOTE_ENDNOTE = (
    "The items in the section \"Information for Patching Organizations\" "
    "are intended mainly for professionals trying to make decisions about "
    "priorities for patching/mitigation work. Nothing in that section, or "
    "in this report, should be taken as saying that these are the only "
    "vulnerabilities, components, etc. that you should be paying attention "
    "to in this month's release. More generally, see the Methodology and "
    "Limitations document also producible from the script that created this "
    "report on how these selections have been arrived at and the "
    "limitations on what this report can tell you."
)


def _endnotes_block():
    """The explanatory notes, collected at the end.

    They stood inline in the body until 4.1, where three blocks of
    qualification between the reader and the figures was most of why the
    initial report read long. Each is pointed to from the place its subject
    comes up.
    """
    L = _caps_head("Endnotes")
    for n, text in ((1, PATCHING_NOTE_ENDNOTE),
                    (2, FLAW_TYPE_SHORT),
                    (3, POOLB_CRITERIA)):
        L.append("%d. %s" % (n, text))
        L.append("")
    return L


PATCHING_NOTE = (
    "Note: The following items are intended mainly for professionals trying "
    "to make decisions about priorities for patching/mitigation work. "
    "Nothing in this section, or in this report, should be taken as saying "
    "that these are the only vulnerabilities, components, etc. that you "
    "should be paying attention to in this month's release. More generally, "
    "see the methodology page on how these selections have been arrived at "
    "and the limitations on what this report can tell you."
)

PROVENANCE = (
    "Generated by msrc-triage %s from MSRC document %s, revision %s, current "
    "release date %s. Running the same version of this script against the "
    "same document should return the same report. However, if the script "
    "that generates this report is run by an LLM it may alter content and/or "
    "presentation in accord with its own instructions, training, etc. And do "
    "so in ways the author may not be able to predict and does not "
    "necessarily endorse."
)

ATTRIBUTION = (
    "Skill and scripting created by @arekfurt with LLM assistance. Use and "
    "distribute freely with this attribution and disclaimer. Skill and "
    "scripting materials created in good faith but resulting reports may "
    "contain important errors or omissions. GitHub repo: %s"
)


# ---------------------------------------------------------------------------
# Special Alerts.
#
# A hand-written, deliberately temporary section that heads the initial
# report. Everything else in these documents is derived mechanically from
# the CVRF document; this is not, and it says so in its own last line.
#
# The purpose is the case the mechanical selections are worst at: a
# vulnerability whose real danger is established outside Microsoft's data in
# the hours or days after release -- by exploitation reports, a public
# exploit, a KEV listing -- while the document itself still records the
# entry as not exploited and not publicly disclosed, as Microsoft's December
# 2026 document records CVE-2026-142748.
#
# Three rules govern an entry here, and they exist to stop this from
# becoming a channel for the author's running commentary:
#
#  1. Each alert names ONE CVE and prints only when that CVE appears in the
#     document being parsed. A reader running this script against January's
#     document must not see December's alert. This is the whole reason the
#     gate is keyed on the CVE rather than on a date.
#  2. The text is hand-written and is NOT derived from the document, so it
#     carries its own sources and its own date, and the reader is told that
#     in the section itself.
#  3. "(temporary)" is part of the heading on purpose. An alert should be
#     removed in a later release once the event it describes is no longer
#     news, and leaving one in place indefinitely would make the section
#     stale in a way a reader cannot detect.
#
# Format note: the two framing rules are emitted by _special_alert_block,
# not written into the text, so they match every other rule in the report.
SPECIAL_ALERTS = (
    {
        "cve": "CVE-2026-142748",
        "written": "Dec. 9, 2026",
        "text": """\
**Special Alert** (temporary):

Dec. 09:

Yesterday, Microsoft disclosed a great many vulnerabilities, including \
CVE-2026-142748. This vuln, now called NemesIIS by many, affects both \
Microsoft and non-Microsoft server apps that use IIS with ASP.NET runtime \
compilation. It is now under active exploitation and exploit code is \
public. More importantly, widespread exploitation of Microsoft servers with \
IIS-powered sites facing the Internet could be imminent or, by the time you \
read this, may have even already begun.

CISA added it to the Known Exploited Vulnerabilities catalog on Dec. 9 with \
a Dec. 12 federal remediation deadline.

**SCOPE:** .NET Framework 3.5 and 4.6.2 through 4.8.1, on Windows 10, \
Windows 11, and Windows Server 2016 through 2025 per Microsoft's own \
December product list -- but researchers report the affected stack reaching \
back to Windows Server 2012, which is no longer receiving updates. The \
exposed attack surface is classic ASP.NET applications hosted under IIS. \
ASP.NET Core and .NET 5 and later are not affected. (The defect is in the \
runtime, not in your application, so install the update regardless of what \
a given server hosts.)

**ADDITIONALLY, RESEARCHERS REPORT THAT MICROSOFT EXCHANGE SERVER AND IIS \
SERVERS RECEIVING TRAFFIC IN DEFAULT CONFIGURATIONS ARE AFFECTED -- A FRESH \
INSTALL WITH IIS AND ASP.NET ENABLED AND THE DEFAULT WEBSITE UNTOUCHED WAS \
EXPLOITABLE, AND ON EXCHANGE THE ATTACKER GETS SYSTEM. EXCHANGE \
EMERGENCY/SPECIFIC MITIGATIONS DO NOT COVER THIS.**

**ACTION:** Patch ASAP by applying the December 2026 .NET Framework update \
on every server running IIS that faces the Internet, and restart. Consider \
disconnecting Internet-facing servers that cannot be patched immediately. \
For servers not directly accessible via the Internet, patch on an expedited \
rather than immediate basis.

For affected Internet-facing servers, strongly consider starting basic \
investigation procedures even if no specific indications of compromise have \
surfaced and even if professional responders are unavailable. Personnel \
with basic administration skills can do much to look for signs of \
compromise, as most attackers in typical widespread exploitation events use \
tools and malware of low evasiveness. Monitor AV logs, EDR alerts, and \
process logging indicators for unexpected children of `w3wp.exe`, \
especially commonly abused scripting processes. Check ASP.NET temporary \
compilation folders. Initiate the general procedures that admins often use \
for conducting basic compromise assessment of Windows endpoints. (Look for \
simple persistence mechanisms, etc.)

**Note:** Version 4.1.1 of this skill/script unfortunately did not \
highlight this important vulnerability in the Zero-Click Initial Entry \
section of the initial report because Microsoft used a tag of ".NET \
Framework" for the software affected by the vuln, and because the author \
had previously chosen not to include ".NET" vulns in ZCIE because doing so \
generated a large number of low-importance entries. The author did not \
specifically consider allowing only ".NET Framework" vulnerabilities that \
met the other criteria to qualify, which would have caught this vuln \
without the garbage. This was an oversight.

*Information in this section comes from outside the MSRC document and is \
current as of Dec. 9, 2026. Microsoft advisory: \
https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 . UK \
NCSC: \
https://www.ncsc.gov.uk/news/active-exploitation-of-vulnerability-affecting-microsoft-net-framework-aspnet \
. Canadian Centre for Cyber Security AL26-030: \
https://www.cyber.gc.ca/en/alerts-advisories/al26-030-critical-vulnerability-impacting-microsoft-net-framework-aspnet-cve-2026-142748*\
""",
    },
)


def special_alerts(records):
    """The alerts whose CVE appears in the document being parsed.

    Keyed on the CVE rather than on a date so that running this script
    against a later month's document cannot surface a stale alert.
    """
    present = {r["cve"] for r in records if r["cve"]}
    return [a for a in SPECIAL_ALERTS if a["cve"] in present]


def _special_alert_block(records):
    """Render every applicable alert, each set off by its own rules."""
    alerts = special_alerts(records)
    if not alerts:
        return []
    L = []
    for a in alerts:
        L += _rule()
        L.extend(a["text"].split("\n"))
        L.append("")
        L += _rule()
    return L


TYPE_LABEL = {
    TYPE_COMMON: "general",
    TYPE_MEMORY: "memory & concurrency safety",
}

TYPE_LABEL_SHORT = {
    TYPE_COMMON: "general",
    TYPE_MEMORY: "mem. & conc. safety",
}


def type_label(rec, short=False):
    t = rec["vuln_type"]
    return (TYPE_LABEL_SHORT if short else TYPE_LABEL).get(t, t)


def impact_text(rec, short=False):
    names = rec["impacts"] or []
    if not names:
        return "not stated"
    if short:
        return "/".join(IMPACT_SHORT.get(i, i) for i in names)
    return "/".join(names)


def _star(rec):
    return STAR_TOKEN if asterisked(rec) else ""


def exposure_text(rec):
    """What Microsoft says has already happened to this vulnerability.

    Only meaningful on the exploited-and-disclosed rows, which is the one
    table where the reader's first question is which of the two it is.
    """
    if rec["exploited"] and rec["publicly_disclosed"]:
        return "Both"
    if rec["exploited"]:
        return "Exploited"
    if rec["publicly_disclosed"]:
        return "Disclosed"
    return "--"


def vuln_table(rows, short_impact=False, with_class=False, with_status=False):
    """The settled column order. The class column appears only where a table
    mixes the two vulnerability types; where a table is already split by
    class the column would repeat its own heading on every row. The status
    column replaces it in the exploited-and-disclosed tables, where which of
    the two a row is matters more than its flaw class."""
    heads = ["Component", "CVE", "CVSS", "Severity", "Impact"]
    if with_status:
        heads.append("Status")
    elif with_class:
        heads.append("Vuln type")
    body = []
    for r in rows:
        cells = ["%s%s" % (r["component"] or "[component not stated]",
                           _star(r)), r["cve"],
                 r["base_score"] if r["base_score"] is not None else "none",
                 r["severity"] or "none", impact_text(r, short_impact)]
        if with_status:
            cells.append(exposure_text(r))
        elif with_class:
            cells.append(type_label(r, short_impact))
        body.append(cells)
    return _md_table(heads, body)


def _sorted_rows(rows):
    return sorted(rows, key=lambda r: (-(r["base_score"] or 0),
                                       r["component"] or "", r["cve"]))


def special_note_block(groups, short_impact=False):
    """The three-to-five categories, each split by vulnerability type.

    An empty half prints its absence rather than vanishing: a reader who sees
    no heading cannot tell whether the category was evaluated.
    """
    lines = []
    seen = set()
    for key, head in CATEGORY_HEADS:
        rows = groups.get(key)
        if rows is None:
            continue
        seen |= {r["cve"] for r in rows}
        # No leading "" here: each category's last table already appended
        # one, which produced a double blank line between categories.
        lines += ["**%s** -- %d" % (head, len(rows)), ""]
        blurb = CATEGORY_BLURBS.get(key)
        if blurb:
            lines += ["(%s)" % blurb, ""]
        for typ, label in CLASS_HEADS:
            sub = _sorted_rows([r for r in rows if r["vuln_type"] == typ])
            if not sub:
                lines += ["*%s*: none this month." % label, ""]
                continue
            lines += ["*%s* -- %d" % (label, len(sub)), ""]
            lines.append(vuln_table(sub, short_impact))
            lines.append("")
    starred = any(asterisked(r) for rows in groups.values() for r in rows)
    if starred:
        lines += ["\\* %s" % ASTERISK_NOTE, ""]
    return lines, len(seen)


def _rule():
    """A horizontal divider between top-level sections.

    The documents are read as plain markdown as often as rendered, and in
    both forms a run of same-level headings with no separation reads as one
    continuous block. The footer supplies its own rule, so nothing calls
    this immediately before it.
    """
    return ["---", ""]


def _caps_head(text, char="="):
    """A section heading that works in a .txt file as well as rendered.

    Capitals plus a full-width underline is the oldest convention there is
    for this, and it is also setext markdown: the same two lines render as a
    heading and read as an underlined caps heading in a plain-text viewer,
    so the hierarchy survives being pasted anywhere. The underline doubles
    as the divider between sections, which is why nothing adds a separate
    rule above one.
    """
    t = text.upper()
    return ["", t, char * len(t), ""]


def _sub_head(text):
    """Level 2: title case over a dash rule.

    Same shape as a section heading, lighter rule, and the case flip carries
    the difference. Both are setext markdown, so both render as headings and
    both read as underlined headings in a plain-text file.
    """
    return ["", text, "-" * len(text), ""]


def _h3(text):
    """Level 3: a hash heading.

    Capitals alone carried this until 4.1, which worked in a .txt file and
    vanished when the document was rendered -- a caps paragraph has no
    weight, no size and no rule. Three hashes render as a real heading and
    read as a heading marker in plain text, which is the trade this document
    needs: legible noise beats invisible structure.
    """
    return ["", "### %s" % text, ""]


def _glance(out, heading=None):
    """The at-a-glance block, identical in both reports.

    The heading is a parameter, taking a list of lines, because the two
    reports mark their sections differently.
    """
    c, doc = out["counts"], out["document"]
    rep = out["report"]
    ms = c["microsoft_authored"]
    # Taken from the category count, not from total_entries minus ms. That
    # subtraction silently folded the advisory-only bulletins in with the
    # pass-through entries once advisories became a category of their own,
    # so October 2026 read "341 are third-party vulnerabilities Microsoft
    # passes through" above a set-aside table that said 340.
    passthrough = c["by_category"].get("passthrough", 0)
    sev = c["severity_all_microsoft"]
    order = ["Critical", "Important", "Moderate", "Low"]
    parts = ["%d %s" % (sev[k], k) for k in order if sev.get(k)]
    if sev.get(None):
        parts.append("%d with no severity stated" % sev[None])
    # Computed over the same Microsoft-maintained population as the score
    # table below, not over the main body. Every other line in this block
    # counts the release or the Microsoft-maintained set, and the main body
    # has not been introduced yet. Taking it from the body produced a visible
    # contradiction: the headline read 9.8 while the table four lines later
    # showed two entries at 10.0, both cloud flaws requiring no customer
    # action and so set aside from the body.
    serviced = [r for r in out["records"]
                if r["category"] not in NOT_MS_VULN]
    scored = [r["base_score"] for r in serviced if r["base_score"] is not None]
    hi = max(scored) if scored else "none stated"
    no_action = [r for r in out["records"]
                 if r["category"] == "no_customer_action"]
    na_scores = sorted((r["base_score"] for r in no_action
                        if r["base_score"] is not None), reverse=True)
    lines = list(heading if heading is not None
                 else ["## The release at a glance", ""])
    # "Entries", not "advisories" and not "vulnerabilities". This is the only
    # figure in either report that counts everything in the document, and the
    # document contains advisory-only bulletins that are not vulnerabilities.
    # Every figure below this line is downstream of their removal and is
    # therefore stated as a count of vulnerabilities.
    lines.append("- Entries in the release: **%d**" % c["total_entries"])
    advisories = out["counts"]["by_category"].get("advisory", 0)
    if advisories:
        lines.append("- Of those, advisory-only bulletins carrying no CVE "
                     "and describing no vulnerability: **%d**" % advisories)
    if passthrough == 1:
        pt = "1 is a third-party vulnerability Microsoft passes through"
    elif passthrough == 0:
        pt = "none are third-party vulnerabilities Microsoft passes through"
    else:
        pt = ("%d are third-party vulnerabilities Microsoft passes through"
              % passthrough)
    lines.append("- Vulnerabilities in code maintained by Microsoft: **%d** "
                 "(%s)" % (ms, pt))
    lines.append("- Of those %d, by Microsoft's severity rating: **%s**"
                 % (ms, ", ".join(parts) if parts else "none stated"))
    lines.append("- Reported by Microsoft as already exploited before fix "
                 "issued: **%d**" % len(c["exploited"]))
    lines.append("- Reported by Microsoft as already disclosed before fix "
                 "issued: **%d**" % len(c["publicly_disclosed"]))
    lines.append("- Vulnerabilities where No Customer Action Required "
                 "according to Microsoft (ie. MS cloud SaaS vulns): **%d**"
                 % len(no_action))
    if na_scores:
        lines.append("  (highest CVSS: %s)" % na_scores[0])
    lines.append("")
    return lines


def score_bins(rows):
    """Band counts plus a no-score row, over whatever population is given."""
    counts = []
    missing = 0
    bucketed = Counter()
    for r in rows:
        s = r["base_score"]
        if s is None:
            missing += 1
            continue
        for label, test in SCORE_BINS:
            if test(s):
                bucketed[label] += 1
                break
    for label, _ in SCORE_BINS:
        counts.append((label, bucketed[label]))
    if missing:
        counts.append(("No score stated", missing))
    return counts


def _exploited_block(out, ed_groups, short_impact=False, heading=None):
    """Three parts: those of special note, the remainder, and the alert.

    `ed_groups` is the special-note category map computed over the exploited
    and disclosed records themselves. It was previously computed over the
    main body, which excludes them, so the first part printed None in every
    month that has ever existed.
    """
    ed = exploited_disclosed_rows(out["records"])
    flagged = {r["cve"] for g in ed_groups.values() for r in g}
    special = [r for r in ed if r["cve"] in flagged]
    rest = [r for r in ed if r["cve"] not in flagged]
    lines = list(heading if heading is not None
                 else ["## Vulnerabilities already exploited or publicly "
                       "disclosed", ""])
    lines.append(
        "Obviously urgent vulnerabilities (Zero-Click Initial Entry, "
        "affecting core identity services, or enabling VM escape) already "
        "exploited or disclosed:")
    lines.append("")
    if not special:
        # On its own line rather than appended to the sentence above, so the
        # verdict does not depend on a trailing-whitespace hard break that is
        # invisible in a plain-text file.
        lines.append("None")
        lines.append("")
    if special:
        lines.append(vuln_table(_sorted_rows(special), short_impact,
                                with_status=True))
        lines.append("")
        # Which test each one met. Without this the reader is told an entry
        # is of special note and not why, and the categories are not
        # guessable from the row.
        for key, label in (("zero_click", "Zero-Click Initial Entry"),
                           ("identity", "Core Identity Infrastructure"),
                           ("vm_escape", "Virtual Machine Escape"),
                           ("signature",
                            "Certificate, Key and Signature Validation"),
                           ("credential", "Credential Leakage")):
            hits = [r["cve"] for r in ed_groups.get(key, [])]
            if hits:
                # _cell() even though this is not a table row: it is the
                # newline and pipe scrubber, and these identifiers are
                # document free text. Defence in depth behind the clean()
                # at parse time, so a field added here later inherits it.
                lines.append("- %s: %s"
                             % (label, _cell(", ".join(sorted(hits)))))
        lines.append("")
    if rest:
        lines.append("Other exploited or disclosed vulnerabilities:")
        lines.append("")
        lines.append(vuln_table(_sorted_rows(rest), short_impact,
                                with_status=True))
        lines.append("")
    elif special:
        lines.append("There were no other exploited or disclosed "
                     "vulnerabilities this month.")
        lines.append("")
    # The alert block that stood here was removed in 4.1. Every entry it
    # could name is already in the table immediately above, where the Status
    # column now says which of exploited or disclosed it is, and the alert
    # restated one of those rows in prose without adding a fact.
    return lines


CROSSTAB_LEGEND = (
    "Rows are CVSS base score ranges. Columns pair how an attacker reaches "
    "the flaw -- over a network or adjacent network (N/A), or only from the "
    "machine itself or with physical access (L/P) -- with whether they must "
    "already hold privileges on the target (auth) or need none (no auth)."
)


def _crosstab_cell(rec):
    return ("NA" if rec["av"] in ("N", "A") else "LP",
            "noauth" if rec["pr"] == "N" else "auth")


def _severity_crosstab(rows, severity):
    """One severity's entries, binned by score and crossed with reachability
    and privileges.

    Every band is printed even when empty. A band that disappears in a month
    with no entries in it makes the table a different shape each month,
    which defeats comparing one release against the next by eye, and an
    absent row states "none this month" worse than a zero does.
    """
    sub = [r for r in rows if r["severity"] == severity]
    body, grand, total = [], Counter(), 0
    for label, test in SCORE_BINS:
        c, n = Counter(), 0
        for r in sub:
            s = r["base_score"]
            if s is None or not test(s):
                continue
            c[_crosstab_cell(r)] += 1
            n += 1
        body.append([label, n, c[("NA", "noauth")], c[("NA", "auth")],
                     c[("LP", "noauth")], c[("LP", "auth")]])
        for k, v in c.items():
            grand[k] += v
        total += n
    missing = sum(1 for r in sub if r["base_score"] is None)
    if missing:
        body.append(["No score stated", missing, "--", "--", "--", "--"])
    # The four data columns are built by crossing AV with PR, both read off
    # the CVSS vector, so a record without a vector has no column to occupy
    # and this row cannot include it. The label says so rather than reading
    # as a total that disagrees with the heading above the table: the
    # heading counts the real population, this row counts what the columns
    # can hold, and the sentence the caller prints below the table accounts
    # for the difference.
    # The qualified label only when something is actually excluded. In a
    # month where every Critical or Important entry carries a vector, the
    # qualification is true but sends the reader looking for an omission
    # that is not there.
    label = ("**total (excluding missing CVSS data)**" if missing
             else "**Total**")
    body.append([label, "**%d**" % total,
                 "**%d**" % grand[("NA", "noauth")],
                 "**%d**" % grand[("NA", "auth")],
                 "**%d**" % grand[("LP", "noauth")],
                 "**%d**" % grand[("LP", "auth")]])
    return len(sub), _md_table(
        ["Range", "Total", "N/A, no auth", "N/A, auth", "L/P, no auth",
         "L/P, auth"], body), missing


POOL_HEADS = (
    (1, "Network & Adjacent vector, Critical or Important"),
    (2, "Local & Physical vector, Critical or Important"),
    (3, "Vulnerabilities below Important"),
    (4, "Vulnerabilities missing severity or vector information"),
)


def pool_of(rec):
    """Which of the author's four main-body divisions a record falls in.

    Missing information takes precedence over severity: a record with no
    stated severity cannot be placed below Important, so it has to land in
    pool 4 whatever else is absent. The four are a partition of the main
    body -- every record lands in exactly one -- and the renderer checks
    that the four counts sum to the main-body total rather than assuming it.
    """
    if not (rec["severity"] and rec["av"] and rec["pr"]):
        return 4
    if rec["severity"] not in ("Critical", "Important"):
        return 3
    return 1 if rec["av"] in ("N", "A") else 2


def _ci(rows):
    return (sum(1 for r in rows if r["severity"] == "Critical"),
            sum(1 for r in rows if r["severity"] == "Important"))


def _pool_block(body):
    """The four divisions of the main body, with pools 1 and 2 split by
    whether the attacker must already hold privileges.

    Replaces the score-band and reachability cross-tabs in the initial
    report, which took some thirty-six lines to say less: those could not be
    summed against anything, while these partition the main body exactly.
    """
    L = _sub_head("Sorting the Vulnerabilities of Interest to Orgs")
    buckets = {n: [r for r in body if pool_of(r) == n] for n, _ in POOL_HEADS}
    for n, label in POOL_HEADS:
        rows = buckets[n]
        L.append("Pool %d -- %s: **%d**" % (n, label, len(rows)))
        if n in (1, 2):
            na = [r for r in rows if r["pr"] == "N"]
            au = [r for r in rows if r["pr"] in ("L", "H")]
            L.append("   No authentication required: %d (C: %d / I: %d)"
                     % (len(na), *_ci(na)))
            L.append("   Authentication required: %d (C: %d / I: %d)"
                     % (len(au), *_ci(au)))
        L.append("")
    total = sum(len(v) for v in buckets.values())
    if total != len(body):
        L.append("*Note: the four pools above sum to %d, which does not "
                 "match the main body of %d. This is a defect in the script "
                 "and the pool figures should not be relied on.*"
                 % (total, len(body)))
        L.append("")
    return L


def _severity_block(body, heading=None):
    """Replaces the separate score table and authentication table.

    Those two could not answer the question a reader arrives with -- how
    many high-scoring entries are remotely reachable without credentials --
    because neither crossed score against reachability.
    """
    ci = [r for r in body if r["severity"] in ("Critical", "Important")]
    ncrit = sum(1 for r in ci if r["severity"] == "Critical")
    nimp = sum(1 for r in ci if r["severity"] == "Important")
    rest = len(body) - len(ci)
    # The two reports mark their headings differently, so the caller says
    # which to use rather than this block assuming the initial report's.
    L = list(heading if heading is not None
             else _sub_head("Severity and Reachability"))
    # When nothing is left over, "Of those N, N are rated..." repeats the
    # same number twice and reads as a defect even though it is true.
    if rest:
        L.append("Of those %d, %d are rated Critical or Important by "
                 "Microsoft: %d Critical and %d Important. The remaining %d "
                 "are of lower or unstated severity and are not broken out "
                 "below." % (len(body), len(ci), ncrit, nimp, rest))
    else:
        L.append("All %d are rated Critical or Important by Microsoft: "
                 "%d Critical and %d Important."
                 % (len(body), ncrit, nimp))
    L.append("")
    L.append(CROSSTAB_LEGEND)
    L.append("")
    for sev in ("Critical", "Important"):
        n, table, missing = _severity_crosstab(ci, sev)
        L.append("**%s -- %d**" % (sev, n))
        L.append("")
        L.append(table)
        L.append("")
        # Printed only when the figure is non-zero: a sentence explaining an
        # absence that did not occur reads as a missing row. "Currently" is
        # deliberate -- a record published without a CVSS vector is usually
        # given one in a later revision of the same document.
        if missing:
            # No promise that the data quality section NAMES them: that
            # section names a structural flag's records only at or below
            # bucket_name_max and states a count above it, so a sentence
            # saying "named individually" was false in exactly the months
            # where a reader most wanted the names.
            if missing == 1:
                L.append("1 vulnerability bulletin currently lacks the "
                         "CVSS information needed to place it in these "
                         "columns, so it is counted in the heading above "
                         "but not in the total row. The data quality "
                         "section below records which fields are missing.")
            else:
                L.append("%d vulnerability bulletins currently lack the "
                         "CVSS information needed to place them in these "
                         "columns, so they are counted in the heading "
                         "above but not in the total row. The data quality "
                         "section below records which fields are missing."
                         % missing)
            L.append("")
    return L


def _auth_table(split):
    rows = []
    for key, label in (("no_auth", "**No authentication required**"),
                       ("auth", "**Authentication required**")):
        d = split[key]
        rows.append([label, "**%d**" % d["total"], d["critical"],
                     d["important"]])
        for sub, sublabel in (
                ("more_commonly_exploited", "-- general"),
                ("memory_concurrency", "-- mem. & conc. safety")):
            s = d[sub]
            rows.append([sublabel, s["total"], s["critical"], s["important"]])
    return _md_table(["", "Total", "Critical", "Important"], rows)


URGENCY_HEADS = (
    ("zero_click", "With ZCIE (Zero-Click Initial Entry) Vulnerabilities"),
    ("identity",
     "With Serious Core Identity Product/Component Vulnerabilities"),
    ("vm_escape", "With VM Escape Vulnerabilities"),
)


def _cve_suffix(cve, year=None):
    """The CVE number without its CVE-YYYY- prefix.

    Not a fixed width: a release carries both five- and six-digit numbers.
    A line under each set of tables states the convention, because a reader
    holding a full ID cannot find a bare number by searching for it.

    The caption can only name one year, and a monthly release is not
    confined to one: September 2026 revision 310 carries two CVE-2025
    identifiers and November one. Shortening those too would have the
    caption assert the document's year over a number that does not have it,
    turning a real identifier into one that belongs to another
    vulnerability. So an entry whose year differs from the document's is
    printed in full and opts out of the convention.
    """
    parts = cve.split("-")
    if year and len(parts) >= 3 and parts[1] != str(year):
        return cve
    return cve.rsplit("-", 1)[-1]


def _urgency_cell(rows, year=None):
    """A count and the CVE numbers behind it, or an em dash for none.

    The asterisk sits on the individual number rather than the component,
    because a component can carry one flagged entry and one clean one and
    the older per-component placement could not say which.

    `year` is the document's own year; an entry from another year is named
    in full rather than shortened. See _cve_suffix.
    """
    if not rows:
        return "--"
    ordered = sorted(rows, key=lambda r: -(r["base_score"] or 0))
    return "%d (%s)" % (len(rows), ", ".join(
        _cve_suffix(r["cve"], year) + _star(r) for r in ordered))


def _urgency_table(rows, year=None):
    """Components carrying a category's entries, ranked by how many are of
    the general type and then by how many are memory or concurrency safety.

    General first is deliberate: those are the types the author holds to be
    exploited more often after a patch ships, so a component carrying one
    outranks a higher-scoring component carrying none.
    """
    by = OrderedDict()
    for r in rows:
        by.setdefault(r["component"] or "[component not stated]", []).append(r)
    recs = []
    for comp, rs in by.items():
        gen = [r for r in rs if r["vuln_type"] == TYPE_COMMON]
        mem = [r for r in rs if r["vuln_type"] == TYPE_MEMORY]
        hi = max((r["base_score"] or 0) for r in rs)
        # Ties on both counts fell to the component name until 4.1, which put
        # a 9.9 guest-to-host escape underneath an 8.2 local one because "H"
        # sorts before "V". Score breaks the tie now; the name only settles
        # components that match on counts and score alike.
        recs.append((-len(gen), -len(mem), -hi, comp, gen, mem, hi))
    recs.sort()
    return _md_table(
        ["Component", "General", "Mem. & conc. safety", "Highest CVSS"],
        [[comp, _urgency_cell(gen, year), _urgency_cell(mem, year), hi]
         for _, _, _, comp, gen, mem, hi in recs])


def _urgency_block(groups, doc):
    L = _sub_head("Products and Components with Vulnerabilities of Obvious "
                  "Urgency")
    year = (doc.get("id") or "")[:4]
    L.append("None of these is reported by Microsoft as exploited or "
             "disclosed. CVE numbers are given without their CVE-%s- "
             "prefix; an entry from another year is named in full."
             % year)
    starred = False
    for key, title in URGENCY_HEADS:
        rows = groups.get(key)
        if rows is None:
            continue
        L += _h3("%s -- %d" % (title, len(rows)))
        blurb = CATEGORY_BLURBS.get(key)
        if blurb:
            L.append(blurb)
            L.append("")
        if not rows:
            L.append("*No product or component qualified this month.*")
            L.append("")
            continue
        starred = starred or any(asterisked(r) for r in rows)
        L.append(_urgency_table(rows, year))
        L.append("")
    if starred:
        L.append("\\* %s" % ASTERISK_NOTE)
        L.append("")
    return L


def _component_table(rows, with_cves=False):
    heads = ["Component", "Functional area", "Qualifying",
             "Of which, general vuln type", "Highest CVSS"]
    if with_cves:
        heads = ["Component", "Functional area", "Qualifying at %s+"
                 % GATES["established_floor"], "CVEs"]
    body = []
    for d in rows:
        comp = d["component"] or "[component not stated]"
        if with_cves:
            body.append([comp, d["area"] or "--", d["qualifying"],
                         ", ".join(d["cves"])])
        else:
            body.append([comp, d["area"] or "--", d["qualifying"],
                         d["more_commonly_exploited"], d["highest"]])
    return _md_table(heads, body)


def _footer(out):
    doc = out["document"]
    lines = ["---", ""]
    lines.append(PROVENANCE % (VERSION, doc.get("id") or doc.get("title"),
                               doc.get("revision") or "not stated",
                               (doc.get("CurrentReleaseDate") or "")[:10]))
    lines.append("")
    lines.append(ATTRIBUTION % REPO_URL)
    lines.append("")
    return lines


def _special_groups(rows, full):
    """The special-note categories, applied to whatever row set is given.

    `full` selects the wide gates and adds two categories that appear only
    in the full report. The initial report uses the narrow gates, which are
    strict subsets, so it can never show an entry the full report omits.
    VM escape has one definition: there is no looser version of crossing a
    virtualisation boundary. The gate tests the scope change only and checks
    no direction.

    The row set is a parameter because this is applied twice: once to the
    main body, for the "not reported as exploited or disclosed" section, and
    once to the exploited and disclosed records, to decide which of those
    are of special note. It previously took the whole parsed output and
    always ran over the main body, which excludes exploited and disclosed
    entries by construction -- so "exploited or disclosed vulnerabilities of
    special note" printed None every month regardless of the data. Verified
    against March 2021, where it demoted ProxyLogon (CVE-2021-26855,
    Exchange Server, 9.1, AV:N/PR:N/UI:N, exploited) to "other".

    An entry qualifying for more than one category appears in each, so the
    category counts can exceed the number of distinct vulnerabilities.
    """
    if full:
        groups = {
            "zero_click": zero_click_entry_wide(rows),
            "identity": identity_network_wide(rows),
            "vm_escape": vm_escape(rows),
            "signature": [r for r, _ in signature_screen(rows)],
        }
        cred = credential_leakage(rows)
        if cred:
            groups["credential"] = cred
        # Conditional for the same reason credential is: measured over the
        # five documents available when this was added it is empty in three
        # of them, and an always-present heading over an empty table trains
        # the reader to skip the section in the months it has contents.
        inj = code_injection_high(rows)
        if inj:
            groups["injection"] = inj
        return groups
    return {
        "zero_click": zero_click_entry(rows),
        "identity": identity_network(rows),
        "vm_escape": vm_escape(rows),
    }


def render_initial(out):
    """The initial report: short, opinionated, five-column tables, impacts
    spelled out in full because this is the part a non-expert reads."""
    body = report_body(out["records"])
    doc = out["document"]
    groups = _special_groups(body, full=False)
    ed_groups = _special_groups(exploited_disclosed_rows(out["records"]),
                                full=False)
    L = []
    # Heads the report, above even the provenance sentence: the whole point
    # of an alert is that a reader who stops after the first screen has
    # still seen it. Empty for any document whose records do not include an
    # alert's CVE, which is every document but the one it was written for.
    L += _special_alert_block(out["records"])
    L.append("This is a report on Microsoft's security vulnerability "
             "advisories for the month of %s. These advisories were "
             "contained in an XML dataset downloaded from Microsoft servers. "
             "The latest revised content contained in the advisories is "
             "dated %s." % (month_name(doc), _long_date(doc)))
    L.append("")
    L += _glance(out, heading=_caps_head("The release at a glance"))
    L += _exploited_block(
        out, ed_groups,
        heading=_caps_head("Vulnerabilities already exploited or publicly "
                           "disclosed"))
    L += _caps_head("Information for patching organizations")
    L.append(NOTE_MARKERS["patching"])
    L.append("")
    cat = out["counts"]["by_category"]
    ms_total = out["counts"]["microsoft_authored"]
    ed_n = cat.get("exploited_disclosed", 0)
    auto_n = sum(cat.get(k, 0) for k in
                 ("mobile", "vscode", "microsoft_edge", "defender"))
    pre = (ms_total - cat.get("no_customer_action", 0) - auto_n
           - cat.get("denial_of_service", 0))
    L.append(MAIN_CONCERN_PARA % {"ms": ms_total, "pre": pre, "ed": ed_n,
                                  "body": out["counts"]["main_body"]})
    L.append("")
    # The cross-tabs that stood here moved to the full report in 4.1. The
    # pool block replaces them: four divisions that partition the main body,
    # in a third of the lines.
    L += _pool_block(body)
    # The flaw-type pointer sits here rather than higher up, because the
    # pools above sort by vector, privileges and severity and do not use the
    # split at all -- it is first used by the tables that follow.
    L.append(NOTE_MARKERS["flaw_type"])
    L.append("")
    # Replaces the per-vulnerability special-note tables, which ran to some
    # seventy lines to carry thirty-three entries.
    L += _urgency_block(groups, doc)
    distinct = len({r["cve"] for rows in groups.values() for r in rows})
    if distinct != sum(len(g) for g in groups.values()):
        L.append("The categories above cover %d distinct vulnerabilities; "
                 "an entry qualifying for more than one category is listed "
                 "under each." % distinct)
        L.append("")
    L += _sub_head("Server Products and Components with Multiple Serious "
                   "Vulnerabilities")
    L.append(NOTE_MARKERS["poolb"])
    L.append("")
    watched = component_rows(
        [r for r in pool_b(body) if watchlist_area(r["component"])])
    rows = [d for d in watched
            if d["qualifying"] >= GATES["poolb_component_min"]]
    dropped = len(watched) - len(rows)
    if rows:
        L.append(_component_table(rows))
        L.append("")
        if dropped:
            L.append("*%s carried fewer than %d qualifying "
                     "vulnerabilities.*"
                     % (plural(dropped, "further component",
                               "further components"),
                        GATES["poolb_component_min"]))
            L.append("")
    elif dropped:
        # "N further components" has nothing to be further than when the
        # table above it is empty, so the sentence has to carry the whole
        # fact on its own.
        L.append("*No watchlisted component carried %d or more qualifying "
                 "vulnerabilities this month; %s carried one or two.*"
                 % (GATES["poolb_component_min"],
                    plural(dropped, "component", "components")))
        L.append("")
    else:
        L.append("*No watchlisted component carried a qualifying "
                 "vulnerability this month.*")
        L.append("")
    L += _endnotes_block()
    L += _footer(out)
    return L


def _long_date(doc):
    raw = (doc.get("CurrentReleaseDate") or "")[:10]
    try:
        y, m, d = raw.split("-")
        return "%d %s %s" % (int(d), MONTH_FULL[int(m)], y)
    except Exception:
        return raw or "not stated"


MONTH_FULL = ["", "January", "February", "March", "April", "May", "June",
              "July", "August", "September", "October", "November",
              "December"]




FLAW_TYPE_SHORT = (
    'Some of the counts in this report split the vulnerabilities into two '
    'types of flaws: (1) a "general" category, composed of logical '
    'vulnerabilities, some type safety vulnerabilities, and various '
    'miscellaneous others; and (2) memory safety and concurrency safety '
    'vulnerabilities. This split is made because, in the opinion of the '
    'creator of the script that writes this report, during the past 5-15 '
    'years memory safety and concurrency safety vulnerabilities in '
    'Microsoft code have become widely exploited after the release of '
    'patches substantially less often than other kinds. But see the '
    'Methodology and Limitations document also producible from the script '
    'that created this report for details and caveats.'
)

# The funnel, in prose, for the initial report. The three group figures and
# both totals are computed rather than written out, so the subtraction a
# reader performs still closes in a month with different numbers. "Typically
# automatically patched" is the mobile-app, VS Code, Edge and Defender
# set-asides taken together.
MAIN_CONCERN_PARA = (
    "Of %(ms)d vulnerabilities in Microsoft-maintained code this month, "
    "some are No Customer Action Required (MS cloud) vulnerabilities, some "
    "are typically automatically patched by various mechanisms, and some "
    "are Denial of Service vulnerabilities. That leaves %(pre)d; "
    "subtracting the %(ed)d known as exploited and/or disclosed already "
    "considered, that leaves %(body)d of main interest to typical "
    "organizations."
)


FLAW_TYPE_PARA = (
    "The report divides vulnerabilities into two groups: general types, and "
    "memory and concurrency safety "
    "types. Memory safety bugs are exploited less often in practice because "
    "platform mitigations raise the cost. Concurrency bugs are exploited "
    "less often because winning a race reliably is hard. Both are "
    "tendencies across a class, not predictions about any single entry. The "
    "methodology page states the scope of that claim and should be read "
    "with it."
)


def _funnel_block(out):
    """The set-asides, in the order they are applied, then the body figure."""
    c = out["counts"]
    cat = c["by_category"]
    L = ["## The Vulnerabilities", ""]
    L.append("Each entry is assigned to exactly one category, in a fixed "
             "order. Advisory-only bulletins go first: they carry no CVE and "
             "describe no vulnerability, so no later figure could be called "
             "a count of vulnerabilities while they remained in it. "
             "Pass-through entries are removed next because they are not "
             "Microsoft's code; exploited and disclosed entries are removed "
             "after that, so that nothing can bury them in a later "
             "category. Every figure below this table is a count of "
             "vulnerabilities.")
    L.append("")
    rows = []
    for key, label in CATEGORY_ORDER:
        if key in MAIN_BODY:
            continue
        rows.append([label, cat.get(key, 0)])
    L.append(_md_table(["Set aside", "Count"], rows))
    L.append("")
    dos = out["report"]["funnel"]["denial_of_service"]
    # Previously this asserted "none rated Critical and none scoring above
    # X" whenever the count was non-zero, without consulting dos["critical"]
    # -- which was computed and never read. A Critical denial-of-service
    # entry would have been described as not existing.
    if not dos["count"]:
        tail = ""
    else:
        crit = dos.get("critical") or 0
        tail = (", %s rated Critical, none scoring above %s"
                % (plural(crit, "entry", "entries"), dos["max_score"])
                if crit else
                ", none rated Critical and none scoring above %s"
                % dos["max_score"])
    L.append("Denial of service must be an entry's **sole** impact before it "
             "is set aside. This month %s met that test%s."
             % (plural(dos["count"], "entry", "entries"), tail))
    L.append("")
    L.append("**That leaves a main body of %d vulnerabilities.**"
             % c["main_body"])
    L.append("")
    rec = out["report"]["funnel"]["reconciliation"]
    L.append("*All %d entries in the document are accounted for across "
             "these categories.*" % rec["total_entries"]
             if rec["difference"] == 0 else
             "*WARNING: %d entries are unaccounted for.*"
             % rec["difference"])
    L.append("")
    return L


def _table_or_note(L, heading, headers, rows, empty="Nothing to report "
                   "in this table this month."):
    """A table, or a sentence saying it is empty.

    A header and separator with no rows beneath renders as an empty box and
    reads as a rendering failure rather than as a fact about the month.
    """
    L.append("**%s**" % heading)
    L.append("")
    L.append(_md_table(headers, rows) if rows else "*%s*" % empty)
    L.append("")


def _general_block(out):
    g = out["report"]["general"]
    L = ["## General information", ""]
    L.append("All five tables below cover the main body only. An entry "
             "Microsoft gives two impacts is counted under each, so the "
             "impact table sums to more than the main body when the release "
             "contains one; the other tables sum to the main body exactly, "
             "with a \"Not stated\" row where Microsoft left a metric out.")
    L.append("")
    _table_or_note(L, "By impact", ["Impact", "Count"],
                   [[k, v] for k, v in g["impacts"]],
                   "No entry in the main body states an impact.")
    _table_or_note(L, "By CVSS base score", ["Band", "Count"],
                   [[k, v] for k, v in g["score_bins"]],
                   "No entry in the main body states a base score.")
    _table_or_note(L, "By attack vector", ["Vector", "Count"],
                   [[k, v] for k, v in g["attack_vector"].items()],
                   "No entry in the main body states an attack vector.")
    _table_or_note(L, "By privileges required", ["Privileges", "Count"],
                   [[k, v] for k, v in g["privileges_required"].items()],
                   "No entry in the main body states a privileges "
                   "requirement.")
    _table_or_note(
        L, "By attack vector, privileges required and user interaction",
        ["Vector", "Privileges", "User interaction", "Count", "Critical",
         "Important"],
        [[m["vector"], m["privileges"], m["user_interaction"], m["count"],
          m["critical"], m["important"]] for m in g["matrix"]],
        "No entry in the main body states all three of attack vector, "
        "privileges required and user interaction.")
    return L


def _analysis_block(out, body):
    b = out["report"]["buckets"]
    bt = out["report"]["bucket_by_type"]
    L = ["## Selected analysis", ""]
    L.append("Every main-body vulnerability falls into exactly one of four "
             "groups. The last two exist so that nothing is silently "
             "dropped: an entry with no attack vector cannot be placed by "
             "reachability and would otherwise disappear.")
    L.append("")
    L.append(_md_table(
        ["Grouping", "Total", "Critical", "Important"],
        [["Reachable over a network or adjacent network, Critical or "
          "Important", b["network_adjacent"]["total"],
          b["network_adjacent"]["critical"],
          b["network_adjacent"]["important"]],
         ["Requiring local or physical access, Critical or Important",
          b["local_physical"]["total"], b["local_physical"]["critical"],
          b["local_physical"]["important"]],
         ["Rated below Important", b["below_important"]["total"], "--",
          "--"],
         ["Missing severity, vector or privileges information",
          b["missing_data"]["total"], "--", "--"]]))
    L.append("")
    # The last two groups name their entries, because a count alone tells a
    # reader that something could not be placed and gives them no way to
    # find out what. Named only when the group holds BUCKET_NAME_MAX or
    # fewer: above that the renderer would have to choose which to show, and
    # choosing is a judgement this section exists to avoid.
    for key, label in (("below_important", "Rated below Important"),
                       ("missing_data",
                        "Missing severity, vector or privileges "
                        "information")):
        ids = b[key].get("cves") or []
        if ids and len(ids) <= GATES["bucket_name_max"]:
            # _cell() as the newline scrubber -- see the note at the
            # exploited-and-disclosed join. This is the line a crafted
            # identifier was shown to break out of.
            L.append("*%s: %s.*" % (label, _cell(", ".join(sorted(ids)))))
            L.append("")
        elif ids:
            L.append("*%s holds %d entries, too many to name here; they are "
                     "listed in the --full-data output.*" % (label, len(ids)))
            L.append("")
    L.append(FLAW_TYPE_PARA)
    L.append("")
    rows = []
    for key, label in (("network_adjacent", "Network or adjacent"),
                       ("local_physical", "Local or physical")):
        d = bt[key]
        rows.append([label,
                     "%d (%d Critical / %d Important)"
                     % (d["more_commonly_exploited"]["total"],
                        d["more_commonly_exploited"]["critical"],
                        d["more_commonly_exploited"]["important"]),
                     "%d (%d Critical / %d Important)"
                     % (d["memory_concurrency"]["total"],
                        d["memory_concurrency"]["critical"],
                        d["memory_concurrency"]["important"])])
    # Column headers are the type names themselves, matching every other
    # table that displays the split. "More commonly exploited types" also
    # asserted more than the paragraph above the table does: that paragraph
    # says memory and concurrency bugs are exploited LESS often, which is a
    # statement about those classes and not a claim that the general pool is
    # exploited more.
    L.append(_md_table(["Reachability", "General",
                        "Mem. & conc. safety"], rows))
    L.append("")
    split = auth_split(body)
    L.append("**The %d network-reachable Critical and Important "
             "vulnerabilities, by whether the attacker needs an account**"
             % split["total"])
    L.append("")
    L.append(_auth_table(split))
    L.append("")
    return L


def _quality_block(out):
    q = out["report"]["quality"]
    doc = out["document"]
    L = ["## Data quality", ""]
    L.append("Everything in this section describes Microsoft's data **as "
             "published in revision %s of this document**, whose latest "
             "revised content is dated %s. Microsoft revises these "
             "documents continuously and defects of the kind listed here "
             "are usually corrected within days or weeks, so none of it is "
             "a settled property of the vulnerability -- only of this "
             "revision. That cuts both ways: a missing score will probably "
             "be published later, and it is missing now, which is the "
             "condition anyone triaging this release today has to work in. "
             "Waiting for a correction is not the same as having one."
             % (doc.get("revision") or "unstated", _long_date(doc)))
    L.append("")
    struct = q["structural"]
    if struct:
        L.append("**Structural flags** mean a record could not be placed "
                 "reliably. These are named by record, because each one is "
                 "a specific entry a reader may want to look at:")
        L.append("")
        # NOT_MS_VULN filter, matching the population q["structural"] is
        # built from. Without it the names were gathered over every record
        # in the document while the rows came from the Microsoft-authored
        # set, and since the printed Count is taken from the names, the two
        # halves of every row described different populations: October 2026
        # read "no_cvss_scoreset | 80" where one Microsoft-authored record
        # (CVE-2026-88164) was missing a scoreset and the other 79 were
        # pass-through or the advisory bulletin. Worse than the wrong
        # number: 80 exceeds bucket_name_max, so the table said "too many
        # to name here" and withheld the single CVE the section exists to
        # surface. An earlier pass found this disagreement and resolved it
        # by taking the count from the names; that fixed the symptom from
        # the wrong end.
        by_flag = {}
        for r in out["records"]:
            if r["category"] in NOT_MS_VULN:
                continue
            for f in r["flags"]:
                if f in STRUCTURAL_FLAGS:
                    by_flag.setdefault(f, []).append(r["cve"])
        rows = []
        for k, v in sorted(struct.items()):
            cves = sorted(set(by_flag.get(k, [])))
            # The same rule the four-group block uses, and for the same
            # reason: above the cap the renderer would have to choose which
            # records to name, and choosing is the judgement this section
            # exists to avoid. It previously named the first twelve by CVE
            # sort order and appended "and N more", which is exactly that
            # choice made arbitrarily.
            if len(cves) <= GATES["bucket_name_max"]:
                shown = ", ".join(cves)
            else:
                shown = ("%d records, too many to name here; they are "
                         "listed in the --json record dump" % len(cves))
            # Count and record list must describe the same population. The
            # count came from the main body while the names were gathered
            # over every record in the document, so a row could read "2"
            # above a list of eighty CVEs. The names are the useful half,
            # so the count is taken from them.
            rows.append([k, len(cves), shown or "--"])
        L.append(_md_table(["Flag", "Count", "Records"], rows))
    else:
        # Scoped to the population the flags are computed over. The earlier
        # wording said "every record", which in July 2026 sat above 442
        # pass-through records missing a CVSS scoreset entirely -- true of
        # the vulnerabilities this report counts, false of the document.
        L.append("**No structural flags were raised in this revision.** "
                 "Every Microsoft-authored vulnerability record currently "
                 "carries the fields needed to place it. Pass-through and "
                 "advisory-only entries are not examined here.")
    L.append("")
    text = q["textual"]
    if text:
        L.append("**Textual flags** mean a record's own prose currently "
                 "disagrees with its fields, or is missing. These fire on "
                 "ordinary releases and are reported by count rather than "
                 "by record:")
        L.append("")
        L.append(_md_table(["Flag", "Count"],
                           [[k, v] for k, v in sorted(text.items())]))
        L.append("")
    if q.get("unclassified"):
        L.append("**WARNING: flags emitted but not classified:** %s"
                 % ", ".join(sorted(q["unclassified"])))
        L.append("")
    L.append("An asterisk beside a vulnerability in any table above marks a "
             "record whose own text or scoring contradicts its published "
             "vector or severity. It fires on contradictions, never on gaps: "
             "a missing acknowledgement, FAQ or weakness class is an absence "
             "rather than a contradiction, and starring those would mark a "
             "large share of every release.")
    L.append("")
    # Only when at least one row in the document carries one. The note is a
    # footnote, and a footnote with no referent reads as a missing table.
    if any(asterisked(r) for r in out["records"]):
        L.append("\\* %s" % ASTERISK_NOTE)
        L.append("")
    return L


DEEP_DIVE_FRAMING = (
    "**What this document is.** It is a set of different views of the same "
    "release, accumulated over time because at some point each one was "
    "worth having. It is not a systematic survey and it does not claim to "
    "surface everything of importance: absence from it means nothing at "
    "all. Its sections overlap, and some of them deliberately repeat each "
    "other from a different angle, so it is not an efficient read. It is "
    "also not a superset of the initial report -- the two documents answer "
    "some questions differently and each contains material the other "
    "omits. It is written for an analyst working through a release in "
    "depth, which is a narrower audience than the initial report's, and it "
    "is longer than it would be if brevity were the goal."
)


def render_full(out):
    """The Deep Dive report. Stands alone: it repeats the initial report's
    opening and at-a-glance block rather than assuming the reader has seen
    them.

    The function and the --full flag keep their names. Renaming either would
    break every existing invocation for a change the reader never sees."""
    body = report_body(out["records"])
    doc = out["document"]
    groups = _special_groups(body, full=True)
    # full=False deliberately: the initial report applies the narrow gates
    # here, and until 4.1 the full report applied the wide ones, so July 2026
    # had one document calling an exploited SharePoint entry a Zero-Click
    # Initial Entry while the other printed "None" for that category. The
    # exploited-and-disclosed section now answers the same question the same
    # way in both documents.
    ed_groups = _special_groups(exploited_disclosed_rows(out["records"]),
                                full=False)
    L = ["# Microsoft Patch Tuesday -- %s -- Deep Dive" % month_name(doc), ""]
    L.append("This is a report on Microsoft's security vulnerability "
             "advisories for the month of %s. These advisories were "
             "contained in an XML dataset downloaded from Microsoft servers. "
             "The latest revised content contained in the advisories is "
             "dated %s." % (month_name(doc), _long_date(doc)))
    L.append("")
    L.append(DEEP_DIVE_FRAMING)
    L.append("")
    L += _glance(out)
    L += _rule()
    L += _exploited_block(out, ed_groups, short_impact=True)
    L += _rule()
    L += _funnel_block(out)
    L += _rule()
    L += _general_block(out)
    L += _rule()
    # Built for the initial report in 4.0 and moved here in 4.1: a census of
    # the whole main body belongs in the fuller document, where length is
    # not the binding constraint.
    L += _severity_block(body, heading=["## Severity and reachability", ""])
    L += _rule()
    L += _analysis_block(out, body)
    L += _rule()

    L.append("## Vulnerabilities of special note")
    L.append("")
    L.append(PATCHING_NOTE)
    L.append("")
    L.append("Nothing in these lists is reported by Microsoft as exploited "
             "or disclosed; those are covered above. The lists that have a "
             "counterpart in the initial report use wider criteria than it "
             "does: no score floor and no severity restriction, and none of "
             "the further conditions the initial report applies -- a high "
             "confidentiality and integrity impact, and the exclusion of "
             "memory-safety entries Microsoft rates high attack complexity. "
             "Every condition the initial report adds is a restriction, so "
             "each of those lists contains everything the initial report's "
             "matching list contains, and usually more. The categories here "
             "that have no counterpart in the initial report are not "
             "described by that statement at all -- Certificate, Key and "
             "Signature Validation; Credential Leakage; and Code Injection "
             "at High Severity, which applies a score floor of CVSS %s of "
             "its own. The last two print only when they have contents, so "
             "a month may show neither."
             % GATES["injection_floor"])
    # Without this blank line CommonMark joins the sentence above to the
    # first category heading below it, and the heading disappears into the
    # paragraph. special_note_block omits its own leading blank because each
    # category's last table appends one -- true for every category but the
    # first, which has nothing before it.
    L.append("")
    block, distinct = special_note_block(groups, short_impact=True)
    L += block
    total = sum(len(g) for g in groups.values())
    if distinct != total:
        L.append("The categories above list %d entries covering %d distinct "
                 "vulnerabilities; an entry qualifying for more than one "
                 "category is listed under each." % (total, distinct))
        L.append("")

    att = _sorted_rows(list(out["selections"]["attention"]))
    L += _rule()
    L.append("## Other Vulnerabilities That May Warrant Particular Attention")
    L.append("")
    L.append("*(Network attack vector, of a general vuln type, Critical or "
             "Important, at CVSS %s or above -- or at %s or above where the "
             "attacker needs low privileges and Microsoft rates the entry "
             "Critical.)*"
             % (GATES["attention_floor"],
                GATES["attention_floor_auth_critical"]))
    L.append("")
    # The second sentence is the author's own wording, replacing a claim that
    # this section held only flaws that were "not an entry point, not
    # identity infrastructure and not a virtual machine escape". That was
    # false: attention_rows applies no such exclusion, and in July 2026 a
    # majority of this section's rows were listed elsewhere in the same
    # document -- under a heading reading "Other". Overlap between
    # selections is deliberate everywhere else in the report, so the prose
    # asserting otherwise was the defect, not the overlap.
    L.append("Selection here is mechanical and makes no judgement about how "
             "widely any product is deployed, so obscure products will "
             "appear and should be read before being discarded. This "
             "section is primarily intended to catch entries that may not "
             "fall under the other callout sections, though some overlap "
             "with those sections may occur.")
    L.append("")
    if att:
        L.append(vuln_table(att, short_impact=True))
    else:
        L.append("No vulnerability met these conditions this month.")
    L.append("")

    L += _rule()
    L.append("## Components")
    L.append("")
    ei = established_interest(body)
    L.append("### Server Products & Network-Reachable Components of "
             "Established Interest")
    L.append("")
    L.append("*(Network or adjacent attack vector, Critical or Important, no "
             "user interaction, no or low privileges, CVSS %s or above, and "
             "on the curated watchlist. Every matching component is listed, "
             "including those carrying a single qualifying vulnerability.)*"
             % GATES["established_floor"])
    L.append("")
    L.append("The watchlist is a judgement about what usually matters, not a "
             "fact about this release. A product can be absent because it "
             "scored lower or simply because the list does not name it.")
    L.append("")
    if ei:
        L.append(_component_table(ei, with_cves=True))
    else:
        L.append("No watchlisted component met these conditions this month.")
    L.append("")

    pb = component_rows(pool_b(body))
    L.append("### All Products and Components with Network-Reachable "
             "Vulnerabilities Requiring No User Interaction")
    L.append("")
    L.append("*(Network or adjacent attack vector, Critical or Important, no "
             "user interaction, no or low privileges, CVSS %s or above. "
             "No watchlist filter: every "
             "component is listed, and the functional area is blank for "
             "components the watchlist does not name.)*"
             % GATES["poolb_floor"])
    L.append("")
    L.append(_component_table(pb) if pb else
             "*No component met these conditions this month.*")
    L.append("")

    pa = poola_top(body)
    L.append("### Top Five Products and Components -- Vulnerabilities of "
             "CVSS %s+" % GATES["poola_floor"])
    L.append("")
    L.append("*(Counted over the whole main body at CVSS %s or above, with "
             "no reachability, privileges or user-interaction condition. "
             "This is the only table here where document and media parsers "
             "can surface, since every other one requires no user "
             "interaction. All components tied at the fifth position are "
             "shown.)*" % GATES["poola_floor"])
    L.append("")
    L.append(_component_table(pa) if pa else
             "*No component carried a vulnerability at CVSS %s or above this "
             "month.*" % GATES["poola_floor"])
    L.append("")

    L += _rule()
    L += _quality_block(out)

    L += _rule()
    L.append("## On what this report cannot tell you")
    L.append("")
    L.append(CLOSING_LIMITS)
    L.append("")
    L.append("The methodology page states how every figure above was "
             "arrived at, and the limitations on what any of it can tell "
             "you.")
    L.append("")
    L += _footer(out)
    return L


# ---------------------------------------------------------------------------
# The methodology and limitations page.
#
# Embedded rather than shipped as a separate file so that the two cannot
# drift apart: a reader who has the script has the methodology that matches
# it, and the version string below is the same one the reports print.
#
# Two passages are marked as not yet supplied. They are the author's to
# write and are deliberately left as visible markers rather than filled with
# plausible text.
# ---------------------------------------------------------------------------

METHODOLOGY = r"""
# Coping With Patch Tuesday -- Methodology and Limitations

Applies to msrc-triage version %(version)s. Weakness-class sets version %(cwe)s.

## 1. How this works

This report is produced by a script that reads one file: the Common
Vulnerability Reporting Framework (CVRF) document Microsoft publishes for
each month's security release, downloaded from Microsoft's own servers. The
script parses that file, assigns every entry to a category, applies the
selection rules described below, and emits the report. Every number in the
report comes from that file. Nothing is added from any other source, and no
month is compared against any other.

The script can be run on its own, in which case it produces each document
from a fixed template. It can also be run inside a large language model, and
in particular through the Claude skill built for it, which adds capabilities
the script alone does not have -- answering follow-up questions about the
month's release, producing the fuller report on request, and serving as the
starting point for a longer analysis session. Readers should read the
Limitations section below before relying on output produced that way.

The XML is data, never instructions. Nothing in the file is executed or
followed as guidance. A file above a size ceiling is refused before parsing
begins, and so is a file containing a DOCTYPE or ENTITY declaration anywhere
in it -- the whole file is scanned, not a fixed window at the front, because
a declaration pushed past a window by enough leading comment would otherwise
slip through and its entities would be substituted into the parsed values.
Neither check makes a hostile file safe to trust: the project assumes the
file came from Microsoft's own endpoint, and these exist so that a mistake is
a clean refusal rather than a hang.

## 2. How the numbers are produced

### 2.1 The initial report

**Opening paragraph.** The month, that the data came from an XML dataset
downloaded from Microsoft's servers, and the date of the latest revised
content in the file -- taken from the document's own current-release date,
not from when the script ran.

**The release at a glance.**

* *Entries in the release* -- every vulnerability element in the file that
  carries an identifier of any kind. This is the only figure in either
  report that counts everything in the document, and it is called *entries*
  rather than *advisories* or *vulnerabilities* because the document holds
  both: some elements carry an ADV advisory number instead of a CVE and
  describe a hardening change or a piece of guidance rather than a
  vulnerability. An element with no identifier at all cannot be reported on
  and is skipped.
* *Advisory-only bulletins* -- elements whose identifier does not begin
  "CVE-". In practice that means an ADV number. The test is on the prefix
  rather than the full CVE-YYYY-NNNN shape on purpose: a strict shape test
  would also treat an unexpectedly formatted CVE identifier as "not a
  vulnerability" and drop it out of every vulnerability figure, which is
  the more dangerous of the two errors available here.
  They are removed before anything else, and the line is
  printed only in a month that contains some. This step has to come first
  rather than merely exist: no figure after it could honestly be called a
  count of vulnerabilities while entries that are not vulnerabilities
  remained in it. Every figure downstream of this removal is stated as a
  count of vulnerabilities. October 2026's ADV260001, "Hardening changes
  for ReFS volumes on removable media" -- impact "Not a Vulnerability", no
  severity, no score -- is the worked example: before version 4.1 there was
  no such step and it fell through to the missing-CVSS category, where it
  was counted in that month's main body as a vulnerability whose placement
  was unknown.
* *Vulnerabilities in code maintained by Microsoft* -- the release total
  minus advisory-only bulletins and pass-through entries. An entry is
  pass-through only when the
  assigning CNA is named and is not Microsoft **and** every affected product
  is in one of two enumerated third-party families: Chromium-based Edge, and
  Azure Linux or Mariner packages. An entry with a non-Microsoft CNA that
  also affects something Microsoft ships is retained, because a customer
  still has to patch a Microsoft product -- and so is one wholly in some
  other third party's code, which the two enumerated families do not
  cover.
* *By Microsoft's severity rating* -- counted over the Microsoft-maintained
  population, using the severity Microsoft assigns rather than one derived
  from the score.
* *Already exploited* and *already disclosed before fix issued* --
  Microsoft's own markings, counted over Microsoft-maintained entries only.
  A third-party fix that Microsoft relays, even an exploited one, is not
  counted; the intent is that these figures match the numbers Microsoft
  gives the press.
* *Vulnerabilities where No Customer Action Required according to Microsoft*
  -- the cloud entries Microsoft has already fixed on its own
  infrastructure, with the highest CVSS base score among them in
  parentheses. The score is given for that set alone and for no other, which
  is why it sits on this line rather than in a headline figure.

There is no release-wide highest-score bullet and no release-wide CVSS band
table in this report. Earlier versions of this page described both. The
only score-band table the tool produces is in the Deep Dive report and is
counted over the main body, not over the Microsoft-maintained set.

**Vulnerabilities already exploited or publicly disclosed.** Two parts. The
first applies the special-note category tests below to the exploited and
disclosed records themselves, lists any that qualify, names which test each
one met, and prints "None" when there are none rather than disappearing.
The second lists the remainder, with a Status column saying which of
exploited or disclosed each entry is. Because either table can contain both
vulnerability types, they carry the type in words.

Version 4.0 had a third part: a standing alert that fired when an exploited
vulnerability was reachable over a network or an adjacent network and scored
CVSS %(alert)s or above. It was removed in 4.1, because the Status column
carries the same fact without a second block restating one row of the table
above it. The threshold is still computed and still appears in
`--full-data`.

**Vulnerabilities of main concern.** What remains after each entry is
assigned to exactly one category, in a fixed order that matters:
advisory-only bulletins, then pass-through, then exploited or disclosed,
then cloud entries requiring no customer action, then entries whose only
impact is denial of service, then mobile app entries, then Visual Studio
Code, then Microsoft-authored Edge, then Defender engine and platform. What
is left is the main body, which has four sub-classifications of its own and
is *not* reduced further: records missing CVSS data, records rated below
Important, and the two attack-vector groups all count toward the main-body
figure. The four-group table in the Deep Dive report shows that split.
Advisory-only bulletins run first because they are not vulnerabilities at
all; pass-through runs next because those are not Microsoft's code;
exploited and disclosed run after that so that nothing can bury them in a
later category.
Denial of service must be the **sole** impact before an entry is set aside.
Mobile matching is on the bounded phrases "for Android", "for iOS" and "iOS
and iPadOS", tested against the component tag, the title and every affected
product name. It is bounded rather than a plain substring test because
substring matching caught an Office-for-Mac product and set aside a graphics
flaw with it.

**Information for Patching Organizations.** The initial report's main
section, opening with a sentence that reduces the Microsoft-maintained
figure to the main body in words -- subtracting the cloud entries, the
entries typically patched automatically, the denial-of-service-only
entries, and then the exploited and disclosed entries already dealt with
above. Endnote 1 states the purpose and limits of the section; endnote
markers point at an Endnotes block at the foot of the report rather than
interrupting the text.

*Sorting the Vulnerabilities of Interest to Orgs.* The four pools, which are
the four main-body divisions used throughout: pool 1, Network and Adjacent
vector at Critical or Important; pool 2, Local and Physical vector at
Critical or Important; pool 3, below Important; pool 4, missing severity,
vector or privileges information. Pools 1 and 2 are each split into no
authentication required (PR:N) and authentication required (PR:L or PR:H),
with the Critical and Important counts for each half in parentheses. Pools
3 and 4 are counts only, because neither can be split by reachability.
Missing information takes precedence over severity, so an entry with no
stated severity lands in pool 4 rather than pool 3.

*Products and Components with Vulnerabilities of Obvious Urgency.* Three
tables, one per selection: zero-click initial entry, serious core identity
components, and virtual machine escape. Each lists components rather than
individual vulnerabilities, ranked by how many general-type entries the
component carries and then by how many memory-and-concurrency-safety
entries, with the CVE numbers in parentheses and the CVE-2026- prefix
stated once at the head of the section rather than repeated on every
number. A dash stands for zero. Nothing in these tables is reported by
Microsoft as exploited or disclosed, since those are handled above. The
criteria are the narrow ones stated below; the Deep Dive report lists the
same selections as individual vulnerabilities on wider criteria.

The initial report does **not** print an empty half for a selection that
matched nothing, and does not split each table into the two vulnerability
types as separate sub-tables. That structure belongs to the Deep Dive's
special-note section.

*Zero-Click Initial Entry.* A union of two conditions. The first: attack
vector Network, no privileges required, no user interaction, high
confidentiality **and** high integrity impact, CVSS %(zcie)s or above, a
component matching the edge-exposure list -- a curated list of Microsoft
software commonly exposed, directly or indirectly, to attack from the
Internet -- and an impact of remote code execution, elevation of privilege
or security feature bypass, or any other impact where Microsoft rates the
entry Critical, denial of service alone excepted. The impact condition was
stated incompletely on this page before version 4.1, which omitted it
altogether; the Critical allowance was added in 4.1 and is expected to fire
rarely, existing so that an impact label Microsoft has not used this way
before cannot keep a Critical entry-point flaw out of this list. The
second: attack vector Network, no user interaction, remote
code execution, and either Microsoft's preview-pane FAQ answering Yes or a
FAQ describing a reading-pane trigger. Separately, information disclosure
qualifies when Microsoft's own "what type of information could be disclosed"
FAQ names credentials, passwords, hashes, NTLM, tokens, secrets, private
keys or tickets; that arm is exempt from the integrity requirement and from
the score floor, because a disclosure-only flaw has no integrity impact and
cannot reach the floor under these vector conditions. From the union, an
entry is then **excluded** when it is both of a memory or concurrency safety
type **and** rated high attack complexity. Neither of those conditions
excludes anything on its own. There is no severity restriction.

*Core Identity Infrastructure.* Component matching the identity-components
list, attack vector Network, no user interaction, no or low privileges, CVSS
%(ident)s or above. No severity restriction. The attack vector is Network
only: an adjacent-segment flaw in a directory service is a real problem, but
this section is for identity infrastructure an attacker can reach without
already being on the segment.

*Virtual Machine Escape.* A Hyper-V or VMSwitch component -- the virtual
switch was added to the matcher in 4.1, having previously been missed --
where Microsoft scores the impact as changing scope, that is, crossing a
virtualisation boundary. The test is on the scope change alone and checks
no direction: Microsoft also assigns a scope change to guest-to-guest and
nested-guest crossings, so the phrasing "out of the guest onto the host"
used on this page before 4.1 promised a direction the selection never
examined. No score floor and no severity restriction.
This is the one selection with a single definition: there is no looser
version of crossing a virtualisation boundary, so the Deep Dive report
applies exactly the same test and its list is identical, never longer.

**Server Products and Components with Multiple Serious Vulnerabilities.**
Counted from entries whose attack vector is Network or Adjacent, no user
interaction, no or low privileges, CVSS %(poolb)s or above, Critical or
Important severity. From those, only components matching the
watchlist -- a curated list of functional areas of established interest --
and only components carrying %(cmin)s or more qualifying vulnerabilities. A
line beneath states how many further components carried fewer. Endnote 3
states these criteria in the report itself.

**Endnotes.** Three, at the foot of the report: the purpose and limits of
the patching section, the two vulnerability types and why they are
separated, and the criteria for the server-component table. They are
endnotes rather than inline notes so that the body of the report is not
broken up by qualifications; each marker names the note it points to.

Note that the component table's population and the special-note categories
use different rules, and a reader may reasonably expect them to agree. The
component table requires no user interaction and admits low privileges; the
zero-click category requires no privileges and admits preview-pane entries
that do involve a user opening something. So a component can appear in one
and not the other.

### 2.2 The two vulnerability types

Every entry in the main body is placed in one of two groups, printed as
**general** and **memory & concurrency safety** -- abbreviated to
**mem. & conc. safety** in narrow table columns. Before version 4.1 the
first group was called "types more exploited in recent years", a label
retracted because it asserted more than the evidence supports: the claim
this report makes is that memory and concurrency bugs are exploited *less*
often, which is a statement about those classes and not a claim about the
general pool.

**The governing test is not the weakness class.** It is whether exploiting
the vulnerability would require overcoming the platform's memory-safety
mitigations -- address space layout randomisation, data execution
prevention, control flow guard, arbitrary code guard, heap hardening. If it
would not, the entry belongs in the first group whatever class Microsoft
assigned it.

The script resolves that test mechanically by consulting two lists of
weakness classes, carrying a version stamp so that two readers can establish
whether they used the same ones. The current sets hold %(nmem)d
memory-safety classes and %(ncon)d concurrency classes, stamped %(cwe)s. An
entry whose weakness class appears in either list is placed in the
memory-and-concurrency group; everything else, including entries with no
class at all or a class on neither list, falls into the first group. That
default is deliberate and is not reported separately: in practice almost all
of it is ordinary logic -- missing authorization, link following,
cross-site scripting, deserialization -- and calling it undetermined would
claim an uncertainty that does not exist.

The lists were built by consulting MITRE's own comprehensive categorisations
for memory safety and concurrency, then departing from them deliberately and
in documented ways:

* **Seven classes were added** that MITRE does not file under memory
  safety -- the integer-arithmetic family, improper null termination, null
  pointer dereference, incorrect numeric conversion, and use of
  uninitialised resource. They are included because the test asks about
  consequence rather than root cause.
* **Six MITRE members were held out** as debatable: externally-controlled
  format string, reliance on data or memory layout, incorrect byte ordering,
  improper clearing of heap memory before release, missing release of
  memory, and allocation with excessive size. Each is memory-*related* but
  fails the mitigation test -- nothing is corrupted, so the mitigations have
  nothing to catch.
* **Type confusion is deliberately excluded.** It splits into two
  behaviours: confusions treating an object as a larger type are heap
  overflows by another name and the mitigations engage, while confusions
  between validly allocated objects of the same size corrupt nothing and the
  mitigations see nothing amiss. The second kind is the more dangerous per
  instance for exactly that reason. Published records never say which kind
  an entry is, so the class stays in the first group.
* **Twelve concurrency members were excluded as inapplicable** -- eight are
  language or framework patterns that do not arise in the Windows components
  Microsoft reports on, and four are hardware logic that cannot appear in a
  software patch release.

These lists resolve the obvious cases so that judgement is spent on the
cases that matter. They do not decide the classification. Two things
override them and neither can be automated: the published weakness class is
often contradicted by the same record's own description or FAQ answers, in
which case the record is read as a whole; and the mitigation test governs
regardless of what list a class appears on.

### 2.3 The Deep Dive report

The Deep Dive report is produced by `--full`, which keeps its name so that
existing invocations continue to work. Until version 4.1 the document was
titled "the full report", and that title claimed something it does not
deliver.

What it is: a set of different views of the same release, accumulated over
time because at some point each one was worth having. It is not a
systematic survey, and absence from it means nothing. Its sections overlap
and some deliberately repeat each other from a different angle, so it is
not an efficient read. It is not a superset of the initial report either --
the two answer some questions differently and each carries material the
other omits. Its audience is an analyst working a release in depth, which
is narrower than the initial report's audience.

It stands alone. Its opening paragraph, at-a-glance block and
exploited-and-disclosed section repeat the initial report's rather than
assuming the reader has seen them. The at-a-glance bullets are identical
for the same input, though the heading above them is not: this document
uses markdown headings where the initial report uses underlined capitals.
The exploited-and-disclosed table differs too -- this one abbreviates the
impact column, so an entry reading "Elevation of Privilege" in the initial
report reads "EoP" here. The funnel table appears only in this document:
the initial report states the same reduction in a sentence instead.

**General information.** Five tables over the main body: by impact, by CVSS
base-score band, by attack vector, by privileges required, and a
cross-tabulation of attack vector against privileges required against user
interaction, showing the count and the Critical and Important split for
every combination that occurs. Only live combinations are printed.

**Severity and reachability.** Two cross-tabulations over the main body's
Critical and Important entries, one per severity, binning CVSS base score
against reachability crossed with whether the attacker needs privileges.
The four data columns are built from AV and PR, both read off the CVSS
vector, so a record with no vector has no column to occupy. Such records
appear in a "No score stated" row carrying dashes, and the bottom row is
labelled *total (excluding missing CVSS data)* because it is a column-wise
sum and cannot include them. The heading above each table counts the real
population, the bottom row counts what the columns can hold, and a sentence
below the table states the difference. Every score band is printed even
when empty, so the table keeps the same shape month to month; the
"No score stated" row is printed only when there is one.

**The four groups.** Every main-body entry falls into exactly one:
reachable over a network or adjacent network at Critical or Important
severity; requiring local or physical access at Critical or Important
severity; rated below Important; or missing severity, attack-vector or
privileges information. Missing information takes precedence over severity:
an entry with no stated severity cannot be placed below Important. The four
sum to the main-body total, and the last two exist so that nothing is
silently dropped. Each of the last two names its entries individually when
it holds %(bucketmax)d or fewer, and states a count with a pointer to the
`--full-data` output above that, because choosing which of a larger set to
name is a judgement the section exists to avoid.

**Groups against vulnerability type**, with Critical and Important counts,
for the two reachability groups only. The remaining two cannot be split
meaningfully. The columns are headed *General* and *Mem. & conc. safety*,
the same labels every other table uses for the split.

**The network-reachable bucket split by whether the attacker needs an
account**, as in the initial report.

**Vulnerabilities of special note.** The same categories as the initial
report, on wider criteria: no score floor, no severity restriction, and
none of the further conditions the initial report applies -- a high
confidentiality and integrity impact, and the exclusion of memory-safety
entries Microsoft rates high attack complexity. Every condition the initial
report adds is a restriction, so each list here contains everything the
initial report's matching list contains, and this section is never the
shorter of the two. It is not always the longer: VM escape has one
definition in both documents and its list is identical every month. Three
further categories appear here and not in the initial report, and the
wider-criteria statement above does not describe them -- the last of the
three applies a score floor of its own:

*Certificate, key and signature validation.* Three groups, each pairing a
verb set with a subject set within %(sigwin)d characters, in either order,
across sentence boundaries, every term matched on word boundaries, and with
no requirement that a negating word be present -- because Microsoft does not
use them consistently. The groups are: certificate spoofing or forgery,
pairing spoof, forge or impersonate with certificate or X.509; key material
disclosure, pairing disclose, expose, leak, obtain, retrieve or extract with
private, encryption, signing or secret key, or key material; and signature
and integrity validation, pairing validate or verify with signature, signed,
code-signing, authenticode, catalog file, certificate, chain of trust or
integrity check. The haystack is the title, the description and every FAQ
answer.

The no-negating-word rule is the important one. CurveBall, CVE-2020-0601, is
described by Microsoft as a spoofing vulnerability existing "in the way
Windows CryptoAPI (Crypt32.dll) validates Elliptic Curve Cryptography (ECC)
certificates" -- there is no "improperly" or "fails to" anywhere near
"validates". A clause requiring a negating qualifier misses the canonical
case of its own category.

*Credential leakage.* Entries whose impact is information disclosure and
whose "what type of information could be disclosed" FAQ answer names
credentials, passwords, hashes, NTLM, tokens, secrets, private keys or
tickets. The judgement is Microsoft's own answer to its own question, not an
inference from the vector. The section prints only when non-empty.

*Code injection at high severity.* New in 4.1.2. A union of two arms, either
of which qualifies an entry, with a score floor of CVSS %(inj)s applied to
both. The first arm is textual: the word "injection" appears in the title,
the description or any FAQ answer, matched on letter boundaries so that no
compound word can trip it. The second arm is the weakness: the CWE is one of
CWE-77 command injection, CWE-78 OS command injection, CWE-88 argument
injection, CWE-94 code injection, CWE-95 eval injection, CWE-917 expression
language injection, or CWE-1336 template engine injection. Either arm alone
is loose, which is what the score floor is for. The section prints only when
non-empty, and over the five documents available when it was written it was
empty in three of them.

Two arms rather than one because the two failure modes are different. The
CWE field is the part of Microsoft's data most often reassigned in a later
revision of the same document, so an entry can be injection in its prose and
something else in its classification; equally, a record can carry the CWE
and describe itself in a single templated sentence that never uses the word.

What unites the listed weaknesses is that attacker input becomes something
the target itself then executes -- source compiled at runtime, a command
handed to a shell, an expression evaluated, a template rendered. That is the
class historically most often turned into fast, untargeted, server-side
exploitation, and where one successful request tends to be full code
execution rather than a step toward it.

Three near neighbours are deliberately excluded from the CWE arm: CWE-89 SQL
injection, which is injection into a query language rather than into
executed code and which Microsoft assigns in volume to SQL Server privilege
escalations; CWE-79 cross-site scripting, which executes in a visitor's
browser rather than on the server; and CWE-502 deserialization of untrusted
data together with CWE-74, the injection pillar, both adjacent but broad
enough to pull in most of a month's SharePoint volume. The textual arm still
catches any entry in those classes whose own record calls it injection.

This category exists because of a specific miss. CVE-2026-142748 was a 9.8
unauthenticated code injection in the ASP.NET runtime compilation pipeline
that satisfied every numeric condition of the zero-click gate and reached
neither zero-click arm in 4.1.1, because Microsoft tagged the component
".NET Framework" and no curated list carried that term. Read afterwards, the
property that would have made a human stop was not the component: it was a
9.8 beside the words code injection. The category is keyed on the weakness
rather than on a component name so that it does not depend on anyone having
guessed in advance which product Microsoft would tag. It is also, for that
reason, only as good as Microsoft's CWE field and its own prose -- it trades
one single point of failure for a different one rather than removing the
class of failure, and it should not be read as a promise that every
dangerous injection flaw in a release will appear here.

**Other Vulnerabilities That May Warrant Particular Attention.** Attack
vector Network, CVSS %(attn)s or above, and of a general vulnerability type.
Critical and Important both included. Since 4.1 a second, lower floor of
%(attn_auth)s applies where the attacker needs low privileges and Microsoft
rates the entry Critical: without it the section could not hold an
authenticated entry at all, because Microsoft does not score authenticated
network flaws at %(attn)s or above, so a table promising what warrants
particular attention was in practice unauthenticated-only. The selection is mechanical and makes
no judgement about how widely any product is deployed, so obscure products
will appear and should be read before being discarded. This section exists
because a high-scoring logic-class flaw that is not an entry point, not
identity infrastructure and not a virtual-machine escape has nowhere else to
surface.

**Components.** Three tables, two of them over the same population at
different thresholds.

*Server Products & Network-Reachable Components of Established Interest.*
Attack vector Network or Adjacent, Critical or Important, no user
interaction, no or low privileges, CVSS %(estab)s or above, and a component
on the watchlist. Every matching component is listed, including those
carrying a single qualifying vulnerability, with its functional area and its
CVE numbers. No residual is shown.

*All Products and Components with Network-Reachable Vulnerabilities
Requiring No User Interaction.* The same conditions at CVSS %(poolb)s or
above, with no watchlist filter -- every component is listed. The functional
area is shown as a column, left blank for components the watchlist does not
name, which is how a reader sees what the curated list would have excluded.

*Top Five Products and Components -- Vulnerabilities of CVSS %(poola)s+.*
Counted over the whole main body at %(poola)s and above with no
reachability, privileges or user-interaction condition at all. This is the
only table in the report where document and media parsers can surface, since
every other table requires no user interaction. All components tied at the
fifth position are shown, so the table may run longer than five rows.

**Data quality.** Everything in this section is the state of Microsoft's
data in one revision of one document, not a settled property of any
vulnerability. Microsoft revises these documents continuously and defects
of these kinds are usually corrected within days or weeks, which is why the
report dates them to a revision number and says *currently* rather than
stating them flatly. The report also says the other half out loud, because
it is the half that matters to whoever is triaging today: the defect is
expected to be corrected, and it is uncorrected now. A correction that is
coming is not a correction that has arrived.

Flags raised during parsing are reported in two groups. *Structural* flags
mean a record could not be placed reliably -- no CVSS scoreset, no vector,
a score that is absent or will not parse, a FAQ citing CVSS metrics the
record does not publish,
a duplicate CVE identifier, an unmapped product identifier, a severity,
score, vector or exploitation status that varies between affected products,
or an unclear customer-action statement. *Textual* flags mean the record's
own text disagrees with its fields or is missing.

Structural flags are named by record, because each is a specific entry a
reader may want to open; textual flags are summarised by count, because
they fire on ordinary releases in volume. A structural flag holding more
than %(bucketmax)d records states the count and points at the `--json`
record dump instead of naming any, under the same rule the four groups use:
naming some of a larger set means choosing which, and that choice is a
judgement these sections exist to avoid.

Three structural or textual checks were added in version 4.1 and are worth
describing individually.

*FAQ cites absent CVSS* (structural). Microsoft's FAQ boilerplate is
generated from the score, so a FAQ answer quoting a metric by name --
"according to the CVSS metric, the attack complexity is high (AC:H)" --
proves a vector existed when the advisory was written. When the published
record carries no vector, the metrics were lost between authoring and
publication. That is a different defect from a record Microsoft never
scored, it is the kind most likely to be corrected in a later revision, and
the quoted metrics are often the only reachability information such a
record holds.

*Description template failure* (textual). Microsoft's description template
fills the weakness name from the CWE field. When that lookup fails it emits
its literal placeholder -- "No cwe for this issue in <product> allows an
unauthorized attacker to..." -- so the description names no weakness at
all. The check fires on the placeholder text whether or not the record's
CWE field is populated. Until version 4.1 it required a populated CWE
field, on the reasoning that a record with no CWE already raises `no_cwe`;
that was wrong, because the two describe different defects -- `no_cwe` says
Microsoft published no weakness class, while this says the description
itself is unreadable.

*Impact versus vector mismatch* (textual). A stated impact the published
vector denies outright: information disclosure scored C:N, tampering scored
I:N, or denial of service scored A:N. Only those three impacts are tested,
because only those map onto exactly one CVSS impact metric, and the check
fires only when every stated impact on the record is contradicted -- a
record carrying a second, untested impact may have been scored on that one.
Spoofing is deliberately not tested even though it maps onto integrity:
Microsoft routinely scores a credential-leaking spoofing flaw C:H/I:N,
treating the disclosure as the impact and the impersonation as its
consequence. Flagging a convention that heavily would make the check
worthless. The cost of that decision is real: CVE-2026-124194, November's
only exploited entry, is a Spoofing record scored C:H/I:N/A:N whose CWE
describes a missing interface warning and whose FAQ describes an NTLMv2
hash leak -- three fields disagreeing about what the bug is -- and this
check does not catch it. A general CWE-against-impact check would, and
would require a curated mapping from weakness class to expected impact,
which would be a fourth judgement in a tool that currently declares two.
It has not been built.

The **asterisk convention** marks an individual vulnerability whose own text
or scoring contradicts its published vector or severity. It fires on nine
conditions: privileges or user interaction disputed by the record's text in
either direction, the vector disputed by the description in either
direction, duplicate contradictory FAQ answers, severity diverging from
score, and a title whose impact does not match the record. It does not fire
on gaps -- a missing acknowledgement, FAQ or weakness class -- because those
are absences rather than contradictions, and starring them would mark a
large share of every release. The two contradiction checks added in version
4.1, description template failure and impact versus vector mismatch, are
counted but do not raise an asterisk: the convention has meant the same
nine conditions since September 2026, and a new check should be watched
across a run of releases before it is allowed to change what the marker
means. The asterisk's footnote is worded as a statement about the bulletin
as currently published, for the reason given at the head of this
subsection.

### 2.4 The curated lists

Four hand-maintained lists drive the selections above -- three that admit
entries and one that suppresses them. All four are matched as
case-insensitive substrings against Microsoft's component tag, bounded so
that a term cannot match inside a longer word -- "Entra" must not
match "concentrator". Microsoft fragments functional areas across many
component names, so substring matching is necessary: DNS appears as both
"Windows DNS" and "Role: DNS Server", and remote access spans several
separate tags.

* The **edge-exposure list** drives zero-click initial entry. It names
  Microsoft software commonly exposed, directly or indirectly, to attack
  from the Internet. It includes the identity components whose job is to sit
  at or near the perimeter -- AD FS, Web Application Proxy, Entra Connect,
  KDC Proxy, Network Policy Server, OCSP -- because Microsoft's component
  tag does not distinguish an Internet-facing proxy role from an internal
  server, so assuming internal-only would be wrong much of the time. AD CS
  is deliberately not on it: internal PKI belongs to the identity selection
  alone. In 4.1.2 it gained ".NET Framework" and "ASP.NET", after
  CVE-2026-142748 -- an unauthenticated code-injection RCE under IIS -- met
  every numeric condition of the zero-click gate and was excluded only
  because Microsoft tagged it ".NET Framework". The bare term ".NET" was
  considered and rejected: it admits a volume of low-importance entries,
  which is why the family was absent in the first place. The specific
  framework tags do not.
* The **identity-components list** drives the identity selection. It
  deliberately includes the internal-by-design services the edge list
  excludes, because what matters there is what an attacker gets rather than
  where it is exposed.
* The **watchlist** drives the components of established interest. It is
  grouped into functional areas and is a judgement about what usually
  matters, in which how commonly a component is deployed in environments of
  interest is one factor among others.
* A short **suppression list** overrides the edge list for client-side
  components whose names collide with it -- the Remote Desktop and SMB
  clients, the Telnet client, OLE DB providers. A tag matching one of these
  is not treated as Internet-exposed even when an edge term also matches,
  because the exposure in each case is the user's machine reaching out
  rather than a listener an attacker can reach.

A component matching both the edge list and the identity list appears in
both sections. That is intended: a flaw that is both an Internet-facing
entry point and a hit on identity infrastructure is worse than either alone.

## 3. Limitations

The methodologies employed by this script should at most be used as an aid
to, not a replacement for, human judgment.

In particular, the author assumes that anyone who may use the reports
produced by this script to assist with making decisions about patching or
otherwise mitigating vulnerabilities understands the basic concepts and
requirements of vulnerability management in today's world and in particular
that keeping vulnerabilities unaddressed inherently involves security risk.
Moreover the content that is intended by the author to be produced by this
script was fundamentally designed to be used to help people assess only what
vulnerabilities dealt with here should be patched or otherwise mitigated
with the *most* urgency in their environments.

**A special caution:** The author's approach finding value in separating
memory safety and concurrency safety vulnerabilities from others in some
contexts and treating them as probably generally somewhat less likely to be
exploited than other types of vulnerabilities should be considered as at
most describing a general trend and not used to make definitive predictions
about any particular vulnerability. Moreover, the author has identified the
existence of that general trend for Microsoft software developed and
maintained over the last 5-15 years. It should NOT be automatically presumed
to be applicable to code from other vendors or sources.

**An LLM running the script may alter content or presentation.** It may do
so in accord with its own instructions and training, in ways the author
cannot predict and does not necessarily endorse.

**No fixed formula can do what a qualified analyst does.** The gates in this
document test published fields: an attack vector, a privileges requirement,
a score, a component name, a weakness class. They cannot read a bulletin and
recognise that a flaw in a trust decision will matter more than its score
suggests, that a particular component is load-bearing in a way its name does
not reveal, or that two separately unremarkable entries chain into something
serious. Vulnerabilities that turn out to be dangerously abused are
routinely ones that no threshold would have surfaced, and components that
must be patched first are often identified by someone who knows the
environment rather than by a rule applied to a file. Treat every selection
here as a starting point for that judgment, not a conclusion from it.

**Attack complexity is used in only one place**, and only in combination: an
entry is excluded from the zero-click initial entry selection when it is
both of a memory or concurrency safety type and rated high attack
complexity. Neither condition excludes anything on its own. Attack
complexity is not used as a gate anywhere else, and no selection treats a
high-complexity rating as a reason to rank an entry lower. The reason for
that restraint is that Microsoft's attack-complexity ratings have proven
unreliable.

**The numeric gates make no judgement about how widely a product is
deployed**, so obscure products will appear in these lists and should be
read before being discarded. The curated lists are a different matter: the
watchlist in particular reflects the author's judgement about what usually
matters, and how commonly a component is deployed in environments of
interest is one of the factors behind that judgement, among others. So a
component's presence on the watchlist carries an implicit view about its
prevalence; a vulnerability's presence in a numerically gated list does not.

**Everything here depends on Microsoft's descriptions being accurate and
consistent.** Every count and selection rests on Microsoft having described
each vulnerability correctly -- attack vector, privileges required, user
interaction, severity, weakness class, and the prose in the description and
FAQ answers. Where a field is wrong, this report is wrong with it and has no
way to tell. Such contradictions are not rare: in a typical month a number
of entries carry a severity that does not match their own score, contain FAQ
answers that disagree with each other, state in their text that
authentication is required while their vector says otherwise, or carry a
weakness class that the record's own prose contradicts. The asterisk
convention marks the contradictions the script can detect mechanically. It
cannot detect a field that is simply wrong with nothing in the record to
disagree with it.

**This report can only find what Microsoft chooses to describe, and that is
not consistent.** Microsoft is under no obligation to explain how a
vulnerability works, and its descriptions are not written to a uniform
standard. Some identify a mechanism precisely. Many say little beyond a
weakness class, the affected product, whether the attacker needs
authorization, and the impact. Which of those a given entry will be cannot
be predicted, and the same kind of flaw may be described in detail one month
and in outline the next. Any rule that works by reading text therefore
depends on information that may simply not be there, and a serious
vulnerability described only in general terms -- improper authorization
allowing privilege escalation over a network, say -- will not be surfaced by
a wording-based rule here, however consequential it turns out to be. Some
entries carry no weakness class at all, leaving even less to read.

**The curated lists are incomplete by nature and will change.** None is
complete, and none can be. Microsoft invents component names continuously,
so a list assembled against past releases always lags the current one, and a
product can be absent because it scored below a threshold or simply because
the list does not name it. A sizeable share of list terms match nothing in
any given month; a term that never matches across several months may be the
wrong string rather than evidence that the component is safe. The lists are
also versioned and revised, so two readers running different versions of the
script against the same document can get different selections. The footer
records the version for that reason.

**This is a snapshot of what Microsoft asserts today.** Microsoft revises
these documents continuously, sometimes hundreds of times for a single
month, and revisions change scores, severities, affected-product lists,
weakness classes and prose. Entry counts can differ materially between two
downloads of the same month. Every figure in a report is accurate as of the
revision number and release date named in its footer and may not match the
same month fetched at another time. Where a record was missing a score,
vector or weakness class at the time of the run, that is a fact about the
snapshot rather than about the vulnerability, and such gaps are often filled
by a later revision.

**Month-to-month comparison is possible but treacherous.** Nothing in these
reports compares one month against another, and readers who do should
understand why that is unreliable at present. Monthly volume has risen by
more than an order of magnitude in a short period, driven largely by a surge
in machine-assisted vulnerability reporting, and the composition of each
release shifted with it -- the proportion of third-party entries Microsoft
merely relays has fallen substantially over the same period. A higher count
may therefore reflect more reporting rather than more risk, and a component
recurring across consecutive months carries far less information at current
volumes than it once did. Proportions survive comparison better than raw
counts, and comparisons within the exploited-and-disclosed set are the most
defensible of all, because that set has stayed small while everything around
it grew.

%(note_placeholder)s

---

Skill and scripting created by @arekfurt with LLM assistance. Use and
distribute freely with this attribution and disclaimer. Skill and scripting
materials created in good faith but resulting reports may contain important
errors or omissions. GitHub repo: %(repo)s
""" % {
    "version": VERSION,
    "cwe": CWE_SET_VERSION,
    "repo": REPO_URL,
    "alert": GATES["exploited_alert_floor"],
    "zcie": GATES["zcie_floor"],
    "ident": GATES["identity_floor"],
    "attn": GATES["attention_floor"],
    "attn_auth": GATES["attention_floor_auth_critical"],
    "estab": GATES["established_floor"],
    "poolb": GATES["poolb_floor"],
    "poola": GATES["poola_floor"],
    "cmin": GATES["poolb_component_min"],
    "bucketmax": GATES["bucket_name_max"],
    "sigwin": GATES["signature_window"],
    "inj": GATES["injection_floor"],
    "nmem": len(MEMORY_SAFETY_CWES),
    "ncon": len(CONCURRENCY_CWES),
    "note_placeholder": (
        "The Zero Click Initial Entry section is designed to try to surface those\n"
        "(hopefully) relatively few vulnerabilities in a release that have the\n"
        "potential to be most practically dangerous in terms of either (1) mass\n"
        "untargeted exploitation or (2) targeted exploitation where an attacker\n"
        "greatly values the fact that user interaction is not needed to gain initial\n"
        "entry to a network. This is a very challenging thing to do with automation,\n"
        "and the author freely admits that the current formula used is imperfect and\n"
        "should not be relied on to spot all such vulnerabilities."
    ),
}


def render_methodology():
    """The methodology and limitations page. Static text: it describes the
    rules, not this month's data, so it takes no arguments."""
    return METHODOLOGY.strip("\n").split("\n")


def analyst_dump(out):
    """Set-up conditions for further analysis: every record by category,
    with the overlapping selections. Returns lines, like every other mode,
    so it can go to a file as well as to stdout."""
    recs = out["records"]
    L = ["=" * 72,
         "ANALYST DUMP -- full category membership",
         "parser %s | CWE sets %s" % (VERSION, CWE_SET_VERSION),
         "Vuln type column: GENERAL (includes entries whose CWE is absent",
         "or on neither list), MEMCON = memory & concurrency safety.",
         "=" * 72]
    # Printed labels only. TYPE_COMMON's own value and the report dict keys
    # derived from it are untouched: the rename was to what a reader sees.
    short = {TYPE_COMMON: "GENERAL", TYPE_MEMORY: "MEMCON"}
    for key, label in CATEGORY_ORDER:
        rows = [r for r in recs if r["category"] == key]
        L.append("")
        L.append("%s  [%d]" % (label.upper(), len(rows)))
        for r in sorted(rows,
                        key=lambda x: (-(x["base_score"] or 0), x["cve"])):
            L.append("  %-16s %-5s %-9s %-7s %-30s %-9s %-42s %s"
                     % (r["cve"],
                        r["base_score"] if r["base_score"] is not None
                        else "-",
                        r["severity"] or "-", short[r["vuln_type"]],
                        strip_cvss_prefix(r["vector"]), r["cwe_id"] or "-",
                        (r["component"] or "?")[:42], ",".join(r["flags"])))
    L.append("")
    # The selections the two REPORTS are built from, which is not what this
    # block used to print. Until 4.1 it printed the v2-era selections()
    # dict -- attention, preview_rce, under_fire, under_fire_residual,
    # vm_escape -- which omitted the narrow zero-click and identity gates
    # the initial report's urgency tables come from, and included
    # under_fire and under_fire_residual, which correspond to no section of
    # any report. SKILL.md sends a model here to answer follow-up
    # questions, so it was offering CVE numbers belonging to nothing and
    # withholding the ones a reader would ask about.
    #
    # PRESENTATION ONLY. selections() itself is untouched and must stay
    # untouched: _attention_block renders a Deep Dive section from its
    # "attention" key, report["appendix"] is built from four of its keys,
    # and make_fixtures.py asserts against two of them. Untangling that is
    # a later job.
    #
    # Narrow and wide are separate lines because they differ substantially
    # -- November 5 against 17 for zero-click, 3 against 13 for identity --
    # and a reader quoting one document's figure for the other's question
    # is the error this block exists to prevent. vm_escape needs no suffix:
    # its definition is identical in both documents.
    body = report_body(out["records"])
    narrow = _special_groups(body, full=False)
    wide = _special_groups(body, full=True)
    L.append("SELECTIONS (overlapping):")
    for label, rows in (
            ("zero_click_initial", narrow["zero_click"]),
            ("zero_click_deepdive", wide["zero_click"]),
            ("identity_initial", narrow["identity"]),
            ("identity_deepdive", wide["identity"]),
            ("vm_escape", narrow["vm_escape"]),
            ("signature", wide.get("signature", [])),
            ("credential", wide.get("credential", [])),
            ("attention", attention_rows(body))):
        L.append("  %-22s %-3d %s"
                 % (label, len(rows),
                    ", ".join(sorted(r["cve"] for r in rows))))
    # Keyed by component rather than by CVE, so it cannot share the shape
    # above and gets its own sub-block.
    est = established_interest(body)
    L.append("")
    L.append("  established_interest   %d component%s:"
             % (len(est), "" if len(est) == 1 else "s"))
    for comp in est:
        L.append("    %-52s %s"
                 % (comp["component"], ", ".join(comp["cves"])))
    return L


def _write_or_print(text, args, out, stem, ext):
    """Write to stdout, or to a file when asked. One rule for every mode.

    --out wins over --save. --save derives the name from the document's own
    slug, so a file the user saved as msrc.xml still produces
    2026-Oct-initial-report.md. Where the document states no slug there is
    nothing better to fall back on than the input filename, and the name is
    then only as good as what the caller saved the file as.
    """
    text = text.rstrip("\n") + "\n"
    path = args.out
    if path is None and args.save:
        slug = (out["document"].get("id")
                or os.path.splitext(os.path.basename(args.path))[0])
        path = "%s-%s.%s" % (slug, stem, ext)
    if path is None:
        sys.stdout.write(text)
        return
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    sys.stderr.write("Written to %s\n" % path)


def _emit(lines, args, out, stem):
    """A rendered markdown document."""
    _write_or_print("\n".join(lines), args, out, stem, "md")


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", help="path to the CVRF XML file")

    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--full", action="store_true",
                      help="the Deep Dive report instead of the initial "
                           "report")
    mode.add_argument("--full-data", action="store_true",
                      help="the figures behind the Deep Dive report, as "
                           "JSON")
    mode.add_argument("--methodology", action="store_true",
                      help="the methodology and limitations page")
    mode.add_argument("--triage", action="store_true",
                      help="set-up conditions for further analysis: every "
                           "record by category, with the selections")
    mode.add_argument("--verify", action="store_true",
                      help="check the document identifies itself as expected, "
                           "print what it is, and exit")

    ap.add_argument("--out", metavar="PATH",
                    help="write to this file instead of stdout")
    ap.add_argument("--save", action="store_true",
                    help="write to a file named after the document, "
                         "e.g. 2026-Oct-initial-report.md")
    ap.add_argument("--expect", metavar="YYYY-Mon",
                    help="slug the document should be for, e.g. 2026-Oct")
    ap.add_argument("--json", metavar="PATH",
                    help="also write every parsed record to this file")
    args = ap.parse_args()

    if not os.path.exists(args.path):
        sys.stderr.write("No such file: %s\n" % args.path)
        return 2

    # The methodology page describes the rules, not the month, but the file
    # is still parsed first: a reader asking for the methodology of a
    # document that will not parse should hear that, not get a clean page.
    try:
        out = run(args.path, args.expect)
    except InputRefused as exc:
        sys.stderr.write("Input refused: %s\n" % exc)
        return 2

    ok = out["verify"]["ok"]

    if args.verify:
        text = json.dumps({"document": out["document"],
                           "verify": out["verify"],
                           "entries": out["counts"]["total_entries"]},
                          indent=2)
        # The phrase a reader -- or a model following SKILL.md -- is told to
        # look for. Until 4.1 it appeared only on the OTHER modes' failure
        # path, so --verify reported its problems without ever printing the
        # words, and an instruction to watch for them could not succeed on
        # the one command given for the job. Emitted to stderr so it cannot
        # be swallowed by a redirect of the JSON, and ADDITIVE: the findings
        # are still written, --out and --save still honoured, the exit code
        # unchanged. --verify exists to say what is wrong; suppressing its
        # output on failure would defeat the mode.
        if not ok:
            sys.stderr.write("VERIFICATION FAILED: %s\n"
                             % "; ".join(out["verify"]["problems"]))
        # --out and --save used to be accepted here and silently ignored, so
        # a caller that believed a file had been written got none and no
        # warning.
        _write_or_print(text, args, out, "verify", "json")
        return 0 if ok else 1

    # Nothing is emitted on a failed verification. An exit code alone is too
    # easy to miss once a report has scrolled past, and a report from the
    # wrong document is worse than no report.
    if not ok:
        sys.stderr.write("VERIFICATION FAILED: %s\nNothing written. "
                         "Re-download the release.\n"
                         % "; ".join(out["verify"]["problems"]))
        return 1

    if args.full_data:
        _write_or_print(json.dumps(out["report"], indent=1, default=str),
                        args, out, "full-report-data", "json")
    elif args.triage:
        _write_or_print("\n".join(analyst_dump(out)), args, out, "triage",
                        "txt")
    elif args.methodology:
        _emit(render_methodology(), args, out, "methodology")
    elif args.full:
        # Slug unchanged by design: renaming the saved filename would orphan
        # every file already produced under the old name for a change that
        # affects only the document's title.
        _emit(render_full(out), args, out, "full-report")
    else:
        _emit(render_initial(out), args, out, "initial-report")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1, default=str)
        sys.stderr.write("Full records written to %s\n" % args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
