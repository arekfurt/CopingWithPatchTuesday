# What changed in 4.1

4.1 is a correctness and documentation release on top of 4.0. No part of the
workflow in `SKILL.md` changes. Most of what is listed here was found by two
independent reviews of the 4.0 code and its generated documents, and by
running 4.0 and 4.1 side by side against the same real releases.

Read `v4-changes.md` for the 3.0-to-4.0 release, which is where the current
shape of the tool was set.

---

## 1. Advisory-only bulletins are set aside first

An entry whose identifier does not begin `CVE-` is not a vulnerability. In
practice that means an MSRC `ADV` number: October 2026's ADV260001,
"Hardening changes for ReFS volumes on removable media", states impact "Not
a Vulnerability", no severity and no score.

Before 4.1 there was no such step and that entry fell through to the
missing-CVSS category, where it was counted in October's main body as a
vulnerability whose placement was unknown.

The step has to be **first** rather than merely present, and this decides
the whole vocabulary of the funnel: no figure after the removal could
honestly be called a count of vulnerabilities while entries that are not
vulnerabilities remained in it. So the document total is now reported as
**entries**, and every figure downstream of this step as
**vulnerabilities**. The at-a-glance line that read "Advisories in the
release" now reads "Entries in the release", because "advisories" is the
word this release reserves for ADV bulletins.

The test is on the `CVE-` prefix, not on the full `CVE-YYYY-NNNN` shape.
That is deliberate: a strict shape test would also treat an unexpectedly
formatted CVE identifier as "not a vulnerability" and drop it out of every
vulnerability figure, which is the more dangerous of the two errors
available here. An oddly formatted CVE left in the population is visible and
countable; one silently removed from it is neither.

A new `NOT_MS_VULN` constant now names the categories excluded from every
figure the report presents as a count of vulnerabilities, and from every
judgement about the quality of Microsoft's vulnerability data.

## 2. The full report is now the Deep Dive

The old title claimed completeness the document does not deliver, and
implied it was a superset of the initial report. Its opening now states what
it is: a set of different views of the same release accumulated over time;
not a systematic survey, so absence from it means nothing; deliberately
overlapping and in places repetitive; **not** a superset of the initial
report, since each document carries material the other omits; and written
for an analyst working a release in depth.

The `--full` flag is unchanged, and so is the `--save` filename stem
(`...-full-report.md`). Renaming either would break existing invocations and
orphan existing files for a change the reader never sees.

## 3. Three new data-quality flags

**`faq_cites_absent_cvss`** (structural, named by record). Microsoft's FAQ
boilerplate is generated from the score, so a FAQ quoting a metric by name
-- "according to the CVSS metric, the attack complexity is high (AC:H)" --
proves a vector existed when the advisory was written. A published record
with no vector and such a FAQ is a different defect from one Microsoft never
scored: the metrics were lost between authoring and publication, which is
the kind most likely to be corrected in a later revision. The quoted metrics
are often the only reachability information such a record carries.

**`description_template_failure`** (textual, counted). Microsoft's
description template fills the weakness name from the CWE field; when the
lookup fails it emits its literal placeholder, so the description reads "No
cwe for this issue in <product> allows an unauthorized attacker to..." and
names no weakness at all. It fires on the placeholder text whether or not
the record's CWE field is populated. An earlier draft of this check required
a populated CWE field, on the reasoning that a record with no CWE already
raises `no_cwe`; that was wrong, because the two describe different defects.
`no_cwe` says Microsoft published no weakness class. This says the
description itself is unreadable.

**`impact_vs_vector_mismatch`** (textual, counted). A stated impact the
published vector denies outright: information disclosure scored `C:N`,
tampering `I:N`, or denial of service `A:N`. Only those three impacts are
tested, because only those map onto exactly one CVSS impact metric, and the
check fires only when every stated impact on the record is contradicted.

Spoofing is deliberately **not** tested, though it maps onto integrity.
Microsoft scores a credential-leaking spoofing flaw `C:H/I:N` as a matter of
routine, treating the disclosure as the impact and the impersonation as its
consequence. Flagging a convention that heavily would make the check
worthless. The cost is real and should be understood rather than forgotten:
CVE-2026-124194, November 2026's only exploited entry, is a Spoofing record
scored `C:H/I:N/A:N` whose CWE describes a missing interface warning and
whose FAQ describes an NTLMv2 hash leak -- three fields disagreeing about
what the bug is -- and this check does not catch it. A general
CWE-against-impact check would, and would require a curated mapping from
weakness class to expected impact, which would be a judgement in a tool that
declares a small and fixed number of them. It has not been built.

The two new contradiction checks are **counted but do not raise an
asterisk**. The asterisk has meant the same nine conditions since September
2026, and a new check should be watched across a run of releases before it
is allowed to change what the marker means.

## 4. Data-quality findings are dated to the document's revision

Microsoft revises these documents continuously and defects of the kinds
listed above are usually corrected within days or weeks, so none of them is
a settled property of a vulnerability -- only of one revision. The
data-quality section now opens by naming the revision, and says *currently*
rather than stating its findings flatly. The asterisk footnote carries "as
currently published".

The section also says the other half out loud, because it is the half that
matters to whoever is triaging today: the defect is expected to be
corrected, **and it is uncorrected now**. A correction that is coming is not
a correction that has arrived.

September 2026 is the worked example of why this matters. Observed at four
revisions, its entry count more than doubles while its main body moves by
three:

| revision | entries | MS-authored | main body |
|---|---|---|---|
| 254 | 1170 | 975 | 893 |
| 310 | 1228 | 977 | 893 |
| 527 | 1547 | 980 | 894 |
| 4152 | 2776 | 1000 | 896 |

1581 of the 1606 entries added over that month are third-party pass-through,
and of the 25 Microsoft-authored additions, 18 are cloud entries requiring
no customer action. The funnel is doing exactly what it was built for.

## 5. Gate changes

**Zero-click arm A's impact test is now a disjunction.** An entry-enabling
impact (remote code execution, elevation of privilege, security feature
bypass), **or** any other impact where Microsoft rates the entry Critical,
denial of service alone excepted. Everything else is unchanged on both
paths: `C:H`, `I:H`, the score floor, `AV:N`, `PR:N`, `UI:N`, the
edge-exposure list and the hard-memory exclusion.

The second path exists because the impact label is the field these records
show to be unreliable. October 2026 held five Spoofing entries meeting every
other condition, including CVE-2026-96252 -- AD FS, 9.1, `AC:L`,
unauthenticated, no user interaction, whose FAQ describes relaying a validly
signed SAML response to create a session and obtain tokens. It is expected
to fire rarely: it adds no records across July, October or November 2026,
because all five of those are rated Important rather than Critical. The
Critical requirement is what keeps the path narrow.

"Denial of service alone" is the exclusion, not "mentions denial of
service". A Critical record labelled both DoS and something else still
qualifies, because a crash that also achieves something is not a
denial-of-service vulnerability. The test matches the funnel's own, so the
two places that decide what DoS-only means cannot drift apart.

**The virtualisation matcher was widened** from Hyper-V alone to Hyper-V and
VMSwitch. The virtual switch was previously missed.

**The edge-exposure list gained** `Dynamics NAV`, `RDP`, `DHCP Server`,
`Message Queuing`, `Server Network driver`, `Reliable Multicast`, `RMCAST`
and `Azure Front Door`. Front Door is a reverse proxy and web application
firewall whose function is to sit on the public Internet in front of an
origin; November 2026's CVE-2026-118742, 8.6 and unauthenticated, could not
reach the zero-click gate for want of the term. Application Gateway, API
Management and Traffic Manager are the obvious neighbours and were
deliberately left out: none has been tested against real data, and this list
has a demonstrated false-positive problem, since the bare term `SQL Server`
matches the JDBC and ODBC client drivers and SQL Server Management Studio.

**The attention floor was split.** `attention_floor_auth_critical` (8.5)
admits an entry at 8.5 or above where the attacker needs low privileges and
Microsoft rates the entry Critical, instead of the flat 9.0 floor.

## 6. Reporting corrections

**The severity cross-tabulations' bottom row** is labelled *total (excluding
missing CVSS data)* when something is excluded, and `Total` when nothing is.
The four data columns are built from `AV` and `PR`, both read off the
vector, so a record with no vector has no column to occupy and the row
cannot include it. A sentence below each table accounts for the difference.

**The attack-vector by privileges by user-interaction matrix gained a "Not
stated" row**, counted as the residual. It previously summed to less than
the main body -- 1015 of 1024 in November 2026 -- under a sentence stating
that every table but the impact table sums exactly.

**The structural data-quality table now filters record names** to the same
Microsoft-authored population its rows come from. October 2026 read
`no_cvss_scoreset | 80` where one Microsoft-authored record was missing a
scoreset and the other 79 were pass-through or the advisory bulletin -- and
because 80 exceeds the naming cap, the table withheld the one CVE the
section exists to surface.

**The naming cap applies to the structural flags too.** Above
`bucket_name_max` the table states a count and points at the record dump,
rather than naming an arbitrary first twelve and appending "and N more".
Choosing which of a larger set to name is the judgement these sections exist
to avoid.

**The `--triage` selections block now prints the selections the reports are
built from**: zero-click and identity each as the initial report's narrow
gate and the Deep Dive's wide one, plus VM escape, signature, credential,
attention, and a sub-block for established interest keyed by component. It
previously printed a v2-era set that omitted the narrow gates the urgency
tables come from, and included two selections corresponding to no section of
any report.

**`--verify` prints `VERIFICATION FAILED`** when verification fails, above
the findings it already wrote. Until 4.1 that phrase appeared only on the
other modes' failure path, so `--verify` reported its problems without ever
printing the words SKILL.md tells a model to watch for. It is additive: the
findings are still written, `--out` and `--save` are still honoured, and the
exit code is unchanged.

**Smaller fixes.** The flaw-type table's columns are headed *General* and
*Mem. & conc. safety* rather than "More commonly exploited types", which
asserted more than the paragraph above it. The severity line reads "All N
are rated Critical or Important" when nothing is left over, instead of
repeating the same number twice. The "Other Vulnerabilities That May Warrant
Particular Attention" section no longer claims to hold only flaws that are
"not an entry point, not identity infrastructure and not a virtual machine
escape", which was false -- that section applies no such exclusion, and
overlap with the other callouts is expected.

## 7. The methodology page

§2.1 was rewritten against what the initial report actually emits. It
previously promised two at-a-glance bullets no report produces, described
the Deep Dive's special-note structure as though it were the initial
report's, and never mentioned the four pools, the urgency tables or the
endnotes -- which is to say it did not mention either main section of the
document it claims to describe.

Corrected elsewhere on that page: the retracted "types more exploited in
recent years" label; "crossing out of the guest onto the host", which
promised a direction the VM-escape gate never examines; "three
hand-maintained lists" where there are four; the claim that the two
documents' at-a-glance blocks are byte-identical, which is true of the
bullets and not the headings; and the claim that the exploited-and-disclosed
section is produced exactly as in the initial report, when the Deep Dive
abbreviates the impact column.

**Month-specific measurements were removed.** The page is static text
regenerated with every release, so a count of how often a flag fired in
three particular months would appear in every future release's methodology
with no connection to the document in hand. What remains is historical
justification that does not go stale: ADV260001 as the worked example for
the advisory step, CVE-2026-124194 as the case
`impact_vs_vector_mismatch` does not catch, and the date the asterisk
convention was fixed.

## 8. Thresholds

`divergence_high` (9.0) and `divergence_low` (7.0) moved into `GATES` from
literals inside `quality_flags`. The project's invariant is that every gate
figure lives in that dict so the methodology text and the code can be
checked against each other by reading one screen, and a live gate firing on
dozens of records a month was invisible to anyone reading it.

Endnote 3 of the initial report now interpolates its two thresholds from
`GATES` rather than stating them in prose, so moving either gate can no
longer leave the report describing criteria it does not apply.

Remaining violations of that invariant, not fixed here: `SCORE_BINS`'s eight
published band boundaries, the row limits passed to `_tie_marked`, and its
collapse threshold.

## 9. The test suite, and what it does not cover

The suite was finished last, after everything above. All four parts run from
inside the package, and each prints its own totals. No count is written into
this document or into `SKILL.md`: a stated figure went stale three times
and sent three separate readers off to report the documentation as wrong,
because `make_v4_fixtures.py` holds more checks than an ordinary run
performs -- some need a real MSRC release, which is too large to ship here.
The suite names each skipped group, its size and the file it wanted, and
computes its own total, so the run itself is the authority.

`test_golden.py` pins its counts to September 2026 revision 310, by sha256.
All 27 of the 4.0 figures reproduce exactly from that document, so the five
that moved in 4.1 are individually attributable to the edge-exposure
additions and the split attention floor, and the other 22 are unchanged. It
exits 3, rather than reporting success, when that document is absent or its
hash does not match, and it asserts its own check count so a run that
performs fewer checks than expected fails instead of passing quietly.

**What none of that covers.** September contains no advisory-only bulletins
at any observed revision, and no VMSwitch entry. A passing golden test is
therefore **not** coverage of this release's headline funnel step or of its
widened virtualisation matcher; both are exercised only against synthetic
input. The golden test says so in its own output rather than leaving the
reader to work it out. October 2026 does contain an advisory-only bulletin
and would close the first of those two gaps; that is a 4.2 item.

The deeper limitation is unchanged and not fixable by adding fixtures: these
tests establish that the gates compute what they are specified to compute.
Whether the specification picks out the vulnerabilities that matter is a
judgement, and section 5 above is an instance of that judgement being
revised because a real release showed the old specification wrong.

## 10. Cross-platform and other-LLM use

Three changes, none of which touch the analysis. They were made late in 4.1
after an independent review of the package by a non-Claude assistant, which
found the first one.

**Report and JSON output are now written as UTF-8 explicitly.** Both
`--out` and `--json` opened their file without naming an encoding, so they
inherited the platform default. On Windows that is usually cp1252, which
cannot represent several characters Microsoft uses routinely. The defect
could not fire at the time it was found -- every mode across July, October
and November 2026 emitted pure ASCII -- but that is incidental rather than
guaranteed: those three documents carry non-ASCII in 68 records, in fields
the script reads, including a non-breaking hyphen and a non-breaking space.
Output stays ASCII only because the reports print derived values rather than
echoing document prose. Any change that echoes prose, or any month where a
printed component name acquires such a character, would have crashed `--out`
on Windows. Two keyword arguments; no output differs.

**`make_v4_fixtures.py` now reports the checks it did not run.** Several of
its checks need a real MSRC document, which is too large to ship here, so an
ordinary run performs fewer than the file holds and used to print only the
number it ran. The maintainer table in `SKILL.md` stated the full figure,
and the mismatch led three separate readers to conclude the documentation
was wrong. No count is written down anywhere now, in this file or in
`SKILL.md`. The suite names each skipped group, its size, and the file it
wanted, and computes the total
rather than asserting it.

**`CHATGPT.md` is new, and the one Claude-specific instruction in `SKILL.md`
is no longer phrased as a shell command.** Step 1 said to run `date`; it now
says to establish the date from the execution environment and gives the
shell and Python forms as examples. The absolute-path paragraph now says
what to do when `/mnt/skills/plugins/` does not exist. `CHATGPT.md` covers
the upload-the-archive route, and insists on two things in particular: that
reports be written with `--out` and handed over as files rather than pasted,
because a long paste is where an assistant is most likely to summarise; and
that an assistant unable to execute the script say so rather than analyse
the XML itself. That route is **provisional and untested by its author**,
which the document states in its first line.

## 11. 4.1.1 -- five fixes found by independent review

Two independent reviews of the finished 4.1 package, by different models
working the same brief without sight of each other's findings, produced the
changes below. The 4.1 version string was published to Claude before these
were made; 4.1.1 is the first version in which they exist.

**The identity list could not match the Key Distribution Center.** The term
was the bare acronym `"KDC"`, which does not occur in Microsoft's tag
`Windows Key Distribution Center`. CVE-2026-69712 -- Critical, 8.8,
`AV:N/AC:L/PR:L/UI:N`, CWE-416 use-after-free, remote code execution in the
KDC itself -- was therefore absent from Core Identity Infrastructure at every
observed September revision. One reviewer found it; the golden test had
pinned the omission as correct. Four pins moved: `identity_narrow` 5 to 6,
`identity_wide` 11 to 12, and the two union counts downstream of them, each
annotated with the cause.

The term is now `"Key Distribution"`, not `"Key Distribution Cent"`. The
first attempt used the truncated form to catch Center and Centre alike, and
it matched nothing whatsoever: the matcher is boundary-anchored, so a term
ending mid-word can never match. The entire suite stayed green, because
nothing in it tested the tag the fix existed for. `"KDC Proxy"` is now an
explicit term as well -- the old acronym had been matching the Proxy, which
is the only reason it was ever on the list, so replacing one term with the
other fixed one omission and silently created another. The fixtures caught
that one.

**The two zero-click arms disagreed.** 4.1's Critical-severity allowance
(section 5) went into the narrow arm and not the wide one, so a Critical
Spoofing entry on an edge-exposed component with C:H, I:H and a score over
the floor entered the initial report's selection and not the Deep Dive's --
against the subset property that the function's own docstring, `SKILL.md`
and the methodology page all assert. Latent on every real document to date.
Both reviewers found this independently, which is the strongest signal
either review produced.

**A crafted CVE identifier could forge the skill's own output delimiter.**
`vuln:CVE` is free text and was the one such field not passed through
`clean()` at parse time, reaching report output as prose. A document whose
identifier contained a newline followed by `----- end script output -----`
put that delimiter alone at column zero inside the Deep Dive's bucket-naming
line -- inside the region `SKILL.md` reserves for the assistant's voice,
followed by whatever reassurance the document's author chose. Demonstrated,
then fixed and re-demonstrated at zero. The same one-line change also stops
a real identifier arriving with stray whitespace from failing the `^CVE-`
anchor and being filed as an advisory with no CVE, dropping it out of every
vulnerability figure in both reports. As defence in depth the two bare
joins that bypass `_cell()` now pass through it, so a field added to those
lines later inherits the protection rather than depending on everything
upstream staying clean.

**The urgency tables asserted the wrong year.** CVE numbers are shortened
there and the caption names the prefix once, taking the year from the
document ID -- but a monthly release is not confined to one year. September
2026 revision 310 carries two CVE-2025 identifiers and November one, and for
those the caption turned a real identifier into one belonging to a different
vulnerability. An entry whose year differs from the document's is now printed
in full and opts out of the convention, which the caption says.

**Report and JSON output are written as UTF-8 explicitly** -- see section 10,
where this was recorded when it was made.

Two checks were added for the class of defect the KDC term belongs to: the
Key Distribution Center in both spellings, with a guard that the short term
has not become a wildcard; and a census of curated terms that match nothing,
unconditional for terms that cannot match even themselves and conditional on
a real document for terms that match no component tag in it. The first was
confirmed to fail when the broken term is re-introduced.

Everything the reviews raised and this release does not address is in the
project's backlog rather than here.
