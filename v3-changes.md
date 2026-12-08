# msrc-triage v3.0 draft — what changed and why

Drafted 16 September 2026. Not yet tested end to end. The September 2026
release was the only data this was built and checked against.

## The big change

v2 produced one report with an analysis section made of four parallel
selections over the same population. The relationships between those
selections were unclear to a reader, and the apparatus — pass-through
accounting, sub-classifications, removal order — came before anything a
reader could act on.

v3 is a single report ordered so a reader can stop at any point: what
happened, what was set aside, what the remainder looks like, then the
analysis. Material that used to be in the analysis section but does not earn
its place in that order moved to an on-demand appendix list at the end.

The two-report split (short overview plus fuller version) was considered and
abandoned: the overview grew until it was the main report again.

## Structural changes

- **Exploited and publicly disclosed entries leave the pipeline after the
  opening.** They are covered once, in full, at the top and appear in no
  later section. Considered and rejected: keeping them in the body so they
  could also appear in the selections. The point of the rest of the report is
  working out what to make of entries whose status is unknown.
- **Denial-of-service-only entries are set aside**, with a standing paragraph
  saying why and inviting the reader to ask for them back. In September this
  moved the body from 949 to 893 and changed every downstream table; 18 of
  the 56 were Windows DHCP Server, which is why DHCP's position in the
  component tables shifts.
- **Microsoft-authored Edge gets its own set-aside line.** The script already
  isolated these as `remainder` and `missing_cvss`; they now have a home.
- **New general-information tables:** privileges required, and the
  vector × privileges × user-interaction matrix.
- **The four buckets moved into the analysis section**, where they now open
  it. They are the author's frame, not Microsoft's data, and the
  general-information section is kept to direct readings of Microsoft's
  fields.
- **Two new component tables** replace the old concentration table: top five
  by more-commonly-exploited count at 8.0+, and top ten by all entries at
  8.0+ with average CVSS.
- **Two new selections:** zero-click entry, and identity.
- **Moved to on-demand:** key products under fire, VM escape, standalone
  preview-pane RCE, curated-list residuals, data-quality notes.
- **Top-of-report exploited alert.** When a month has an exploited-in-the-wild
  vulnerability with a network or adjacent vector scoring 8.8 or above, it is
  called out in its own paragraph immediately after the opening, before the
  totals. Silent otherwise. Exploited only, not disclosed-only. The floor is
  deliberate and is recorded in the honest-limitation section: it is the same
  floor CurveBall would have failed, accepted because the alert earns its
  place by firing rarely. September 2026 fires nothing — both exploited
  entries are local 7.8 elevation of privilege.
- **No baseline comparison.** Deliberate. At a general level the only
  comparison available is that there are far more vulnerabilities than there
  used to be, which is not worth a table.

## Script changes

`parse_cvrf.py` version string is now `3.0-draft`. Everything v2 did is
retained; v3 adds a section at the end of the analysis code:

- `EDGE_EXPOSURE` — ~38 substring terms for components commonly exposed at
  the network edge, with `EDGE_EXCLUDE` for client-side tags that would
  otherwise match.
- `IDENTITY_COMPONENTS` — ~19 terms for identity and authentication
  components, deliberately including the internal-by-design services the edge
  list excludes.
- `credential_leak()` — matches credential terms against Microsoft's answer
  to "what type of information could be disclosed" **only**, never the whole
  record. A whole-record match was tried and pulled in a DHCP memory-read
  entry on incidental wording.
- `zero_click_entry()`, `identity_network()`, `report_tables()`.
- `_tie_marked()` — the component-table tie rule.
- New CLI flag `--report-data`, printing every v3 figure as JSON.

The v2 `--markdown` generator is untouched and still emits the v2 structure.
It should not be used for the current report.

## September 2026 figures, for regression checking

| Figure | Value |
|---|---|
| Total entries | 1,228 |
| Microsoft-authored | 977 |
| Report body | 893 (105 Critical, 788 Important) |
| Set aside: pass-through / exploited / cloud / mobile / VS Code / Edge / DoS | 251 / 2 / 9 / 3 / 12 / 2 / 56 |
| Buckets: network+adjacent / local+physical | 402 / 491 |
| Bucket × type: N+A common / N+A memory | 80 / 322 |
| Bucket × type: L+P common / L+P memory | 59 / 432 |
| Particular concern | 7 |
| Zero-click entry | 19 (4 common, 15 memory) |
| Identity | 11 (5 common, 6 memory) |
| Identity, local-only (not shown) | 21 |
| Under fire / residual | 19 / 15 |
| VM escape | 3 |
| Zero-click residual | 46 |
| Exploited alert | 0 (both exploited entries are local 7.8) |
| Microsoft-authored Edge | 2 | 
| Defender | 0 |
| Funnel reconciles | yes (1,228 accounted for) |
| Matrix rows populated | 15 of 24 |

## Invocation

The frontmatter trigger was narrowed to **explicit invocation only**: the
skill fires when the user asks for it or for the Patch Tuesday report by
name, and the description names the topical terms that must NOT fire it —
MSRC, CVRF, the Security Update Guide, a monthly release, a 2026-Sep.xml
filename. Rationale: those terms come up constantly in the author's
responsible-disclosure and vulnerability-research work, where starting a
Patch Tuesday workflow is wrong. Naming the excluded terms explicitly is
more reliable than omitting them, since a bare topical description still
attracts matches on its subject matter. Cost, accepted: ambient phrasings
like "let's do this month's patches" no longer trigger the skill.

## Fixes from the second external review (16 Sep)

That review read the v3 SKILL.md paired with the v2.2 script, so its headline
finding — that the script implements none of v3 — was a packaging error, not a
missing script. **The script must ship from the same place as SKILL.md.** Two
of its findings did not hold against the real draft: a vector-present,
severity-null entry already lands in the missing-data bucket (missing is
tested first), and `v3-changes.md` exists. Everything else was taken:

- **Boundary-aware curated-list matching.** "Entra" is a substring of
  "Central" and "Concentrator"; "IIS", "NPS", "FTP" and "QUIC" are short
  enough to collide. Terms now match on letter boundaries. Deliberate
  consequence: "FTP" no longer matches "SFTP", which is covered by "OpenSSH".
  September output unchanged, verified by diff.
- **Low severity** added to the funnel-close clause. Microsoft publishes Low;
  the sentence previously named only Critical, Important, Moderate and
  unrated, so a month with a Low entry would have tripped the skill's own
  reconciliation check.
- **"Moderate or low severity"** replaces "Medium or low severity" — Microsoft's
  tier is Moderate.
- **Docstring version** corrected to 3.0-draft.
- **Two-row table** now says explicitly that its rows are the two vector
  buckets, not all four.
- **The 9.0 CVE-naming rule** is stated to win over the cloud bullet's
  instruction to name its highest scorers.
- **Standing paragraphs are exempt** from the one-to-three-sentence prose
  limit, so they are not trimmed.
- **Absolute script path** stated up front rather than as a fallback.
- **Single-record retrieval procedure** added: write `--json` to a file and
  extract one CVE with a one-liner, never load it into the conversation.
- **Email-reader qualifier** added to the on-demand section, which otherwise
  addresses a reader who may not be in the session that produced the report.

Still open from that review: SKILL.md is 638 lines against a 500-line
guideline (split the reference sections only if portability to other
platforms matters), and a ScoreSet carrying a BaseScore but no Vector is
still discarded whole.

## Fixes from the third external review (16 Sep, run against the real v3 script)

This review had the correct script and found real defects by execution. All
fixed; `tests/make_v3_fixtures.py` now covers each one.

- **Edge carve-out was broken.** `edge_entries()` matched the bare substring
  "edge" across every category: a mobile Edge entry and an exploited Edge
  entry were each counted a second time on the Edge line, and Azure IoT Edge
  and Azure Stack Edge left the funnel entirely — on no set-aside line and in
  no bucket. Microsoft-authored Edge is now a real category assigned in
  `categorise()`, matched boundary-safe on the full name "Microsoft Edge",
  tested after mobile and VS Code. `report_body()` loses its CVE-exclusion
  hack and returns `MAIN_BODY` plainly.
- **Funnel reconciliation added.** `funnel.reconciles` and
  `funnel.reconciliation` compare the set-aside lines plus the body against
  the document total. SKILL.md orders a stop when it is false. This is the
  check that would have caught the Edge bug without a reviewer.
- **`zero_click_exploited` was always empty by construction** — built from
  the body, which excludes exploited entries, then intersected with them.
  Now computed by running both arms over the exploited records directly.
- **Defender implemented** as a real category keyed on the three tags, with
  its own funnel line.
- **`--report-data` extended** with the `document` block (dates, revised
  flag, verify result), a `quality` split into structural and textual flags,
  a severity split of below-Important, and Defender counts. The health
  sentence now has a definition: structural flags only.
- **CLI:** `--report-data` refuses and exits non-zero on failed verification;
  `--report-data --json` writes the file; bare `--json` no longer dumps the
  v2 text report to stdout.
- **Tie degenerate case:** all-tied no longer returns an empty table, and the
  wording drops "further" when nothing precedes the block.
- **`credential_leak()`** uses search rather than an anchored match, so an
  information-type FAQ that does not begin with the question still matches.
- **The DoS standing paragraph** no longer hardcodes "none rated Critical";
  the clause is filled from `funnel.denial_of_service`, which carries the
  Critical count and maximum score. The script does set aside Critical
  DoS-only entries, so the hardcoded text would eventually have been false.
- **Set-aside bullets** carry counts plus any CVE at 9.0+, resolving the
  conflict with the 9.0 naming rule.

September figures are unchanged: every diff against the previous run is a
newly added key, and body 893 / zero-click 19 / alert 0 hold.

## Fixes from the fourth external review (17 Sep)

- **`STRUCTURAL_FLAGS` named ten flags that do not exist.** Written from
  memory instead of from the `flags.append()` calls, so every real structural
  defect was filed as textual and the opening health sentence would have
  called a broken release clean — worse than the gap it replaced. The set is
  now taken from the emitted names, an `ALL_FLAGS` set lists every flag the
  script appends, a module-level assertion fails on import if
  `STRUCTURAL_FLAGS` drifts out of it, and any emitted flag in neither list
  appears under `quality.unclassified` rather than silently as textual.
  Tests now plant each structural condition and assert where it lands; the
  previous test only checked that two keys existed, which could not fail for
  the right reason.
- **Quality counts exclude pass-through records**, matching the `flags` block
  in `run()`. This changed September's textual counts substantially (no
  acknowledgement 300 to 49, no FAQ 272 to 65) because most gaps were in
  relayed third-party records, which say nothing about this release.
- **Tie contract is consistent:** the collapse tuple is always two elements;
  the all-tied case returns its rows with no tuple, and
  `components.top5_all_tied` / `top10_all_tied` tell the report to drop the
  word "further".
- **Dead `seen` loop** removed from the reconciliation block.

## Open items — resolve during testing, not by guessing

0. **Fixed 16 Sep, after an independent audit of the v2.2 plugin copy
   surfaced the reasoning:** `report_body()` gated on `VECTOR_GROUPS`
   (network and local) rather than `MAIN_BODY`, which made the
   below-Important and missing-data buckets permanently empty by
   construction and silently dropped any Moderate non-Edge entry out of the
   funnel. The body is now `MAIN_BODY` minus the Edge carve-out and minus
   denial-of-service; the four buckets are mutually exclusive with missing
   data tested first; removal-order item 8 is gone from SKILL.md; and the
   funnel close takes a conditional third clause. September figures are
   unchanged — verified by diffing `--report-data` before and after — because
   the month's only Moderate and unrated entries are the two Edge records.

1. **Eleven edge-list terms have never been seen in a real MSRC record.**
   FTP, Telnet Server, Network Policy Server, NPS, Web Application Proxy,
   Entra Connect, KDC Proxy, Internet Information Services, IIS, QUIC, SNMP,
   Power BI Report Server, Reporting Services. These came from memory of tag
   wording, not from data. Confirm against `--analyst` output across two or
   three months before trusting them.
2. **The identity list is new** and has been exercised against one month.
3. **The Defender line has never fired.** These updates usually ship outside
   Patch Tuesday. The rule is tag-only by necessity — no record field
   confirms automatic delivery, and Defender entries do not carry "no
   customer action required", because an organisation managing engine
   distribution internally still has to push them.
4. **The Edge line degenerates when no entry is Critical or Important.** In
   September both Edge entries were outside those ratings — one Moderate, one
   unrated — so a Critical/Important count reads "0 and 0", which is true and
   useless. Needs a wording rule.
5. **The severity breakdown appears twice**, in the opening and at the head
   of "The Vulnerabilities". Intentional, confirmed.
6. **The multi-impact branch has never fired.** Microsoft appears to
   designate a single worst impact per CVE. Handling is kept anyway; the
   wording stays silent until it triggers.
7. **A `PR:L` credential-assisted variant of the entry list is deferred**,
   not rejected. See "Approaches considered and set aside" in SKILL.md for
   why the 8.5-floor experiment was abandoned.
8. **No selection-gate tests exist.** The existing 20 fixtures are all
   regression tests for past defects. A golden-counts test against one real
   month — the table above is the obvious seed — would catch categorisation
   drift, which the current suite cannot.
9. **Dead code:** `current_release_slug()` and `cvrf_url()` are defined and
   never called. Either delete them or default `--expect` to the computed
   slug — an earlier review suggested a `--url` mode built from them, which
   would also move Step 1's date arithmetic out of the model. Still open.
10. **Docstring version drift.** The module docstring still opens with a v2
    version line and carries a changelog bullet that a later version
    reverted. Move the changelog out of `--help`.
11. **Adjacent-vector inconsistency in the v2 selections.** `attention` and
    `preview_rce` require `av == "N"`; `under_fire` uses `category ==
    "network"`, which includes `AV:A`. Harmless while those are on-demand
    only, but it should be made uniform.
