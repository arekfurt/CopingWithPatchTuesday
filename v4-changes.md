# msrc-triage 4.0 -- what changed

Written 13 October 2026. Previous version: 3.0 (see `v3-changes.md`).

Verified against the September 2026 document, revision 310 (1,228 entries),
which is the only real document any of these numbers were checked against.

---

## 1. The script now emits finished documents

v3 printed a text digest and a JSON blob and left the assembly of a report
to whatever was reading it. v4 renders the documents itself, so that running
the same version against the same file returns the same report regardless of
what is running it.

Six modes, replacing `--markdown` and `--report-data`:

| Invocation | Output |
|---|---|
| `parse_cvrf.py FILE` | the initial report |
| `parse_cvrf.py FILE --full` | the full report |
| `parse_cvrf.py FILE --full-data` | the figures behind the full report, as JSON |
| `parse_cvrf.py FILE --methodology` | the methodology and limitations page |
| `parse_cvrf.py FILE --triage` | every record by category, with the selections |
| `parse_cvrf.py FILE --verify` | what the document says it is, then exit |

Each writes to stdout by default. `--out PATH` writes to a named file;
`--save` derives the name from the document's own slug rather than from the
input filename, so a file saved as `msrc.xml` still produces
`2026-Oct-initial-report.md`. `--json PATH` additionally writes every parsed
record. `--expect YYYY-Mon` asserts which month the document should be.

**No report is emitted on a failed verification.** An exit code alone is too
easy to miss once a report has scrolled past, and a report built from the
wrong month's document is worse than no report. `--verify` is the exception
and must be, since its job is to say what is wrong: it writes its findings,
and from 4.1 it prints `VERIFICATION FAILED` above them. This section said
"in any mode" until 4.1, which was never true of `--verify`.

`--triage` writes to stdout by default, like every other mode, and honours
`--out` and `--save`. It is a working dump to read in place rather than a
document to hand anyone, but nothing prevents writing it to a file, and
SKILL.md Step 6 instructs exactly that. This section claimed it was
stdout-only until 4.1.

## 2. All thresholds are in one block

```python
GATES = {
    "zcie_floor": 8.1,          "identity_floor": 8.0,
    "attention_floor": 9.0,     "established_floor": 9.5,
    "poolb_floor": 8.1,         "poolb_component_min": 3,
    "poola_floor": 8.0,         "poola_rows": 5,
    "exploited_alert_floor": 8.8,
    "initial_report_cut": None, "signature_window": 120,
}
```

Version 4.1 added four more: `attention_floor_auth_critical` (8.5),
`bucket_name_max` (6), and `divergence_high` / `divergence_low` (9.0 and
7.0, which were literals inside `quality_flags` until then). Read the dict
in the script rather than this block, which is a snapshot of 4.0.

Previously these were literals scattered through the selection functions,
which is how three of the five drift items in section 6 went unnoticed. The
methodology page reads its figures from this block, so a threshold cannot be
changed in the code without the published methodology changing with it.

## 3. Two reports, and the initial report's selections are strict subsets

The design the two reports rest on: **the initial report can never show an
entry the full report omits.** Note what this does and does not claim. It is
true of the special-note *selections*, each of whose narrow conditions is an
added restriction on the wide one. It is not true of the two documents:
4.1's Deep Dive says so in its own opening, since each document carries
material the other omits.

The special-note categories now have two versions. The full report uses the
wide gates; the initial report uses the narrow September gates, each
condition of which is an added restriction on the wide one. On September:

| Category | Initial report | Full report |
|---|---|---|
| Zero-Click Initial Entry | 10 | 19 |
| Core Identity Infrastructure | 5 | 11 |
| Virtual Machine Escape | 3 | 3 |
| Certificate, Key and Signature Validation | -- | 3 |
| Credential Leakage | -- | 3 |
| **distinct vulnerabilities** | **18** | **38** |

The subset property is asserted by test, both on September and on synthetic
records, rather than argued for in a comment. VM escape has one definition:
there is no looser version of crossing out of a guest onto the host.

## 4. New selections

* **`signature_screen`** -- certificate, key and signature validation.
  Three groups, each pairing a verb set with a subject set within 120
  characters in either order, across sentence boundaries, matched on word
  boundaries, with **no requirement that a negating word be present**.
  CurveBall (CVE-2020-0601) is described by Microsoft as a spoofing flaw in
  "the way Windows CryptoAPI (Crypt32.dll) validates Elliptic Curve
  Cryptography (ECC) certificates" -- no "improperly", no "fails to". A
  screen requiring a negating qualifier misses the canonical case of its own
  category, which is now a fixture.
* **`credential_leakage`** -- information disclosure where Microsoft's own
  answer to its own "what type of information could be disclosed" question
  names credentials, passwords, hashes, NTLM, tokens, secrets, private keys
  or tickets.
* **`auth_split`** -- the network-reachable Critical and Important figure
  split by whether the attacker needs an account, each half divided by
  vulnerability type.
* **`pool_a` / `pool_b`** -- the two component populations, replacing the v3
  arrangement in which `under_fire` was a differently-counted subset of what
  is now Pool B. They are the same pool at two thresholds and were
  mislabelled as distinct concepts.
* **`established_interest`** -- watchlisted components at CVSS 9.5+, every
  match shown including singletons, no residual line.
* **`poola_top`** -- the top five components at CVSS 8.0+ over the whole main
  body, with every component tied at fifth position shown, so the table can
  run longer than five rows (it runs to six on September).

## 5. The asterisk convention is narrowed to contradictions

An asterisk beside a vulnerability marks a record whose own text or scoring
contradicts its published vector or severity. It fires on nine conditions and
**not** on gaps -- a missing acknowledgement, FAQ or weakness class is an
absence, not a contradiction.

The first implementation fired on any quality flag and starred 10 of 33 lines
on September, nine of them on `no_acknowledgment` alone, which made the mark
meaningless. `CONTRADICTION_FLAGS` is now checked against the set of names
the script actually emits by a startup assertion, because the preceding
attempt named a flag (`ui_none_but_text_says_user_action`) that does not
exist and failed silently.

## 6. Five drift items: September decisions the code had lost

Each of these was decided in an earlier session and was not in the v3 code.

1. **Zero-click arm A** was missing the high-confidentiality-and-integrity
   requirement, the 8.1 floor, and the memory-safety-plus-high-complexity
   exclusion. The exclusion is a conjunction; neither condition excludes
   anything on its own, and it is now tested in all three combinations.
2. **The identity gate** was missing the no-user-interaction requirement, the
   no-or-low-privileges restriction and the 8.0 floor, and admitted the
   adjacent attack vector.
3. **The eight-column vulnerability table order** was defined and never used.
4. **The disclaimer and attribution block** was written and never emitted.
5. **Seven identity terms were still on the edge-exposure list** when they
   had been moved. `Certificate Services` is now removed from it (38 terms to
   37), so internal PKI reaches the identity section alone. The six
   perimeter identity services -- AD FS, Web Application Proxy, Entra
   Connect, KDC Proxy, Network Policy Server, OCSP -- deliberately stay on
   the edge list, because Microsoft's component tag does not distinguish an
   Internet-facing proxy role from an internal server.

## 7. Input handling

```python
MAX_INPUT_BYTES = 256 * 1024 * 1024
```

`read_xml()` applies a size ceiling, then rejects any file whose first 64KB
contains a `DOCTYPE` or `ENTITY` declaration, then parses. Neither check
makes a hostile file safe to trust; the project assumes the file came from
Microsoft's own endpoint, and these exist so that a mistake is a clean
refusal rather than a hang. Verified: an entity-expansion file is refused,
the real September document is accepted. Both are fixtures.

## 8. The document identifies itself

`parse_document` now also emits `id` and `revision`, closing a gap in the
data contract: a report could not previously state which revision of the
month's document it was built from, which is the single most important
qualifier on every figure in it. Revision numbers in the file are not
uniform -- one document carries both `310` and `4.0` -- so the parser prefers
the Revision whose date equals the document's current release date and falls
back to the first listed.

September 2026 exists at revision 310 with 1,228 entries and at revision 527
with 1,170 entries. Every figure here is from 310.

## 9. The methodology page is embedded

`--methodology` emits a three-part page: how the script-plus-XML mechanism
works, a section-by-section account of how every number in both reports is
arrived at, and eleven limitations. It is embedded in the script rather than
shipped as a separate file so the two cannot drift apart: a reader who has
the script has the methodology that matches it, and the page reads its
thresholds from `GATES` and its weakness-class counts from the sets
themselves.

One passage is marked `[AUTHOR TEXT NOT YET SUPPLIED: ...]` and renders as
visible markers rather than plausible filler.

## 10. Smaller fixes

* **The headline highest-score figure was computed over the wrong
  population.** It came from the main body while the score table four lines
  below it covered all Microsoft-maintained entries. On September that
  printed "Highest CVSS base score in the release: 9.8" directly above a
  table showing two entries at 10.0 -- both Azure flaws requiring no customer
  action, and so set aside from the body. Both now count the same population.
* **The dead v2 `print_markdown` (337 lines) is deleted.** It had been
  superseded and was still reachable from `--markdown`.
* **The `"27 further  components"` double space** came from a
  `plural()[2:]` slice and is now an explicit singular/plural conditional.
* **Class abbreviations withdrawn.** `EXP` for "more commonly exploited"
  reads as "exploited". The class column carries full words and appears only
  when a table mixes the two types.

## 12. Defects found by review, after the above was written

Two independent reviews were run over the finished script: one checking every
factual claim in the methodology page against the code it describes, one
hunting for defects in the code. Both found the same critical bug
independently. Everything below was reproduced by execution before it was
changed.

### Critical

**The "exploited or disclosed vulnerabilities of special note" section could
never fire.** The special-note tests were applied to the main body, which
excludes exploited and disclosed entries by construction, so the section
printed "None" in every month that has ever existed. Reproduced against
March 2021: it demoted ProxyLogon (CVE-2021-26855, Exchange Server, 9.1,
AV:N/PR:N/UI:N, exploited in the wild) to "other exploited or disclosed
vulnerabilities". `zero_click_exploited()` existed precisely for this, was
computed into the JSON, and was never read by either renderer.

`_special_groups` now takes the row set as a parameter and is applied twice:
once to the main body, once to the exploited and disclosed records. The
section also now names which test each entry met, since being told an entry
is of special note without being told why is not much use.

**Two crashes, each needing one plausible record.** A record with no
component tag made `component_rows` sort `None` against a string and took
down the entire full report. An unexpected CVSS metric letter — the parser
accepts any uppercase letter — raised `KeyError` inside `run()`, before mode
dispatch, so it killed `--verify` and `--methodology` too.

### Wrong numbers

**`--expect` was not enforced when `InitialReleaseDate` was missing or
unparseable.** The slug comparison sat inside both `if ird:` and the `try`,
so a wrong-month report was written with exit 0 — defeating one of only two
stop conditions. It now falls back to the document's own identification and
fails closed when it has neither.

**A `BaseScore` with no `Vector` lost its score entirely.** Every candidate
scoreset list required a vector, so the published score was discarded and
the release's own highest-score figure printed "none stated" for a document
that had stated one. The entry still lands in `missing_cvss` — without a
vector it cannot be placed by reachability — but the score survives.
`no_cvss_scoreset` was also firing on this shape; there is now a separate
`no_cvss_vector`.

**The watchlist matched inside longer words.** It was the one curated list
not using the boundary-safe matcher: "Concentrator" was filed under identity
infrastructure via "Entra", and a UDF filesystem driver under file and
storage services via "DFS". The functional area is a published column in two
tables.

**Two special-note categories silently required Critical or Important.** The
preview-pane arm of the zero-click union and the VM-escape category both
read a selection computed over `VECTOR_GROUPS`, which excludes anything
below Important because `categorise` routes it to `remainder` first. The
methodology says both have no severity restriction. Both now run over the
main body, as documented.

**De-duplication by CVE id dropped a distinct record.** Microsoft
occasionally publishes two different records under one identifier — the
parser raises `duplicate_cve_id` when it sees it, and then the union threw
one away. Keyed on identifier, component and score together now.

**`--full-data` and `--full` reported different populations for the same
section.** "Other Vulnerabilities That May Warrant Particular Attention" was
two separate expressions over two different row sets. One definition now,
`attention_rows`, used by both.

**The denial-of-service sentence asserted "none rated Critical"
unconditionally**, without consulting the Critical count it had already
computed. A Critical denial-of-service entry would have been described as
not existing.

**The headline highest-score label named the wrong population** — "in the
release" for a figure counted over Microsoft-maintained entries only.

### Input handling

**The DOCTYPE/ENTITY refusal was bypassable.** It scanned the first 64KB
only. A probe file with 70KB of leading comment ahead of the declaration was
accepted, and entity substitution was live: the probe's `DocumentTitle` came
back rewritten by a declared entity. The whole file is now scanned in chunks
with an overlap, so a declaration cannot hide behind padding or straddle a
chunk boundary.

Worth recording precisely: the amplification payload built past that same
window was refused, but by CPython's own expat input-amplification limit,
not by this script. So the bypass was real and substitution was
demonstrated; the denial-of-service outcome was mitigated by the
interpreter. Behaviour on an interpreter without that cap is **not
scrutinised**. The defect being fixed here is a false claim about what the
check does, which the methodology page repeated to the reader.

### Rendering and CLI

- Six tables in the full report could be emitted as a header and a separator
  with no rows beneath, which reads as a rendering failure rather than as a
  fact about the month. Each now has a sentence.
- `_md_table` escaped nothing. A pipe in a component tag would have added a
  column and shifted every cell in that row; a row shorter or longer than
  its header corrupted the table silently. Cells are escaped and rows are
  width-checked.
- A record with no component tag rendered as the literal string `None`.
- "*N further components carried fewer than 3*" was printed directly beneath
  "No component carried 3 or more", with nothing to be further than.
- Pluralisation: "1 are third-party vulnerabilities", "what remains of the 1
  advisories", "1 entries met that test". `plural()` and `isare()` existed
  and were unused in these places.
- The asterisk footnote was printed whether or not any row carried one.
- `month_name` used `calendar.month_name`, which follows `LC_TIME`, in the
  title of every full report — against the rule stated 60 lines above it,
  and with `MONTH_FULL` already in the file.
- `--out` and `--save` were accepted and silently ignored by `--triage` and
  `--verify`. Every mode now goes through one writer with one filename rule.
- Six numeric thresholds were literals rather than reads of `GATES`, against
  that block's own stated rule. One of them could produce a false sentence:
  the exploited alert filtered on a hardcoded 8.8 while the sentence printed
  the gate value.
- 246 lines of dead code (`print_report_data`) deleted, and the module
  docstring rewritten — it still identified the script as "v3.0-draft" and
  `--help` advertised `--markdown` and `--analyst`, neither of which exists.
  An LLM reading that help text would have invoked a flag that errors out.

### Methodology page

Roughly 215 checkable claims were tested against the code. Fourteen were
wrong or imprecise and are corrected: the zero-click gate's undocumented
entry-impact requirement and the real scope of the credential alternative's
exemptions; "no score or severity cut" for the full report, which
substantially understated what the wide gates drop; the funnel sentence,
which implied the main body was reduced further than it is; the pass-through
definition; "every vulnerability element in the file"; mobile matching; the
established-interest table inheriting the disclosure rule; that the
disclosure exclusion applies only to sole-impact disclosure; how structural
and textual flags are actually presented; and the fourth curated list — a
suppression list overriding the edge list — which the page did not mention
at all while saying there were three.

## 11. Tests

| Suite | Tests | Covers |
|---|---|---|
| `tests/make_fixtures.py` | 20 | the v2.1 defects; adapted to the new renderers |
| `tests/make_v3_fixtures.py` | 55 | categorisation, curated lists, the data contract |
| `tests/make_v4_fixtures.py` | 98 | every v4.0 gate condition, plus a regression for each defect in section 12 |
| `tests/test_golden.py` | 27 counts, 7 properties | the September figures, pinned |

```
python3 -I tests/make_fixtures.py
python3 -I tests/make_v3_fixtures.py
python3 -I tests/make_v4_fixtures.py
python3 -I tests/test_golden.py
```

The golden test is the real safeguard here. The gates are a long list of
thresholds and metric conditions transcribed by hand from decisions made
across several sessions, and a mistranscribed floor produces a report that
still looks entirely plausible. The v4 fixtures exist because the golden
counts cannot prove *why* a number is right: a gate with an inverted
condition can land on the right count by luck, and a condition September
never triggers is untested by it altogether.
