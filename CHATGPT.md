# Using MSRC Triage with ChatGPT — provisional

**Status: provisional.** The author has run this procedure in ChatGPT as far
as producing reports, and it worked. That is one person, one account, one
release. It has not been byte-verified — that is, nobody has yet confirmed
that the report ChatGPT hands back is character-for-character what the
script produced, rather than something the assistant tidied on the way out.
Treat it as working but not guaranteed, and **please file an issue on the
GitHub page if you hit a problem**. That applies to every route in this
package, not only this one.

This package was built as a Claude skill. Nothing in the analysis depends on
that. The report is produced by `parse_cvrf.py`, which is ordinary Python
using only the standard library and targeting Python 3.8 or newer, so it
runs anywhere there is a Python interpreter. Only the wrapper around it is
Claude-specific, and this file is the replacement wrapper.

You can also skip the AI entirely. See "Running it yourself" at the end.

---

## What you need

A ChatGPT account whose conversation can **run Python** — the capability
variously called Data Analysis, Advanced Data Analysis, or code
interpreter. Reading files is not enough. If the assistant can only read
`parse_cvrf.py` and describe it, this will not work, and you should stop
rather than accept a substitute.

The script writes nothing outside the directory you point it at, makes no
network connection, and reads one file you supply.

---

## Step 1 — Get the package into the conversation

Download `msrc-triage-<version>.zip` and attach it to a new ChatGPT
conversation. Attach the **`.zip`**, not the `.skill` file: the two are the
same archive, but `.skill` is an extension Claude's installer expects and
ChatGPT may not recognise it.

Then send this:

> Please use the MSRC Triage skill in the ZIP archive I have attached.
>
> Extract it, read `SKILL.md`, and follow its instructions. Read
> `CHATGPT.md` as well — it explains how to run this outside Claude.
>
> Use the included `parse_cvrf.py` as the authoritative analytical engine.
> Do not reproduce its calculations, re-derive its numbers, or write the
> report yourself.
>
> I will attach the MSRC CVRF XML separately. Follow the skill's
> verification step before any analysis, and pass `--expect YYYY-Mon` for
> the month I tell you I downloaded, so that the run fails outright if the
> document turns out to be a different month.
>
> Adapt file paths and the way you invoke Python to suit your environment.
> Do not change the methodology.
>
> If you cannot execute the script in this environment, say so plainly
> instead of analysing the XML yourself.

That last paragraph matters more than it looks. An assistant that cannot run
the script may produce something that reads like the report and is not it.

---

## Step 2 — Get the release XML

Microsoft does not permit automated downloading of these files, so you
fetch it. The assistant should give you the link; if you want it directly:

    https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/YYYY-Mon

`Mon` is the three-letter English month abbreviation — `2026-Dec`,
`2026-Nov`. No account or API key is needed. Microsoft removed the
authentication requirement from this endpoint.

Right-click the link and choose "Save link as", or open it and press
Ctrl+S. If your browser displays the XML instead of downloading it, saving
the page is enough. Attach the saved `.xml` to the conversation.

These files are large — recent months run 20 to 35 MB. If ChatGPT refuses
the upload on size, that is the limit you have hit, and this workflow will
not work for you on that account.

**Do not accept an XML the assistant fetched or reconstructed itself.** The
whole point is that the analysis runs on Microsoft's document, byte for
byte, and the script's verification step exists to confirm which revision
you are looking at.

---

## Step 3 — Verify before analysing

The first command should always be:

    python3 parse_cvrf.py <file> --verify --expect 2026-Dec

Substitute the month you actually downloaded, in `YYYY-Mon` form with the
English three-letter month — `2026-Dec`, `2027-Jan`.

It prints what the document says it is — month, revision number, release
date, entry count — and exits. Read it.

**Do not leave `--expect` off.** Without it, `--verify` tells you what the
document claims to be, and it is up to you to notice if that is not the
month you wanted. With it, the script compares the document's own month
against the one you named and fails if they differ. This matters on this
route in particular: you are handing a file to an assistant that may have
fetched it, renamed it, or picked the wrong link, and a wrong-month document
produces a clean-looking report full of the wrong numbers rather than an
error. A report that quietly describes a different month is worse than no
report.

`--verify` prints `VERIFICATION FAILED` to standard error and exits non-zero
when the document does not check out. If that appears, stop. A report
generated from a document that failed verification is not a report.

What `--expect` does **not** do: it checks which month the document claims
to be. It does not check that the document is genuine, unmodified, or
actually from Microsoft. Nothing in this package does. If provenance
matters to you, download the file yourself from Microsoft rather than
accepting one an assistant fetched.

---

## Step 4 — The report

    python3 parse_cvrf.py <file>

**Ask for the output as a file rather than pasted into the chat.** The
reports are long — the Deep Dive runs about 490 lines and the triage dump
about 1,400 — and a long paste is where an assistant is most likely to
shorten, reformat, or summarise. The script writes directly to a file:

    python3 parse_cvrf.py <file> --out 2026-Dec-report.md

Then ask for that file to be given back to you as a download. The bytes
never pass through the assistant, so there is nothing for it to improve.

If you do want it in the conversation, say so explicitly, and say that you
want it verbatim with nothing added, removed, or reordered.

---

## The other modes

Each takes the same XML and writes to `--out` the same way:

| Command | What you get |
|---|---|
| `parse_cvrf.py FILE` | the initial report — a short read |
| `parse_cvrf.py FILE --full` | the Deep Dive — many more lenses |
| `parse_cvrf.py FILE --full-data` | the figures behind the Deep Dive, as JSON |
| `parse_cvrf.py FILE --methodology` | how the selections work, and their limits |
| `parse_cvrf.py FILE --triage` | every record by category, with the selections |
| `parse_cvrf.py FILE --verify` | what the document says it is, then exit |

Add `--expect YYYY-Mon` to any of them, not just `--verify`: the check runs
before the report is produced, so a wrong-month document stops the run
instead of yielding a plausible report about the wrong release.

Read `--methodology` at least once. The selections are opinionated, several
rest on curated lists of the author's own judgement, and that document is
where the limits are stated.

---

## Known limitations of this route

- **Tested once, lightly.** The author has taken this as far as producing
  reports successfully. Nobody has checked the returned report byte for
  byte against a direct run of the script, so fidelity rests on the
  assistant having behaved. If you want certainty, run the script yourself
  as described at the end of this file and compare.
- **No automatic invocation.** On Claude this package installs as a skill
  and triggers by name. Uploading a ZIP to ChatGPT does not install
  anything; the assistant is reading files you handed it, and you have to
  tell it to.
- **A fresh conversation starts over.** The archive is attached to one
  conversation, not to your account.
- **Upload size may defeat you.** See Step 2.
- **You may not be holding the document you think you are.** If the
  assistant fetched the XML for you, you did not choose the link and cannot
  see what it chose. Always pass `--expect YYYY-Mon`, which makes the
  script fail rather than report on the wrong month. Note the limit of
  that check: it confirms which month the document claims to be, not that
  the document is authentic or unaltered. No part of this package verifies
  provenance.
- **The failure mode is a plausible imitation.** The risk is not an error
  message, it is a well-written report that the script did not produce. If
  you did not see the script run, you do not have a report. Ask to see the
  command and its exit status.

---

## Running it yourself

No AI involved, and the most reliable route:

    python3 parse_cvrf.py 2026-Dec.xml --verify --expect 2026-Dec
    python3 parse_cvrf.py 2026-Dec.xml --expect 2026-Dec --out report.md

Standard library only, Python 3.8 or newer, no installation, no network
access, Windows, macOS and Linux alike. The six modes above are the whole
interface.

To check the package is intact:

    python3 -I tests/make_fixtures.py
    python3 -I tests/make_v3_fixtures.py
    python3 -I tests/make_v4_fixtures.py
    python3 -I tests/test_golden.py

The first three need nothing but the package. `make_v4_fixtures.py` reports
how many of its checks ran and names any it had to skip for want of a real
MSRC document — those skips are expected. `test_golden.py` pins its counts
to one specific revision of one specific month and will tell you it cannot
run if that document is not present, rather than reporting success.
