# Coping With Patch Tuesday

Version 4.1.2 — Released: December 09, 2026 

NEMESIIS--- Added a special message regarding the NemesIIS vulnerability along with Zero Click Initial Entry detection for it in the initial report (4.1.1. did not include the Microsoft ".Net Framework" tag in the list of components that can trigger an ZCIE entry.) along with a new and more general category in the Deep Dive report that looks for very high severity vulns with "injection" anywhere in the record. Also made some very minor misc. fixes that were already slated for 4.1.2.

The message:


Special Alert (temporary):

Dec. 09:

Yesterday, Microsoft disclosed a great many vulnerabilities, including CVE-2026-142748. This vuln, now called NemesIIS by many, affects both Microsoft and non-Microsoft server apps that use IIS with ASP.NET runtime compilation. It is now under active exploitation and exploit code is public. More importantly, widespread exploitation of Microsoft servers with IIS-powered sites facing the Internet could be imminent or, by the time you read this, may have even already begun.

CISA added it to the Known Exploited Vulnerabilities catalog on Dec. 9 with a Dec. 12 federal remediation deadline.

SCOPE: .NET Framework 3.5 and 4.6.2 through 4.8.1, on Windows 10, Windows 11, and Windows Server 2016 through 2025 per Microsoft's own December product list -- but researchers report the affected stack reaching back to Windows Server 2012, which is no longer receiving updates. The exposed attack surface is classic ASP.NET applications hosted under IIS. ASP.NET Core and .NET 5 and later are not affected. (The defect is in the runtime, not in your application, so install the update regardless of what a given server hosts.)

ADDITIONALLY, RESEARCHERS REPORT THAT MICROSOFT EXCHANGE SERVER AND IIS SERVERS RECEIVING TRAFFIC IN DEFAULT CONFIGURATIONS ARE AFFECTED -- A FRESH INSTALL WITH IIS AND ASP.NET ENABLED AND THE DEFAULT WEBSITE UNTOUCHED WAS EXPLOITABLE, AND ON EXCHANGE THE ATTACKER GETS SYSTEM. EXCHANGE EMERGENCY/SPECIFIC MITIGATIONS DO NOT COVER THIS.

ACTION: Patch ASAP by applying the December 2026 .NET Framework update on every server running IIS that faces the Internet, and restart. Consider disconnecting Internet-facing servers that cannot be patched immediately. For servers not directly accessible via the Internet, patch on an expedited rather than immediate basis.

For affected Internet-facing servers, strongly consider starting basic investigation procedures even if no specific indications of compromise have surfaced and even if professional responders are unavailable. Personnel with basic administration skills can do much to look for signs of compromise, as most attackers in typical widespread exploitation events use tools and malware of low evasiveness. Monitor AV logs, EDR alerts, and process logging indicators for unexpected children of w3wp.exe, especially commonly abused scripting processes. Check ASP.NET temporary compilation folders. Initiate the general procedures that admins often use for conducting basic compromise assessment of Windows endpoints. (Look for simple persistence mechanisms, etc.)

Note: Version 4.1.1 of this skill/script unfortunately did not highlight this important vulnerability in the Zero-Click Initial Entry section of the initial report because Microsoft used a tag of ".NET Framework" for the software affected by the vuln, and because the author had previously chosen not to include ".NET" vulns in ZCIE because doing so generated a large number of low-importance entries. The author did not specifically consider allowing only ".NET Framework" vulnerabilities that met the other criteria to qualify, which would have caught this vuln without the garbage. This was an oversight.


_______________________________________________________________________

Version 4.1.1 — Released: December 08, 2026


The recent explosion in vulnerability disclosures driven by LLM
vulnerability hunting has made understanding the real practical security
risk represented by a set of vulnerabilities and prioritizing what pieces of
software and components to fix first far more challenging tasks than they
already were. And with Microsoft Patch Tuesday disclosures in particular the
manual methods that once worked decently well are no longer viable when a
month's release might cover +1000 vulnerabilities that have been patched in
Microsoft code. A substantial degree of automated processing and analysis is
now basically required, at least to perform initial triage and help humans
determine what they should be looking at with greater care. But getting that
automated processing right is a major challenge.

This Patch Tuesday triage skill is my attempt to essentially encode some
manual analytic methods I have found useful dealing with MS releases into
something that can operate on today's monster Patch Tuesday disclosures. It processes MSRC Patch Tuesday release files to aid in making decisions
about patching and mitigation efforts, as well as to help with quickly
gaining some understanding of the nature of a MSRC release for a given month
generally.

## How It Works

Most users will be most interested in the initial and Deep Dive reports that the skill produces. The automated analysis here is designed to be deterministic; processing is done by a script. Processing the same MSRC xml release file should produce
the same report out every time no matter what is running it. The skill is
really just a wrapper that lets you do this in a conversation rather than at
a command line.

On initial loading, the skill should walk you through downloading the MSRC release file (either for the present month or whichever one you would like to specify instead), and then re-uploading it to your LLM service. (A regrettable necessity.) It will produce a concise initial report with high-value info, and give you the choice to view the Deep Dive report (recommended for IT and security professionals), read a methodology page, or select one of the other built-in, script driven options detailed below.

If you wish, as explained below you might instead use the python script directly to produce reports and such on your own machine.


## What has improved since 2.2

The last public release was 2.2, in September.

- **A much shorter, much more refined initial report.** Against the same
  November file, 2.2 printed 215 lines; the initial report now runs 126 and
  is ordered so you can stop reading at any point. The detail did not
  disappear — it moved to the Deep Dive, for when you want it.
- **It surfaces things other sources miss.** New selections pick out
  zero-click initial entry, core identity infrastructure, virtual machine
  escape, certificate and signature validation, and credential leakage —
  categories built around how an attacker actually gets in, rather than
  around severity ratings alone.
- **The same file always gives you the same report.** 2.2 left the
  assembling of the report to whatever model was reading it, so the output
  varied run to run. The script writes the reports itself now.
- **Advisory bulletins no longer inflate the numbers.** Pure advisories are
  separated out and not counted among the vulnerabilities.
- **It tells you when Microsoft's own data contradicts itself**, and dates
  those findings to the revision they were found in, since they are usually
  corrected within weeks.
- **You can ask how any figure was arrived at.** The methodology and its
  limitations are produced on request, and live inside the script, so they
  cannot drift from what the code does.

4.1.1 also fixes five defects found by independent review after 4.1 was
finished. Two of them changed what the reports select; `v41-changes.md` has
the detail.

## Getting it working

The basic shape of it is the same everywhere: you get the month's XML from
Microsoft yourself, hand it over, and the script does the rest. Microsoft
does not allow automated downloading of the monthly releases, which is why
that first step is yours.

For Claude, download `msrc-triage-4.1.1.skill` from the Releases page, and
in the Claude web UI go to Customize → Skills, then "+" → "+ Create skill" → "Upload a
skill". After that, open a new session and ask it to invoke the Patch Tuesday triage skill.

For ChatGPT, download `msrc-triage-4.1.1.zip` instead, attach it to a
conversation, and tell ChatGPT to use the MSRC Triage skill inside the
archive. `CHATGPT.md` has a suggested opening prompt and the rest of the
procedure. 
Note that ChatGPT support is currently less mature and less tested than Claude support. But it should (operative word) work relatively smoothly.

To just run the script at the heart of the skill locally, use it like this:

    python3 parse_cvrf.py 2026-Dec.xml --verify
    python3 parse_cvrf.py 2026-Dec.xml --out report.md

Standard library only, Python 3.8 or newer, nothing to install, no network
access, no API key, and it behaves the same on Windows, macOS and Linux.
Any assistant that can run Python ought to be able to drive it, though
ChatGPT is the only one besides Claude I have actually tried.


## What it can produce

Six things, all from the same release file. The first is what you get by
default, and you can ask for any of the others by name or run the flag
yourself.

| | |
|---|---|
| **Initial report** | The short one. What is in the release, and what looks like it needs attention first. |
| **Deep Dive** (`--full`) | The same month at much greater length — the funnel, severity and reachability cross-tabulations, component tables, a data-quality section, and a closing statement of what the report cannot tell you. |
| **Methodology** (`--methodology`) | How every figure in both reports is arrived at, and the limits on all of it. |
| **Data** (`--full-data`) | The Deep Dive's figures as JSON, if you want to do your own charts or feed something else. |
| **Triage dump** (`--triage`) | Every record sorted into its categories, with the selections. For working through a release yourself rather than reading about it. |
| **Verify** (`--verify`) | What the document claims to be — month, revision, release date, entry count — and then it stops. Worth running first. |

Any of the reports can go to a file rather than into the conversation, with
`--out PATH`. That is worth doing for the Deep Dive, which runs to several
hundred lines.

## Asking it things

If you use an LLM there are some things that (in my experience) can produce additional value beyond just running the script itself. After the initial report is produced the conversation remains open. You can ask follow up questions, pull the full unedited record for a CVE straight out of Microsoft's
file, compare a component against the rest of the month, or ask what the
reasoning behind a given threshold was. And so on. Note: The reports output by the script are deterministic, but any responses to follow on inquires with an LLM may not be.

## Watch Out for MS Revisions

After initial release, Microsoft frequently makes revisions to the records in the MSRC file
for a given month. Often many revisions. Those revisions can occasionally change scores, severities, affected product lists, etc. Every figure in a report is only accurate as of the
revision named in its own footer. It is probably worth re-downloading the file and
re-running the reports a few times over the first weeks after a release. A
correction can move a vulnerability that was originally not highlighted in a report into its scope.

## Problems

Bug reports are welcome. File issues here.

---

DISCLAIMERS and CAUTIONS:
Any content produced by an LLM running this skill that is non-deterministic and not generated by the core script can be affected by the state of the LLM, the
preferences of the user, etc. Thus, any views, opinions, and advice output by said LLMs may not necessarily reflect my own. Additionally, when using an LLM be aware that thw LLM itself is responsible for actually following the skill instructions to show deterministic output produced by the core script faithfully.

Even regarding deterministic output: While the code has been created in good faith resulting reports/output may well still contain important errors or omissions. More generally, this skill is intended to assist capable human analysis, not substitute for it. 

This is very much a developmental/work in progress effort. 

----------------

Skill and scripting created by @arekfurt with Claude Opus assistance and input from ChatGPT. Use and distribute freely with this attribution and the disclaimer/caution section above.
