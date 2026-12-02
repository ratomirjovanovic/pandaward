# Round 3: ordinary open-source applications the engines were not fixed against (issue #470)

Applications, commits and rule: [targets-round3.md](targets-round3.md), published before the scan (PR #602) and not changed since. Scan: the 16 applications at the pinned commits by the workflow [realapps.yml](../../.github/workflows/realapps.yml) on GitHub Actions on 2 December 2026, PandaWard built from main at `231e894d4bfe5273b595da6af0202ca65d688705` (built-in adapters only, no Semgrep, no network, limit of 900 seconds per scan, the script of round 2 unchanged), and Semgrep 1.182.0 with its public `p/default` rules (fetched from the registry at the time of the run, metrics off). All 32 scans finished. The artifacts of the run (findings, states, versions) are kept for 30 days by GitHub.

These applications are not in round 1 or round 2, and the fixes after round 2 (#589 to #601) were written without looking at them.

## What was scanned and what was judged

| | PandaWard | Semgrep p/default |
|---|---|---|
| Findings, all severities | 989 | 1906 |
| Findings judged | 316 (313 high, 3 critical) | 262 (severity ERROR) |

Per application, in the order of the targets file (findings of all severities):

| Language | Repository | PandaWard | Semgrep |
|---|---|---|---|
| TypeScript | getmaxun/maxun | 117 | 63 |
| TypeScript | suitenumerique/docs | 12 | 71 |
| TypeScript | documenso/documenso | 23 | 95 |
| TypeScript | blinkospace/blinko | 23 | 199 |
| JavaScript | stoatchat/self-hosted | 0 | 0 |
| JavaScript | ever-co/ever-traduora | 97 | 56 |
| JavaScript | DialmasterOrg/Youtarr | 164 | 176 |
| JavaScript | fireshare-app/fireshare | 116 | 102 |
| Python | baserow/baserow | 39 | 468 |
| Python | mediacms-io/mediacms | 133 | 190 |
| Python | babybuddy/babybuddy | 21 | 70 |
| Python | lissy93/portainer-templates | 0 | 18 |
| Go | 0xJacky/nginx-ui | 124 | 141 |
| Go | pocket-id/pocket-id | 12 | 24 |
| Go | go-vikunja/vikunja | 99 | 108 |
| Go | umputun/remark42 | 9 | 125 |

Which findings were judged: for PandaWard those of high or critical severity, for Semgrep those of severity ERROR. The counts per application of the judged findings are not given, because with the verdicts they would show where the true findings are.

Semgrep reported 507 errors in total across the 16 runs (files it could not parse or finish); its findings are those of the files it did read.

## Results

| Verdict | PandaWard high and critical | Semgrep ERROR |
|---|---|---|
| True | 19 (6.0%) | 10 (3.8%) |
| False positive | 296 (93.7%) | 252 (96.2%) |
| Unclear | 1 (0.3%) | 0 |

A true verdict means the weakness is real in the code at that commit, not that it is severe: several of the true findings need a login or are a feature that is on purpose, and all of the 10 true findings of Semgrep are hardening (a container that runs as root, a CI step that pipes a script into a shell). Findings of the same flow are counted one by one, so the true findings of PandaWard are fewer distinct weaknesses than 19.

Disclosure: the true findings of PandaWard are reported to the maintainers through their security policies first. Until they are fixed or the disclosure window has passed, this page gives totals only. It names no application or code of a true finding, and the verdict file (finding, file, line, verdict, basis and reason for each of the 578 findings) is not published yet: with the true rows left out, the gaps would show where they are. It is published after the reports are handled.

## How the verdicts were made

Seven reviewers (language-model agents) each read a share of the findings, grouped by application, with the source at the pinned commit, read-only, and wrote a verdict and a reason as in round 2: true needed a traced flow (or, for a pattern rule such as a secret or a switched-off TLS check, code that does what the rule says in production code); false positive needed a reason in the code; unclear when the reviewer could not decide. They were given the protocol and the findings, not the totals.

How much each verdict rests on reading: the basis of a verdict is `traced` when the reviewer read the flow or the code at that location and `pattern` when a group of equal matches was judged from a representative one. PandaWard: 169 traced and 147 pattern; Semgrep: 91 traced and 171 pattern. One reviewer wrote `traced` for a share where it read a sample of the repeated matches and gave the rest the same reason; I changed the basis of those 118 rows to `pattern`.

I checked the verdicts in two ways. I read the list of all true verdicts with their reasons, and I traced two of them in the source (the ones I took to be the most serious). And I drew 18 false positive verdicts at random across the applications, read the code of 9 of them and found each reason correct; the other 9 I did not read, so the false positive rate is the reviewers' reading with this check, not a count I verified one by one. The reasons are in the verdict file, which is published after the disclosure, and any of them can be rechecked at the pinned commit.

## What it says

- **On applications the engines were not fixed against, 94% of the high and critical findings of PandaWard were false positives by reviewer verdict, 6% true.** Semgrep with `p/default` on its ERROR findings: 96% false positives, with only hardening findings true. In round 2 the same measure was 99% (268 of 271) on 19 other applications before the fixes. The rounds use different applications, so this is not a measure of improvement.
- **The false positives that remain are mostly the same kinds as in round 2.** Path traversal where the path is built from a database record or an administrator setting, SQL built with typed builders or internal identifiers, upload folders that go through a sanitizer in another function, and cross-site scripting reported for a JSON response. These are the next clusters to read.
- **Semgrep ERROR found hardening items only** (containers that run as root, a CI step that pipes a script into a shell); that is what its true verdicts are. This is a statement about the set of findings that was judged, not about what each tool can find.
- **Two applications have no finding at all from PandaWard:** stoatchat/self-hosted and lissy93/portainer-templates (a data repository).

## What this does not show

- **A recall figure**: how many real weaknesses these applications have is not known, and a tool that finds nothing would also have a low false positive rate.
- That one tool is better than the other. Their severity labels mean different things, the Semgrep rules were fetched on the day, and the applications were chosen by stars and activity, not to match either tool.
- That the verdicts are certain: they are readings of the code by language-model agents with a spot check, 147 of the 316 PandaWard verdicts and 171 of the 262 Semgrep verdicts rest on a representative read, and the true findings are not reproduced against a running instance.
- That the numbers describe other projects.
