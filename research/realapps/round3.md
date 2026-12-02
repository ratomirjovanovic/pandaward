# Round 3: ordinary open-source applications the engines were not fixed against (issue #470)

Applications, commits and rule: [targets-round3.md](targets-round3.md), published before the scan (PR #602) and not changed since. Scan: the 16 applications at the pinned commits by the workflow [realapps.yml](../../.github/workflows/realapps.yml) on GitHub Actions on 2 December 2026, PandaWard built from main at `231e894d4bfe5273b595da6af0202ca65d688705` (built-in adapters only, no Semgrep, no network, limit of 900 seconds per scan, the script of round 2 unchanged), and Semgrep 1.182.0 with its public `p/default` rules (fetched from the registry at the time of the run, metrics off). All 32 scans finished. The artifacts of the run (findings, states, versions) are kept for 30 days by GitHub.

These applications are not in round 1 or round 2, and the fixes after round 2 (#589 to #601) were written without looking at them.

## What was scanned and what was judged

| | PandaWard | Semgrep p/default |
|---|---|---|
| Findings, all severities | 989 | 1906 |
| Findings judged | 316 (313 high, 3 critical) | 262 (severity ERROR) |

Per application, in the order of the targets file (findings of all severities; high or critical for PandaWard; ERROR for Semgrep):

| Language | Repository | PandaWard all | PandaWard high+critical | Semgrep all | Semgrep ERROR |
|---|---|---|---|---|---|
| TypeScript | getmaxun/maxun | 117 | 26 | 63 | 2 |
| TypeScript | suitenumerique/docs | 12 | 2 | 71 | 15 |
| TypeScript | documenso/documenso | 23 | 3 | 95 | 1 |
| TypeScript | blinkospace/blinko | 23 | 8 | 199 | 12 |
| JavaScript | stoatchat/self-hosted | 0 | 0 | 0 | 0 |
| JavaScript | ever-co/ever-traduora | 97 | 0 | 56 | 4 |
| JavaScript | DialmasterOrg/Youtarr | 164 | 14 | 176 | 4 |
| JavaScript | fireshare-app/fireshare | 116 | 116 | 102 | 11 |
| Python | baserow/baserow | 39 | 6 | 468 | 119 |
| Python | mediacms-io/mediacms | 133 | 17 | 190 | 6 |
| Python | babybuddy/babybuddy | 21 | 0 | 70 | 0 |
| Python | lissy93/portainer-templates | 0 | 0 | 18 | 0 |
| Go | 0xJacky/nginx-ui | 124 | 107 | 141 | 11 |
| Go | pocket-id/pocket-id | 12 | 5 | 24 | 4 |
| Go | go-vikunja/vikunja | 99 | 10 | 108 | 48 |
| Go | umputun/remark42 | 9 | 2 | 125 | 25 |

Semgrep reported 507 errors in total across the 16 runs (files it could not parse or finish); its findings are those of the files it did read.

## Results

| Verdict | PandaWard high and critical | Semgrep ERROR |
|---|---|---|
| True | 19 (6.0%) | 10 (3.8%) |
| False positive | 296 (93.7%) | 252 (96.2%) |
| Unclear | 1 (0.3%) | 0 |

A true verdict means the weakness is real in the code at that commit, not that it is severe: several of the true findings need a login or are a feature that is on purpose, and all of the 10 true findings of Semgrep are hardening (a container that runs as root, a CI step that pipes a script into a shell). Findings of the same flow are counted one by one, so the true findings of PandaWard are fewer distinct weaknesses than 19.

Disclosure: the true findings of PandaWard are reported to the maintainers through their security policies first. Until they are fixed or the disclosure window has passed, this page gives the totals only, not the applications or the code, and the rows with a true verdict are left out of [round3-findings.csv](round3-findings.csv) (29 rows: 19 of PandaWard and 10 of Semgrep). The file lists the other 549 verdicts with the reason of each.

## How the verdicts were made

Seven reviewers (language-model agents) each read a share of the findings, grouped by application, with the source at the pinned commit, read-only, and wrote a verdict and a reason as in round 2: true needed a traced flow (or, for a pattern rule such as a secret or a switched-off TLS check, code that does what the rule says in production code); false positive needed a reason in the code; unclear when the reviewer could not decide. They were given the protocol and the findings, not the totals.

How much each verdict rests on reading: the `basis` column says `traced` when the reviewer read the flow or the code at that location and `pattern` when a group of equal matches was judged from a representative one. PandaWard: 169 traced and 147 pattern; Semgrep: 91 traced and 171 pattern. One reviewer wrote `traced` for a share where it read a sample of the repeated matches and gave the rest the same reason; I changed the basis of those 118 rows to `pattern`.

I checked the verdicts in two ways. I read the list of all true verdicts with their reasons, and I traced two of them in the source (the cross-site scripting one and one of the path traversals). And I drew 18 false positive verdicts at random across the applications, read the code of 9 of them and found each reason correct; the other 9 I did not read, so the false positive rate is the reviewers' reading with this check, not a count I verified one by one. Reasons are in the CSV; a reader can recheck any of them at the pinned commit.

## What it says

- **On applications the engines were not fixed against, 94% of the high and critical findings of PandaWard were false positives by reviewer verdict, 6% true.** Semgrep with `p/default` on its ERROR findings: 96% false positives, with only hardening findings true. In round 2 the same measure was 99% (268 of 271) on 19 other applications before the fixes. The rounds use different applications, so this is not a measure of improvement.
- **The false positives that remain are mostly the same kinds as in round 2.** Path traversal in Python and Go where the path is built from a database record or an administrator setting (nginx-ui, fireshare), SQL built with typed builders or internal identifiers (nginx-ui, baserow in Semgrep), upload folders that go through a sanitizer in another function, and cross-site scripting reported for a JSON response. These are the next clusters to read.
- **All the true findings of PandaWard are path traversal, cross-site scripting, a server request to a configured URL and one TLS verification switched off.** Semgrep ERROR found none of these weaknesses; it found the hardening items above. This is a statement about this set of findings at the severity that was judged, not about what each tool can find.
- **Four applications gave nothing to judge for PandaWard:** stoatchat/self-hosted and portainer-templates have no finding at all, and ever-traduora and babybuddy have none of high or critical severity.

## What this does not show

- **A recall figure**: how many real weaknesses these applications have is not known, and a tool that finds nothing would also have a low false positive rate.
- That one tool is better than the other. Their severity labels mean different things, the Semgrep rules were fetched on the day, and the applications were chosen by stars and activity, not to match either tool.
- That the verdicts are certain: they are readings of the code by language-model agents with a spot check, 147 of the 316 PandaWard verdicts and 171 of the 262 Semgrep verdicts rest on a representative read, and the true findings are not reproduced against a running instance.
- That the numbers describe other projects.
