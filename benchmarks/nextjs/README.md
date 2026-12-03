# Next.js benchmark

Real vulnerabilities of open-source Next.js applications, each with the commit before and after its fix, for measuring static analysis on Next.js code (#638). The OpenSSF CVE Benchmark covers JavaScript and TypeScript packages; this set covers applications.

## What is in it

- `CVEs/<id>.json`: one case per advisory, in the format of the [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark): repository, commit before the fix (the first parent of the fix commit), commit with the fix, the vulnerable lines in the commit before the fix, and the CWEs. `tools/cvebench` reads it unchanged.
- `selection.tsv`: every advisory considered, kept or not, with the fix commit, the advisory link and the reason.
- `split.tsv`: which cases are in the development set and which are held out.

43 cases from 10 applications: Dokploy (12), Payload (12), Postiz (5), LobeChat (4), Zitadel (3), Dify (2), Umami (2), Cal.com (1), Linkwarden (1), NextChat (1).

## How the cases were chosen

1. All published repository security advisories of 20 open-source applications that use Next.js were listed (561), and those with a CWE of a data flow kind were kept: cross-site scripting, path traversal, command, code and SQL injection, SSRF, open redirect, prototype pollution and ReDoS (162).
2. For each, the fix commit was found from the advisory's links or by comparing the last vulnerable and the first patched release, and read to confirm that it fixes the advisory.
3. A case was kept only when the vulnerable code is JavaScript or TypeScript in a package that depends on `next`, the weakness is a flow of user-controlled data to a sink or a missing check on such a flow, and the fix commit is known. Fixes in a Python, Go, NestJS, Koa or Express backend, in workers, in shared packages that do not depend on `next`, in CI workflows, in configuration, or by a dependency upgrade were left out, as were authorization and business logic bugs. 118 advisories were left out this way; `selection.tsv` gives each reason.
4. The labelled lines are the statements where the data reaches the sink or where the missing check belongs, one to three per file, read in the file at the commit before the fix. A sample of the labels was checked again by hand.

For Payload, ten cases are in the framework's core, database adapters, plugins or storage adapters rather than in an application's own code: Payload 3 serves them through its Next.js route handlers (`packages/next`). They are reported with the rest and named in the table.

## Development and held-out sets

A case is held out when the first byte of the SHA-256 of its id is below 0x66: 11 of 43. Rules and engine changes may be written from development cases only; the held-out cases are measured but not read while rules are written, and their score is reported separately.

## Running it

```sh
go run ./tools/cvebench --bench benchmarks/nextjs --name "Next.js benchmark" --work /tmp/nextbench --engine builtin,taint
```

The `nextjs` job of the `benchmarks` workflow runs it with Semgrep and Opengrep too, on GitHub Actions. Each case checks out the repository twice; Payload, Dify and Cal.com are large.

## Sources

Every case links to its advisory in `selection.tsv`. The advisories belong to their projects; this directory holds only their ids, commit ids, file paths, line numbers and our own one-line explanations.
