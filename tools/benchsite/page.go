package main

const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PandaWard benchmarks: SAST results on OWASP and real CVEs</title>
<meta name="description" content="What PandaWard finds and misses: independent results on real code first, then the OWASP and CVE suites it is developed against, with commands to reproduce them.">
<link rel="canonical" href="https://pandaward.dev/benchmarks/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="PandaWard">
<meta property="og:title" content="PandaWard benchmarks: SAST results on OWASP and real CVEs">
<meta property="og:description" content="What PandaWard finds and misses: independent results on real code first, then the OWASP and CVE suites it is developed against, with commands to reproduce them.">
<meta property="og:url" content="https://pandaward.dev/benchmarks/">
<meta property="og:image" content="https://pandaward.dev/social-preview.png">
<meta property="og:image:width" content="1280">
<meta property="og:image:height" content="640">
<meta property="og:image:alt" content="PandaWard: local SAST with an evidence ledger">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="../icon.png">
<link rel="stylesheet" href="../style.css">
</head>
<body>
<header class="top"><div class="wrap">
  <a class="home" href="../"><img src="../icon.png" alt=""><b>PandaWard</b></a>
  <nav>
    <a href="../demo/">Demo</a>
    <a href="./">Benchmarks</a>
    <a href="https://github.com/ratomirjovanovic/pandaward/wiki">Docs</a>
    <a href="https://github.com/ratomirjovanovic/pandaward">GitHub</a>
  </nav>
</div></header>

<main class="wrap">
  <section>
    <h1>Benchmarks</h1>
    <p class="sub">What PandaWard finds, and what it misses. There are two kinds of result here and they answer different questions. The independent measurements below ran on code the engines were not tuned on: they are the ones to read for how PandaWard does on real projects. The OWASP and CVE suites further down are development benchmarks: PandaWard is improved against them, so they show progress and catch regressions, and a score of 1.000 there does not mean that every vulnerability is found.</p>
  </section>

  <section>
    <h2>Independent measurements on real code</h2>
    <p class="sub">Including the low ones. Each was run once with the built-in engines only, on the version of its date, and is not repeated for every release. The interval is the 95% interval.</p>
    <div class="tablewrap"><table>
      <tr><th>What was scanned</th><th>Measured</th><th class="num">PandaWard</th><th class="num">Semgrep, public rules</th></tr>
      <tr><td class="name">Known vulnerabilities in 20 applications (<a href="https://github.com/ratomirjovanovic/pandaward/blob/main/research/vulnbench/RESULTS.md">Snyk VulnBench 2.0</a>)</td><td>2026-11-18</td><td class="num"><b>55 of 108</b> found<br><small>51%, 42% to 60%</small></td><td class="num"><b>41 of 108</b> found<br><small>38%, 29% to 47%, <a href="https://github.com/ratomirjovanovic/pandaward/blob/main/research/semgrep-compare/RESULTS.md">separate run</a></small></td></tr>
      <tr><td class="name">Published advisories in Python, Java and Go projects (<a href="https://github.com/ratomirjovanovic/pandaward/blob/main/research/advisorybench/RESULTS.md">GitHub Advisory fixes</a>)</td><td>2026-11-20</td><td class="num"><b>7 of 90</b> found<br><small>8%, 4% to 15%</small></td><td class="num"><b>16 of 90</b> found<br><small>18%, 11% to 27%</small></td></tr>
      <tr><td class="name">Published advisories in PHP projects (<a href="https://github.com/ratomirjovanovic/pandaward/blob/main/research/phpbench/RESULTS.md">GitHub Advisory fixes</a>)</td><td>2026-11</td><td class="num"><b>12 of 91</b> found<br><small>13%, 8% to 22%</small></td><td class="num"><b>8 of 91</b> found<br><small>9%, 5% to 16%</small></td></tr>
      <tr><td class="name">High and critical findings in 16 ordinary applications (<a href="https://github.com/ratomirjovanovic/pandaward/blob/main/research/realapps/round3.md">round 3</a>)</td><td>2026-12-02</td><td class="num"><b>19 of 316</b> were real<br><small>296 false positives, 1 unclear</small></td><td class="num"><b>10 of 262</b> were real<br><small>252 false positives</small></td></tr>
    </table></div>
    <p class="note">In short: PandaWard finds about half of the known flaws in applications like those of VulnBench and few of the vulnerabilities published for ordinary projects, and most of its high findings on ordinary code are false alarms. Read a finding before you act on it, and do not read a clean scan as proof that there is nothing to find. Found means a finding within a few lines of the known flaw; false positives are the verdicts of language-model reviewers with spot checks. VulnBench was used for development after this run, so later numbers on it are not independent. Each report has the method and its limits; earlier rounds of the application scan are in <a href="https://github.com/ratomirjovanovic/pandaward/tree/main/research/realapps">research/realapps</a>.</p>
  </section>

  <section>
    <h2>Development benchmarks</h2>
    <p class="sub">Public, labelled suites that PandaWard's authors did not write, but that its engines and rules were developed against. They are measured the same way for every release, and the <a href="https://github.com/ratomirjovanovic/pandaward/blob/main/docs/BENCHMARKS.md">method</a> says what each number means. Rows named "PandaWard's rules" run our own rule files on Semgrep or Opengrep: they compare engines and say nothing about those products as you would install them. Rows named "default rules" do that, where they were measured.</p>
    <p class="sub">Latest: <b>{{.Latest.Label}}</b>, {{.Latest.Date}} (<a href="{{.Latest.URL}}">source</a>). Score = true positive rate minus false positive rate per category (Youden's index): 0 is no better than not running the tool, 1 is perfect.</p>
  </section>

  {{range .Latest.Suites}}
  <section>
    <h2>{{.Title}}</h2>
    <p class="sub">Benchmark commit <code>{{short .Commit}}</code>{{if .Asset}}, <a href="{{.Asset}}">raw results</a>{{end}}. The engines were developed against this suite. PandaWard is the built-in rules, its own taint engine and the bundled rules on Opengrep together, as a scan runs them when Opengrep is installed. "-" means no rule of that engine covers the category.</p>
    <div class="tablewrap"><table>
      <tr><th>Engine</th><th class="num">Average, covered</th><th class="num">Covered</th>{{range .Categories}}<th class="num">{{.}}</th>{{end}}</tr>
      {{$s := .}}{{range .Engines}}
      {{if .NotRun}}<tr><td>{{engine .Name}}</td><td colspan="99">not run: {{.NotRun}}</td></tr>
      {{else}}<tr><td class="name">{{engine .Name}}{{with ver .Name .Version}} <small>{{.}}</small>{{end}}</td><td class="num"><b>{{score .AverageCovered}}</b></td><td class="num">{{.Covered}} of {{len $s.Categories}}</td>{{$e := .}}{{range $s.Categories}}<td class="num">{{cat $e .}}</td>{{end}}</tr>{{end}}
      {{end}}
    </table></div>
    {{if hasTotals .Engines}}<p class="sub">All categories together: precision, recall, F1, false positive test cases per thousand lines of test code, and the wall-clock time of the run. A blank time or memory means the figure was not recorded for that row. Memory is the peak resident set of a separate run of that engine (Linux).</p>
    <div class="tablewrap"><table>
      <tr><th>Engine</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">FP per KLOC</th><th class="num">Time</th><th class="num">Peak memory</th></tr>
      {{range .Engines}}{{if .HasTotals}}<tr><td class="name">{{engine .Name}}</td><td class="num">{{printf "%.3f" .Precision}}</td><td class="num">{{printf "%.3f" .Recall}}</td><td class="num">{{printf "%.3f" .F1}}</td><td class="num">{{printf "%.2f" .FPPerKLOC}}</td><td class="num">{{if .Seconds}}{{printf "%.1f" .Seconds}} s{{end}}</td><td class="num">{{if .PeakMiB}}{{printf "%.0f" .PeakMiB}} MiB{{end}}</td></tr>{{end}}{{end}}
    </table></div>{{end}}
  </section>
  {{end}}

  {{with .Latest.CVE}}
  <section>
    <h2>OpenSSF CVE Benchmark (JavaScript and TypeScript)</h2>
    <p class="sub">{{.Scored}} real CVEs, each checked at the commit before and after its fix; the taint engine was developed against them{{if .Unavailable}}; {{.Unavailable}} unavailable (repository gone){{end}}. Detected: a finding on a labelled vulnerable line. Fix recognized: that rule reports fewer findings in the file after the fix. PandaWard counts a CVE once when the built-in rules, the built-in taint engine or the bundled rules on Opengrep (Semgrep when Opengrep is not installed) find it, as a scan runs all three. The taint engine follows untrusted data from a source to a sink within and across the files of a JavaScript or TypeScript project. Benchmark commit <code>{{short .Commit}}</code>{{if .Asset}}, <a href="{{.Asset}}">raw results</a>{{end}}.</p>
    <div class="tablewrap"><table>
      <tr><th>Engine</th><th class="num">Detected</th><th class="num">Rate</th><th class="num">CWE match</th><th class="num">Fix recognized</th><th class="num">Still flagged after fix</th><th class="num">Scan time per CVE</th></tr>
      {{range .Engines}}
      {{if .NotRun}}<tr><td>{{engine .Name}}</td><td colspan="6">not run: {{.NotRun}}</td></tr>
      {{else}}<tr><td class="name">{{engine .Name}}{{with ver .Name .Version}} <small>{{.}}</small>{{end}}</td><td class="num"><b>{{.Detected}}</b> of {{.Scored}}</td><td class="num">{{pct .Rate}}</td><td class="num">{{.CWEMatch}}</td><td class="num">{{.Fixed}}</td><td class="num">{{.StillFlagd}}</td><td class="num">{{if .MeanSeconds}}{{printf "%.1f" .MeanSeconds}} s{{end}}</td></tr>{{end}}
      {{end}}
    </table></div>
  </section>
  {{end}}

  <section>
    <h2>History</h2>
    <p class="sub">Average score over covered categories for the OWASP suites, CVEs detected for the CVE benchmark. Each row links to the release or commit it was measured on. A pull request that lowers any of these numbers fails CI.</p>
    <div class="tablewrap"><table>
      <tr><th rowspan="2">Measured on</th><th colspan="{{len engines}}">Java</th><th colspan="{{len engines}}">Python</th><th colspan="{{len cveengines}}">JS/TS CVEs</th></tr>
      <tr>{{range engines}}<th class="num">{{.}}</th>{{end}}{{range engines}}<th class="num">{{.}}</th>{{end}}{{range cveengines}}<th class="num">{{.}}</th>{{end}}</tr>
      {{range .History}}{{$h := .}}
      <tr><td><a href="{{.URL}}">{{.Label}}</a><br><small>{{.Date}}</small></td>
        {{$j := suite $h "java"}}{{range engines}}<td class="num">{{with eng $j .}}{{score .AverageCovered}}{{else}}-{{end}}</td>{{end}}
        {{$p := suite $h "python"}}{{range engines}}<td class="num">{{with eng $p .}}{{score .AverageCovered}}{{else}}-{{end}}</td>{{end}}
        {{range cveengines}}<td class="num">{{with cveeng $h.CVE .}}{{.Detected}}/{{.Scored}}{{else}}-{{end}}</td>{{end}}
      </tr>
      {{end}}
    </table></div>
  </section>

  <section>
    <h2>Reproduce</h2>
    <p class="sub">From a clone of the repository at the release tag, with Go installed. Semgrep and Opengrep are optional; an engine that is not installed is reported as not run. Nothing from the benchmarks or the CVE projects is built or executed.</p>
<pre class="code">sh tools/owaspbench/run.sh --suite java   --engine builtin,semgrep,opengrep
sh tools/owaspbench/run.sh --suite python --engine builtin,semgrep,opengrep,taint
sh tools/cvebench/run.sh --engine builtin,taint,semgrep,opengrep   # hours; resumes if interrupted</pre>
  </section>
</main>

<footer><div class="wrap">
  <a href="../">PandaWard</a> ·
  <a href="https://github.com/ratomirjovanovic/pandaward/blob/main/docs/BENCHMARKS.md">Benchmark method</a> ·
  <a href="https://github.com/ratomirjovanovic/pandaward/discussions">Discussions</a> ·
  <a href="https://github.com/ratomirjovanovic/pandaward">Source</a>
</div></footer>
</body>
</html>
`
