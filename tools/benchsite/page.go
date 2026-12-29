package main

const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PandaWard benchmarks: SAST results on OWASP and real CVEs</title>
<meta name="description" content="PandaWard's measured detection on the OWASP Benchmarks for Java and Python and on real JavaScript CVEs, per release, with commands to reproduce every number.">
<link rel="canonical" href="https://pandaward.dev/benchmarks/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="PandaWard">
<meta property="og:title" content="PandaWard benchmarks: SAST results on OWASP and real CVEs">
<meta property="og:description" content="PandaWard's measured detection on the OWASP Benchmarks for Java and Python and on real JavaScript CVEs, per release, with commands to reproduce every number.">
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
    <p class="sub">What PandaWard finds on public, labelled test suites it did not write, measured the same way for every release. These are baselines, not claims: the <a href="https://github.com/ratomirjovanovic/pandaward/blob/main/docs/BENCHMARKS.md">method and interpretation</a> say what each number measures and where PandaWard is still weak, such as the single-line heuristics, which score near zero on Java and Python where the taint engine does the work, and the JavaScript CVEs it still misses. No other product is compared here, because none was run with the same suites, versions and configuration.</p>
    <p class="sub">Latest: <b>{{.Latest.Label}}</b>, {{.Latest.Date}} (<a href="{{.Latest.URL}}">source</a>). Score = true positive rate minus false positive rate per category (Youden's index): 0 is no better than not running the tool, 1 is perfect.</p>
  </section>

  {{range .Latest.Suites}}
  <section>
    <h2>{{.Title}}</h2>
    <p class="sub">Benchmark commit <code>{{short .Commit}}</code>{{if .Asset}}, <a href="{{.Asset}}">raw results</a>{{end}}. Semgrep and Opengrep run PandaWard's bundled rules. PandaWard is the built-in rules plus Opengrep, as a scan runs them when Opengrep is installed. "-" means no rule of that engine covers the category.</p>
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
    <p class="sub">{{.Scored}} real CVEs, each checked at the commit before and after its fix{{if .Unavailable}}; {{.Unavailable}} unavailable (repository gone){{end}}. Detected: a finding on a labelled vulnerable line. Fix recognized: that rule reports fewer findings in the file after the fix. PandaWard counts a CVE once when the built-in rules, the built-in taint engine or the bundled rules on Opengrep (Semgrep when Opengrep is not installed) find it, as a scan runs all three. The taint engine follows untrusted data from a source to a sink within and across the files of a JavaScript or TypeScript project. Benchmark commit <code>{{short .Commit}}</code>{{if .Asset}}, <a href="{{.Asset}}">raw results</a>{{end}}.</p>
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
