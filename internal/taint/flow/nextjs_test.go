package flow

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/ratomirjovanovic/pandaward/internal/taint"
	"github.com/ratomirjovanovic/pandaward/internal/taint/ir"
	"github.com/ratomirjovanovic/pandaward/internal/taint/js"
)

// appFlows analyzes one file of an application (not a library) and
// returns "sink:line" for each flow, sorted.
func appFlows(t *testing.T, name, src string, roots ...string) []string {
	t.Helper()
	spec, err := taint.Load("jsir")
	if err != nil {
		t.Fatal(err)
	}
	f := js.Parse(name, src, js.OptionsFor(name))
	p := New(spec).NewProject(func(string) (*ir.Module, []string) { return nil, nil })
	p.NextRoots = roots
	var out []string
	for _, x := range p.AnalyzeOne(js.Lower(f, name, nil), strings.Split(src, "\n")) {
		out = append(out, fmt.Sprintf("%s:%d", x.Sink.ID, x.Line))
	}
	sort.Strings(out)
	return out
}

// TestNextJS checks the request data Next.js passes to the functions of an
// application, and its Response and redirect sinks. In each case the lines
// that end with "// <sink>" must be reported with that sink and no other
// line may be.
func TestNextJS(t *testing.T) {
	cases := []struct{ name, file, src string }{
		{"page searchParams", "app/a/page.tsx", `import db from '../../lib/db'
export default async function Page({ searchParams }: { searchParams: Promise<{ q: string }> }) {
  const { q } = await searchParams
  await db.query("SELECT * FROM t WHERE name = '" + q + "'") // sql
  return <div dangerouslySetInnerHTML={{ __html: q }} /> // xss
}`},
		{"page params props", "src/app/[slug]/page.jsx", `import { exec } from 'child_process'
export default function Page(props) {
  exec('ls ' + props.params.slug) // cmd
  return <p>{props.params.slug}</p>
}`},
		{"generateMetadata", "app/b/layout.tsx", `import { readFileSync } from 'fs'
export async function generateMetadata({ params }) {
  const p = await params
  return { title: readFileSync('/data/' + p.id, 'utf8') } // path
}
export default function Layout({ children }) {
  return <main>{children}</main>
}`},
		{"route handler", "app/api/x/route.ts", `import { NextRequest, NextResponse } from 'next/server'
import { exec } from 'child_process'
export async function GET(req: NextRequest, { params }) {
  const q = req.nextUrl.searchParams.get('q')
  exec('ls ' + q) // cmd
  const { id } = await params
  exec('cat ' + id) // cmd
  return new Response('<p>' + q + '</p>', { headers: { 'content-type': 'text/html' } }) // xss
}
export async function POST(request) {
  const body = await request.json()
  await fetch(body.url) // ssrf
  return NextResponse.json({ ok: body.name })
}`},
		{"response not html", "app/api/y/route.ts", `export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get('q')
  if (q === 'a') return new Response(q)
  if (q === 'b') return new Response(q, { headers: { 'Content-Type': 'application/json' } })
  return Response.json({ q })
}`},
		{"server action module", "app/actions.ts", `'use server'
import { redirect } from 'next/navigation'
import { exec } from 'child_process'
export async function save(formData: FormData) {
  const name = formData.get('name') as string
  exec('echo ' + name) // cmd
  redirect(formData.get('next') as string) // redirect
}
export async function go(id: string) {
  redirect('/items/' + id)
}`},
		{"inline server action", "app/c/page.tsx", `import { exec } from 'child_process'
export default function Page() {
  async function act(formData) {
    'use server'
    exec('echo ' + formData.get('x')) // cmd
  }
  return <form action={act}><button /></form>
}`},
		{"cookies and headers", "app/d/page.tsx", `import { cookies, headers } from 'next/headers'
import { redirect } from 'next/navigation'
export default async function Page() {
  const c = (await cookies()).get('next')?.value
  const h = (await headers()).get('x-target')
  await fetch(h) // ssrf
  redirect(c) // redirect
}`},
		{"client component", "app/e/view.tsx", `'use client'
import { useSearchParams } from 'next/navigation'
export function View() {
  const sp = useSearchParams()
  return <div dangerouslySetInnerHTML={{ __html: sp.get('m') }} /> // xss
}`},
		{"getServerSideProps", "pages/p.tsx", `import { exec } from 'child_process'
export async function getServerSideProps({ query }) {
  exec('ls ' + query.dir) // cmd
  return { props: {} }
}
export default function P() { return null }`},
		{"method of a project class named like a sink", "app/api/w/[id]/route.ts", `import { exec } from 'child_process'
class Engine {
  execute(id) {
    return id.length
  }
  query(q) {
    exec('run ' + q) // cmd
  }
}
export async function GET(req, { params }) {
  const { id } = await params
  const e = new Engine()
  e.execute(id)
  e.query(id)
}`},
		{"not next files", "lib/util.ts", `import { exec } from 'child_process'
export default function run(cmd) {
  exec(cmd)
}
export async function GET(request) {
  exec(request.x)
}`},
	}
	ids := map[string]string{"sql": "taint.js-sql-injection", "xss": "taint.js-xss", "cmd": "taint.js-command-injection",
		"path": "taint.js-path-traversal", "ssrf": "taint.js-ssrf", "redirect": "taint.js-open-redirect"}
	for _, c := range cases {
		var want []string
		for i, l := range strings.Split(c.src, "\n") {
			if j := strings.LastIndex(l, "// "); j >= 0 {
				if id, ok := ids[strings.TrimSpace(l[j+3:])]; ok {
					want = append(want, fmt.Sprintf("%s:%d", id, i+1))
				}
			}
		}
		sort.Strings(want)
		got := appFlows(t, c.file, c.src, "")
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s:\n got %v\nwant %v", c.name, got, want)
		}
	}
}

// TestNextJSOnlyInNextApps checks that a page or route file counts as one
// only under a package that depends on Next.js.
func TestNextJSOnlyInNextApps(t *testing.T) {
	src := `import { exec } from 'child_process'
export default function Page(props) {
  exec('ls ' + props.params.slug)
}`
	if got := appFlows(t, "web/app/a/page.tsx", src); len(got) != 0 {
		t.Errorf("no Next.js app: got %v", got)
	}
	if got := appFlows(t, "web/app/a/page.tsx", src, "admin"); len(got) != 0 {
		t.Errorf("other app: got %v", got)
	}
	if got := appFlows(t, "web/app/a/page.tsx", src, "web"); len(got) != 1 {
		t.Errorf("Next.js app: got %v", got)
	}
}
