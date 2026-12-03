package flow

import (
	"path"
	"strings"

	"github.com/ratomirjovanovic/pandaward/internal/taint/ir"
)

// Next.js calls the functions of an application by the place of their file
// and by directives, not through a router the code sets up: a page and a
// layout get the route's params and searchParams as props, a route handler
// gets the request and the route's params, and a server action gets
// whatever the client sends. nextEntries analyzes those functions with
// their parameters as request data.

// nextRole is what a file of a Next.js application is, by its path:
// "page" (a page, layout or template of the app router, whose props come
// from the URL), "route" (a route handler), "pages" (a page of the pages
// router) or "".
func nextRole(p string) string {
	p = "/" + strings.ReplaceAll(p, "\\", "/")
	base := strings.TrimSuffix(path.Base(p), path.Ext(p))
	switch {
	case strings.Contains(p, "/app/"):
		switch base {
		case "page", "layout", "template", "default":
			return "page"
		case "route":
			return "route"
		}
	case strings.Contains(p, "/pages/") && !strings.Contains(p, "/pages/api/"):
		return "pages"
	}
	return ""
}

// nextMethods are the exported functions of a route handler file.
var nextMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// nextPageFuncs are the exported functions of an app router page or layout
// that get the route's props.
var nextPageFuncs = map[string]bool{"default": true, "generateMetadata": true, "generateViewport": true}

// nextEntries analyzes the functions Next.js calls with request data.
func (p *Project) nextEntries(r *run) {
	if !isJSPath(r.mod.Path) {
		return
	}
	role := ""
	if p.inNextApp(r.mod.Path) {
		role = nextRole(r.mod.Path)
	}
	moduleAction := useServer(r.lines, 0)
	seen := map[*ir.Function]bool{}
	for _, name := range sortedKeys(r.exit) {
		v := r.exit[name]
		if v.Fn == nil || isClass(v.Fn) || p.owner[v.Fn] != r || (r.mod.Exports != nil && !r.mod.Exports[name]) {
			continue
		}
		fn := v.Fn
		var entry State
		switch {
		case moduleAction:
			entry = r.nextParams(fn, 0, "server action "+name)
		case role == "page" && nextPageFuncs[name]:
			entry = r.nextParams(fn, 0, "props of "+name)
		case role == "route" && nextMethods[name]:
			entry = r.nextParams(fn, 1, "context of "+name)
			if len(fn.Params) > 0 && fn.Params[0].Name != "this" {
				entry[fn.Params[0].Name] = &Value{Q: r.e.reqQ}
			}
		case role == "pages" && (name == "getServerSideProps" || name == "getInitialProps"):
			entry = r.nextParams(fn, 0, "context of "+name)
		default:
			continue
		}
		seen[fn] = true
		p.calls, p.work = 0, 0
		r.function(fn, entry, false)
	}
	// A server action declared in place ("use server" as the first
	// statement of its body), exported or not.
	for _, fn := range r.mod.Funcs {
		if seen[fn] || fn == r.mod.Init || isClass(fn) || !useServer(r.lines, fn.Pos.Line) {
			continue
		}
		p.calls, p.work = 0, 0
		r.function(fn, r.nextParams(fn, 0, "server action "+fn.Name), false)
	}
}

// inNextApp reports a file of a Next.js application of the project.
func (p *Project) inNextApp(file string) bool {
	file = strings.ReplaceAll(file, "\\", "/")
	for _, root := range p.NextRoots {
		if root == "" || strings.HasPrefix(file, root+"/") {
			return true
		}
	}
	return false
}

// nextParams sets the parameters of fn from the from-th on to request
// data.
func (r *run) nextParams(fn *ir.Function, from int, what string) State {
	entry := State{}
	for i, prm := range fn.Params {
		if prm.Name == "this" {
			continue
		}
		if i < from {
			entry[prm.Name] = &Value{}
			continue
		}
		entry[prm.Name] = &Value{T: r.newSource(prm.Pos.Line, what+": "+prm.Name)}
	}
	return entry
}

// useServer reports a "use server" directive: as the first statement of
// the file when line is 0, or as the first statement of the body of a
// function that starts on line (on that line or within the next two).
func useServer(lines []string, line int) bool {
	start, end := 0, len(lines)
	if line > 0 {
		start, end = line-1, min(line+2, len(lines))
	}
	for i := start; i < end; i++ {
		s := strings.TrimSpace(lines[i])
		if line > 0 && i == start {
			// the directive after the opening brace of the body
			if j := strings.LastIndexByte(s, '{'); j >= 0 {
				s = strings.TrimSpace(s[j+1:])
			} else {
				continue
			}
		}
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") || strings.HasPrefix(s, "*") {
			continue
		}
		s = strings.TrimSuffix(s, ";")
		return s == `"use server"` || s == `'use server'`
	}
	return false
}
