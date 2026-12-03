package flow

import (
	"strings"

	"github.com/ratomirjovanovic/pandaward/internal/taint"
	"github.com/ratomirjovanovic/pandaward/internal/taint/ir"
)

// Express picks the type of a response from the JavaScript type of the
// body that res.send gets: a string is sent as text/html, unless a type
// was set before, while an object, an array or null is sent as JSON and a
// Buffer as application/octet-stream. These helpers keep track of both.

// objectInst marks a value known to be an object, a list or bytes rather
// than text: a row an ORM read returned, or a Buffer. It is the class the
// value is an instance of, so that a field read, an index or a string
// operation, which build a new value, do not keep it.
const objectInst = "<object>"

// textFlag is the field of an Express response that holds a constant true
// when every path set a content type a browser does not run as a page, or
// sent it as an attachment. typeFlag is present when some path set any
// other type: Express then keeps that type for an object or a Buffer too.
const (
	textFlag = "!plaintype"
	typeFlag = "!settype"
	// attachFlag holds a constant true when every path called
	// res.attachment(): a browser downloads the body, whatever its type.
	attachFlag = "!attachment"
)

// notTextCall marks the result of a call that returns an object, a list or
// bytes (Buffer.from(x), Model.findOne(q), fs.readFile(p) without an
// encoding). A function of the project is analyzed instead, whatever its
// name.
func (f *fnRun) notTextCall(c *call, r *Value) *Value {
	if r.T == nil || c.proj || !f.javascript() || f.p.classes[c.recv.Inst] != nil {
		return r
	}
	ok := c.in.Name != "" && c.recv.T == nil && f.e.notText[c.in.Name]
	for _, n := range c.names {
		if !f.e.notText[n] {
			continue
		}
		// readFile(p, "utf8") returns text.
		if strings.HasSuffix(n, "readFile") || strings.HasSuffix(n, "readFileSync") {
			ok = ok || len(c.all) == 1
			continue
		}
		ok = true
	}
	if !ok {
		return r
	}
	r = r.copy()
	r.Inst = objectInst
	return r
}

// responseType records on an Express response a content type set by
// res.type(t), res.set("Content-Type", t), res.set({ "Content-Type": t }),
// res.setHeader or res.attachment(name), on the response variable and on
// the response the call returns for chaining.
func (f *fnRun) responseType(c *call, st State, r *Value) *Value {
	if !f.javascript() || c.recv.Inst != "express.response" {
		return r
	}
	set, safe := f.responseTypeCall(c)
	if r.Inst == "express.response" && r != c.recv {
		// res.status(404).send(x): the chain keeps the response's marks.
		r = withFlags(r, plainResponse(c.recv), typedResponse(c.recv))
		if attached(c.recv) {
			r = withAttachment(r)
		}
	}
	if !set {
		return r
	}
	name := c.in.A.Var
	if c.in.Name == "attachment" {
		if name != "" && st[name] != nil && st[name].Inst == "express.response" {
			st[name] = withAttachment(st[name])
		}
		if r.Inst == "express.response" {
			r = withAttachment(r)
		}
		return r
	}
	if name != "" && st[name] != nil && st[name].Inst == "express.response" {
		st[name] = withFlags(st[name], safe, !safe)
	}
	if r.Inst == "express.response" {
		r = withFlags(r, safe, !safe)
	}
	return r
}

// attached reports a response sent as an attachment on every path.
func attached(v *Value) bool {
	fl := v.Fields[attachFlag]
	return fl != nil && fl.C != nil
}

// withAttachment returns v marked as sent as an attachment.
func withAttachment(v *Value) *Value {
	if attached(v) {
		return v
	}
	v = v.copy()
	if v.Fields == nil {
		v.Fields = map[string]*Value{}
	}
	v.Fields[attachFlag] = boolVal(true)
	return v
}

// plainResponse reports a response marked as plain on every path: a mark
// set on one path only does not survive the join, as its constant does not.
func plainResponse(v *Value) bool {
	fl := v.Fields[textFlag]
	return fl != nil && fl.C != nil
}

// typedResponse reports a response that some path gave a type that is not
// plain: the key survives a join with a path that did not set it.
func typedResponse(v *Value) bool {
	return v.Fields[typeFlag] != nil
}

// withFlags returns v with the plain and the typed marks set as given.
func withFlags(v *Value, plain, typed bool) *Value {
	if plainResponse(v) == plain && typedResponse(v) == typed && (plain || v.Fields[textFlag] == nil) {
		return v
	}
	v = v.copy()
	if v.Fields == nil {
		v.Fields = map[string]*Value{}
	}
	delete(v.Fields, textFlag)
	delete(v.Fields, typeFlag)
	if plain {
		v.Fields[textFlag] = boolVal(true)
	}
	if typed {
		v.Fields[typeFlag] = boolVal(true)
	}
	return v
}

// responseTypeCall reports whether a call on an Express response may set
// its content type, and whether the type is certainly one a browser does
// not render as a page. A header name or a header object the engine cannot
// read may set the type.
func (f *fnRun) responseTypeCall(c *call) (set, safe bool) {
	switch c.in.Name {
	case "attachment":
		return true, true
	case "type", "contentType":
		if len(c.args) == 0 {
			return false, false
		}
		return true, plainType(c.args[0])
	case "set", "header", "setHeader":
		if len(c.args) >= 2 {
			if c.args[0].C == nil {
				return true, false
			}
			if !strings.EqualFold(c.args[0].C.Val, "content-type") {
				return false, false
			}
			return true, plainType(c.args[1])
		}
		if len(c.args) == 1 {
			h := c.args[0]
			if h.Inst != "dict" || !f.literalObject(c.in.Args[0]) {
				return true, false
			}
			for k, v := range h.Fields {
				if strings.EqualFold(k, "content-type") {
					return true, plainType(v)
				}
			}
		}
	}
	return false, false
}

// literalObject reports an object literal written in place with no spread
// ({ "Content-Type": t } but not { ...headers }), so that every key it
// holds is known.
func (f *fnRun) literalObject(o ir.Operand) bool {
	d := f.fn.Defs[o.Var]
	if o.Var == "" || d == nil || d.Op != ir.Build || d.Name != "dict" {
		return false
	}
	for _, k := range d.Keys2 {
		if k.Const == nil {
			return false
		}
	}
	return true
}

// plainType reports a constant content type that a browser shows as data
// and never runs as a page: JSON, plain text, CSV, binary and media other
// than SVG. HTML, XML (which can carry script in XHTML or SVG), and any type
// that is not a constant are not plain.
func plainType(v *Value) bool {
	if v == nil || v.C == nil || v.T != nil {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(v.C.Val))
	t, _, _ = strings.Cut(t, ";")
	t = strings.TrimSpace(t)
	switch t {
	case "json", "text", "txt", "csv", "bin", "pdf", "zip",
		"application/json", "text/plain", "text/csv", "application/octet-stream", "application/pdf", "application/zip", "application/gzip":
		return true
	}
	if strings.Contains(t, "svg") || strings.Contains(t, "xml") || strings.Contains(t, "html") {
		return false
	}
	for _, p := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	switch t {
	case "png", "jpg", "jpeg", "gif", "webp", "mp3", "mp4", "webm", "wav", "ogg":
		return true
	}
	return false
}

// notHTML reports a value written to a JavaScript sink of kind XSS that
// does not become HTML: an object literal (JSON, or text without markup),
// an object, list or bytes sent with res.send, or anything written to an
// Express response whose type was set to a plain one on every path.
func (f *fnRun) notHTML(s *taint.Sink, c *call, v *Value) bool {
	if s.Kind != taint.XSS || !f.javascript() {
		return false
	}
	if fetchResponse(c) {
		return !htmlInit(c)
	}
	if c.recv.Inst != "express.response" {
		return jsonObject(v)
	}
	if plainResponse(c.recv) || attached(c.recv) {
		return true
	}
	// Express chooses JSON or octet-stream only when no type was set.
	if typedResponse(c.recv) {
		return false
	}
	return jsonObject(v) || c.in.Name == "send" && (v.Inst == objectInst || v.Inst == "list" && v.Known)
}

// fetchResponse reports new Response(body, init) of the Fetch API, as a
// Next.js route handler returns it.
func fetchResponse(c *call) bool {
	for _, n := range c.names {
		if n == "Response" || n == "NextResponse" || n == "next/server.NextResponse" {
			return true
		}
	}
	return false
}

// htmlInit reports a Response init whose headers set a content type that
// a browser may run as a page: HTML, XML or SVG, or a type that is not a
// constant. Without one, a string body is sent as text/plain.
func htmlInit(c *call) bool {
	if len(c.args) < 2 {
		return false
	}
	h := c.args[1].Fields["headers"]
	if h == nil {
		return false
	}
	for k, v := range h.Fields {
		if !strings.EqualFold(k, "content-type") {
			continue
		}
		if v.C == nil || v.T != nil {
			return true
		}
		t := strings.ToLower(v.C.Val)
		return strings.Contains(t, "html") || strings.Contains(t, "xml") || strings.Contains(t, "svg")
	}
	return false
}
