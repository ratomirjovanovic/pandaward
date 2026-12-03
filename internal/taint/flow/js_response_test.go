package flow

import (
	"sort"
	"strings"
	"testing"
)

// TestJSResponseNotText checks that a value Express does not send as HTML
// (an ORM row, a list, a Buffer, or anything after a plain content type was
// set on every path) is not a cross-site scripting flow, while text written
// to the response is. In each case the lines that end with "// xss" must be
// reported and no other line.
func TestJSResponseNotText(t *testing.T) {
	cases := map[string]string{
		"orm row": `
  const run = await Run.findOne({ where: { runId: req.params.id }, raw: true });
  if (!run) {
    return res.status(404).send(null);
  }
  return res.send(run);`,
		"orm row field written in a store": `
  const data = await Robot.findOne({ where: { id: req.params.id } });
  if (data) {
    data.name = req.query.name;
  }
  return res.send(data);`,
		"prisma row": `
  const u = await prisma.user.findUnique({ where: { id: req.params.id } });
  res.send(u);`,
		"list literal": `
  res.send([req.query.q]);`,
		"buffer": `
  res.send(Buffer.from(req.query.q, 'utf8'));`,
		"file bytes": `
  const fs = require('fs');
  res.send(fs.readFileSync(req.query.p));`,
		"type json chained": `
  res.type('json').send(req.query.q);`,
		"content type text plain": `
  res.set('Content-Type', 'text/plain');
  res.send(req.query.q);`,
		"content type object": `
  res.set({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.status(200).send(req.query.q);`,
		"attachment": `
  res.attachment('a.txt');
  res.send(req.query.q);`,
		"plain text": `
  res.send(req.query.q); // xss`,
		"markup around the input": `
  res.send('<p>' + req.query.q + '</p>'); // xss`,
		"markup around a row field": `
  const row = await Run.findOne({ where: { id: req.params.id } });
  res.send('<p>' + row.name + '</p>'); // xss`,
		"template with a row": `
  const row = await Run.findOne({ where: { id: req.params.id } });
  res.send(` + "`<p>${row}</p>`" + `); // xss`,
		"render": `
  res.send(render(req.query.q)); // xss`,
		"end and write": `
  res.write(req.query.q); // xss
  res.end(req.query.q); // xss`,
		"list through end": `
  res.end(Buffer.from(req.query.q)); // xss`,
		"file text": `
  const fs = require('fs');
  res.send(fs.readFileSync(req.query.p, 'utf8')); // xss`,
		"html type": `
  res.type('html');
  res.send(req.query.q); // xss`,
		"xml type": `
  res.set('Content-Type', 'application/xml');
  res.send(req.query.q); // xss`,
		"type from a variable": `
  res.set('Content-Type', req.query.t);
  res.send(req.query.q); // xss`,
		"type on one branch": `
  if (req.query.raw) {
    res.type('text/plain');
  }
  res.send(req.query.q); // xss`,
		"plain type then html": `
  res.type('json');
  res.type('html');
  res.send(req.query.q); // xss`,
		"html type then a buffer": `
  res.type('html');
  res.send(Buffer.from(req.query.q)); // xss`,
		"type from a variable then a buffer": `
  res.set('Content-Type', req.query.t).send(Buffer.from(req.query.q)); // xss`,
		"html type then a list": `
  res.type('html').send([req.query.q]); // xss`,
		"html type then an object literal": `
  res.type('html').send({ a: req.query.q }); // xss`,
		"html type on one branch then a row": `
  const row = await Run.findOne({ where: { id: req.params.id } });
  if (req.query.h) {
    res.type('html');
  }
  res.send(row); // xss`,
		"header name from a variable": `
  res.type('json');
  res.set(req.query.h, req.query.v);
  res.send(req.query.q); // xss`,
		"header object with a spread": `
  res.type('json');
  res.set({ ...req.app.locals.headers });
  res.send(req.query.q); // xss`,
		"header object from a variable": `
  res.type('json');
  res.set(req.app.locals.headers);
  res.send(req.query.q); // xss`,
		"other headers keep the type": `
  res.type('json');
  res.set({ 'Cache-Control': 'no-store' });
  res.send(req.query.q);`,
		"attachment then a type from a variable": `
  res.attachment(req.params.file);
  return res.set('Content-Type', req.query.t).send(Buffer.from(req.query.q, 'utf8'));`,
		"attachment on one branch": `
  if (req.query.dl) {
    res.attachment('a.txt');
  }
  res.send(req.query.q); // xss`,
		"lookup on a request value": `
  const v = req.query.items.findOne(1);
  res.send(v); // xss`,
	}
	for name, body := range cases {
		src := "const express = require('express');\nconst app = express();\napp.get('/x', async (req, res) => {" + body + "\n});\n"
		var want []string
		for i, l := range strings.Split(src, "\n") {
			if strings.HasSuffix(l, "// xss") {
				want = append(want, "taint.js-xss:"+itoa(i+1))
			}
		}
		var got []string
		for _, f := range jsFlows(t, src) {
			if strings.HasPrefix(f, "taint.js-xss:") {
				got = append(got, f)
			}
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// TestJSXSpreadOnComponent checks that a spread of props of unknown shape
// counts as a possible dangerouslySetInnerHTML on a host element only: a
// component decides itself what it renders.
func TestJSXSpreadOnComponent(t *testing.T) {
	src := `export function A(props) {
  return <ListItem {...props} />;
}
export function B(props) {
  return <div {...props} />;
}
export function C(props) {
  return <Item dangerouslySetInnerHTML={{ __html: props.html }} />;
}
export function D(props) {
  return <UI.Card {...props} />;
}
export function E({ as, ...props }) {
  const Tag = as || 'td';
  return <Tag {...props} />;
}`
	flows := jsFlowsIn(t, "a.jsx", src)
	sort.Strings(flows)
	got := strings.Join(flows, " ")
	if got != "taint.js-xss:15 taint.js-xss:5 taint.js-xss:8" {
		t.Errorf("got %q", got)
	}
}

// TestJSResponseHelpers checks that the marks reach a helper through its
// arguments, and that a helper called once with a marked value and once
// with plain text is reported, as is a project function named like an ORM
// read that returns markup.
func TestJSResponseHelpers(t *testing.T) {
	cases := map[string]struct {
		src  string
		want int
	}{
		"helper sends a row and text": {`const express = require('express');
const app = express();
function reply(res, v) {
  res.send(v);
}
app.get('/a', async (req, res) => {
  reply(res, await Run.findOne({ where: { id: req.params.id } }));
});
app.get('/b', (req, res) => {
  reply(res, req.query.q);
});
`, 1},
		"helper sends a row only": {`const express = require('express');
const app = express();
function reply(res, v) {
  res.send(v);
}
app.get('/a', async (req, res) => {
  reply(res, await Run.findOne({ where: { id: req.params.id } }));
});
`, 0},
		"helper with and without a plain type": {`const express = require('express');
const app = express();
function reply(res, v) {
  res.send(v);
}
app.get('/a', (req, res) => {
  res.type('json');
  reply(res, req.query.q);
});
app.get('/b', (req, res) => {
  reply(res, req.query.q);
});
`, 1},
		"project function named findById": {`const express = require('express');
const app = express();
const store = {
  findById(id) {
    return '<b>' + id + '</b>';
  },
};
app.get('/a', (req, res) => {
  res.send(store.findById(req.query.id));
});
`, 1},
	}
	for name, c := range cases {
		n := 0
		for _, f := range jsFlows(t, c.src) {
			if strings.HasPrefix(f, "taint.js-xss:") {
				n++
			}
		}
		if n != c.want {
			t.Errorf("%s: got %d findings, want %d", name, n, c.want)
		}
	}
}
