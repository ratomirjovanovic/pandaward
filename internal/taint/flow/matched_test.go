package flow

import (
	"strings"
	"testing"
)

// A request value that matched a stored row before it reached a file path
// is reported as matched (low severity), not dropped; every shape where a
// missing row can still reach the sink stays a high finding. In each case a
// line that ends with "# high" or "# low" must be reported so, and no other
// line may be reported.
func TestMatchedRow(t *testing.T) {
	cases := map[string]string{
		"if not row return": `
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no", 404
    return open(os.path.join("/media", vid, "poster.jpg")) # low
`,
		"is None return": `
    v = Video.query.filter_by(video_id=vid).first()
    if v is None:
        return "no", 404
    return open("/media/" + vid) # low
`,
		"sink inside if row": `
    v = Video.query.filter_by(video_id=vid).first()
    if v:
        open("/media/" + vid) # low
`,
		"filter with equality": `
    v = Video.query.filter(Video.video_id == vid).first()
    if not v:
        return "no"
    open("/media/" + vid) # low
`,
		"first_or_404 raises": `
    v = Video.query.filter_by(video_id=vid).first_or_404()
    open("/media/" + vid) # low
`,
		"get_or_404 raises": `
    v = Video.query.get_or_404(vid)
    open("/media/" + vid) # low
`,
		"row field is silent": `
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no"
    open("/media/" + v.video_id)
`,
		"no lookup": `
    open("/media/" + vid) # high
`,
		"missing row falls through": `
    v = Video.query.filter_by(video_id=vid).first()
    if v and not allowed(v):
        return "no", 403
    open("/media/" + vid) # high
`,
		"check result unused": `
    v = Video.query.filter_by(video_id=vid).first()
    open("/media/" + vid) # high
`,
		"path built before the check": `
    p = "/media/" + vid
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no"
    open(p) # high
`,
		"key reassigned after the lookup": `
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no"
    vid = request.args.get("other")
    open("/media/" + vid) # high
`,
		"like is not equality": `
    v = Video.query.filter(Video.video_id.like(vid)).first()
    if not v:
        return "no"
    open("/media/" + vid) # high
`,
		"second unchecked value": `
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no"
    sub = request.args.get("sub")
    open("/media/" + vid + "/" + sub) # high
`,
		"lookup inside a branch": `
    if request.args.get("x"):
        v = Video.query.filter_by(video_id=vid).first()
        if not v:
            return "no"
    open("/media/" + vid) # high
`,
		"all rows is not a key check": `
    rows = Video.query.filter_by(video_id=vid).all()
    if not rows:
        return "no"
    open("/media/" + vid) # high
`,
		"contains lookup in django": `
    v = Video.objects.filter(video_id__contains=vid).first()
    if not v:
        return "no"
    open("/media/" + vid) # high
`,
	}
	for name, body := range cases {
		src := header + "@app.route('/x/<vid>')\ndef h(vid):" + body
		want := map[int]string{}
		for i, l := range strings.Split(src, "\n") {
			switch {
			case strings.HasSuffix(l, "# high"):
				want[i+1] = "high"
			case strings.HasSuffix(l, "# low"):
				want[i+1] = "low"
			}
		}
		got := map[int]string{}
		for _, f := range analyze(t, src) {
			if f.Sink.ID != "taint.py-path-traversal" {
				continue
			}
			got[f.Line] = "high"
			if f.Matched {
				got[f.Line] = "low"
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
			continue
		}
		for l, w := range want {
			if got[l] != w {
				t.Errorf("%s: got %v, want %v", name, got, want)
				break
			}
		}
	}
}

// A helper that opens the path it is given, called once with a checked id
// and once with an unchecked one, is reported as the unchecked call.
func TestMatchedRowHelperCalledTwice(t *testing.T) {
	src := header + `def serve(vid):
    return open("/media/" + vid)

@app.route('/a/<vid>')
def a(vid):
    v = Video.query.filter_by(video_id=vid).first()
    if not v:
        return "no"
    return serve(vid)

@app.route('/b/<vid>')
def b(vid):
    return serve(vid)
`
	n := 0
	for _, f := range analyze(t, src) {
		if f.Sink.ID == "taint.py-path-traversal" {
			n++
			if f.Matched {
				t.Errorf("line %d reported as matched, but route b passes an unchecked id", f.Line)
			}
		}
	}
	if n != 1 {
		t.Errorf("got %d path findings, want 1", n)
	}
}
