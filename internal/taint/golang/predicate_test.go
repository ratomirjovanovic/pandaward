package golang

import (
	"strings"
	"testing"
)

const predHead = head + "type P struct{ allowed []string }\n\n"

// A same-package predicate that compares its parameter with data of the
// program, used as a condition that ends the handler when it fails, is a
// check of the value.
func TestPredicateGuard(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"method with a loop and EqualFold", `
func (p *P) ok(h string) bool {
	for _, a := range p.allowed {
		if strings.EqualFold(a, h) {
			return true
		}
	}
	return false
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.ok(host) {
		http.Error(w, "no", 403)
		return
	}
	http.Get("https://" + host + "/")
}
`, ""},
		{"plain function with ==", `
func ok(h string) bool {
	for _, a := range []string{"a.example", "b.example"} {
		if a == h {
			return true
		}
	}
	return false
}

func h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !ok(host) {
		return
	}
	http.Get("https://" + host + "/")
}
`, ""},
		{"parameter wrapped in a URL before the comparison", `
func (p *P) ok(hp string) bool {
	u := &url.URL{Scheme: "https", Host: hp}
	for _, a := range p.allowed {
		if strings.EqualFold(a, u.Hostname()) {
			return true
		}
	}
	return false
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.ok(host) {
		return
	}
	http.Get("https://" + host + "/")
}
`, ""},
		{"predicate does not use its parameter", `
func (p *P) ok(h string) bool {
	return len(p.allowed) > 0
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.ok(host) {
		return
	}
	http.Get("https://" + host + "/")
}
`, "ssrf:27"},
		{"predicate compares with another value of the request", `
func (p *P) ok(h string, o string) bool {
	return h == o
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.ok(host, r.FormValue("o")) {
		return
	}
	http.Get("https://" + host + "/")
}
`, "ssrf:27"},
		{"failure does not end the handler", `
func (p *P) ok(h string) bool {
	for _, a := range p.allowed {
		if strings.EqualFold(a, h) {
			return true
		}
	}
	return false
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.ok(host) {
		http.Error(w, "no", 403)
	}
	http.Get("https://" + host + "/")
}
`, "ssrf:32"},
		{"result of the call is ignored", `
func (p *P) ok(h string) bool {
	for _, a := range p.allowed {
		if strings.EqualFold(a, h) {
			return true
		}
	}
	return false
}

func (p *P) h(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	p.ok(host)
	http.Get("https://" + host + "/")
}
`, "ssrf:30"},
	} {
		src := strings.Replace(predHead, "\"fmt\"", "\"fmt\"; \"net/url\"", 1) + c.src
		got := strings.Join(analyze(t, src), " ")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
