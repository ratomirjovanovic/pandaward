package golang

import (
	"strings"
	"testing"
)

// Number conversions of spf13/cast and the typed conditions of gorm-gen do
// not put request text into a query.
func TestCastAndTypedConditions(t *testing.T) {
	const pre = "type cond struct{}\nfunc (cond) Eq(v any) cond { return cond{} }\nfunc (cond) In(v ...any) cond { return cond{} }\nfunc (cond) Like(v string) cond { return cond{} }\ntype tbl struct{ ID, Name cond }\n\nvar q struct{ ID, Name cond }\n\nfunc where(c ...cond) {}\n\n"
	for _, c := range []struct{ name, src, want string }{
		{"cast to uint64 in a query", "func h(w http.ResponseWriter, r *http.Request) {\n\tid := cast.ToUint64(r.FormValue(\"id\"))\n\tdb.Query(fmt.Sprintf(\"SELECT * FROM u WHERE id = %d\", id))\n}\n", ""},
		{"cast to int", "func h(w http.ResponseWriter, r *http.Request) {\n\tid := cast.ToInt(r.FormValue(\"id\"))\n\tdb.Query(\"SELECT * FROM u WHERE id = \" + strconv.Itoa(id))\n}\n", ""},
		{"cast to string stays tainted", "func h(w http.ResponseWriter, r *http.Request) {\n\ts := cast.ToString(r.FormValue(\"id\"))\n\tdb.Query(\"SELECT * FROM u WHERE id = \" + s)\n}\n", "sql:27"},
		{"string request value stays tainted", "func h(w http.ResponseWriter, r *http.Request) {\n\tdb.Query(\"SELECT * FROM u WHERE id = \" + r.FormValue(\"id\"))\n}\n", "sql:26"},
		{"typed condition with a request value", "func h(w http.ResponseWriter, r *http.Request) {\n\twhere(q.ID.Eq(r.FormValue(\"id\")))\n\tdb.Where(q.Name.Like(r.FormValue(\"n\")))\n}\n", ""},
	} {
		src := strings.Replace(head, "\"fmt\"", "\"fmt\"; \"github.com/spf13/cast\"", 1) + pre + c.src
		got := strings.Join(analyze(t, src), " ")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
