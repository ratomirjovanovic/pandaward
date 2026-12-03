package flow

import (
	"strings"

	"github.com/ratomirjovanovic/pandaward/internal/taint"
	"github.com/ratomirjovanovic/pandaward/internal/taint/ir"
)

// Lookups whose result is no longer selected by the key alone: a list of
// rows is truthy only when a row matched, but its elements are not checked
// one by one here, and fetch methods read a cursor.
var keyLost = map[string]bool{"all": true, "scalars": true, "fetchall": true, "fetchmany": true, "fetchone": true}

// Lookups that raise when no row matches.
var raisingLookup = map[string]bool{"first_or_404": true, "get_or_404": true, "one": true}

// lookupKey returns the tainted variable a lookup selects rows by with an
// equality: filter_by(col=x), Django filter(col=x) or get(col=x) with no
// operator other than __exact, get(x) and get_or_404(x), and
// filter(Model.col == x). Patterns (like, contains, in_) select by more
// than equality and give no key.
func (f *fnRun) lookupKey(c *call, st State) string {
	tainted := func(o ir.Operand) string {
		name := f.root(o)
		if v, ok := st[name]; ok && name != "" && v.T != nil {
			return name
		}
		return ""
	}
	in := c.in
	for i, k := range in.Keys {
		switch k {
		case "":
			if (in.Name == "get" || in.Name == "get_or_404") && len(in.Args) == 1 {
				if name := tainted(in.Args[0]); name != "" {
					return name
				}
			}
			if in.Name == "filter" || in.Name == "where" {
				d := f.fn.Defs[in.Args[i].Var]
				if d == nil || d.Op != ir.Bin || d.Name != "==" {
					continue
				}
				for _, o := range []ir.Operand{d.A, d.B} {
					if name := tainted(o); name != "" {
						return name
					}
				}
			}
		case "*", "**":
		default:
			if op, ok := strings.CutPrefix(k[strings.LastIndex(k, "__")+1:], "_"); strings.Contains(k, "__") && (!ok || op != "exact") {
				continue
			}
			if in.Name != "filter_by" && in.Name != "filter" && in.Name != "get" {
				continue
			}
			if name := tainted(in.Args[i]); name != "" {
				return name
			}
		}
	}
	return ""
}

// matchKey marks the key of a lookup result as matched in st, when the key
// still holds the value it was looked up with.
func (f *fnRun) matchKey(st State, row *Value) {
	x, ok := st[row.Key]
	if !ok || x.T == nil || x.T != row.KeyT || x.Matched&taint.Path == taint.Path {
		return
	}
	n := x.copy()
	n.Matched |= taint.Path
	st[row.Key] = n
}

// matchedCopy is matchKey on a copy of st.
func (f *fnRun) matchedCopy(st State, row *Value) State {
	x, ok := st[row.Key]
	if !ok || x.T == nil || x.T != row.KeyT || x.Matched&taint.Path == taint.Path {
		return st
	}
	out := st.copy()
	f.matchKey(out, row)
	return out
}

func isNone(v *Value) bool {
	return v != nil && v.C != nil && v.C.Kind == ir.None
}
