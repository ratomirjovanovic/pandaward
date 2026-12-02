package flow

import "github.com/ratomirjovanovic/pandaward/internal/taint/ir"

// A Go function of the project that answers whether a value is one the
// program knows (a scope check, a host allowlist) is a guard of the value
// it is called with: after `if !ok(x) { return }`, x is one of the values
// the program compares it with. The check is on the callee's graph alone:
// every path that returns something other than false must leave through
// the true edge of an equality between a value derived from the parameter
// and a value derived from no parameter, so a predicate that ignores its
// argument, or compares it with another value of the request, is not one.

// predicateCheck returns the arguments the call d proves safe on this
// edge. It answers only for the true edge of a Go call.
func (f *fnRun) predicateCheck(d *ir.Instr, st State, edge bool) []ir.Operand {
	if !edge || !f.isGo() || d.Op != ir.Call {
		return nil
	}
	callee, skip := f.predicateCallee(d, st)
	if callee == nil {
		return nil
	}
	var out []ir.Operand
	params := callee.Params
	if skip && len(params) > 0 {
		params = params[1:]
	}
	for i, prm := range params {
		if i < len(d.Args) && prm.Kind == "" && d.Args[i].Var != "" && f.p.predicate(callee, prm.Name, skip) {
			out = append(out, d.Args[i])
		}
	}
	return out
}

// predicateCallee resolves a call of a function or method of the
// project. skip is true when the first parameter of the callee is its
// receiver.
func (f *fnRun) predicateCallee(d *ir.Instr, st State) (*ir.Function, bool) {
	if d.Name == "" {
		if fn := f.val(st, d.A).Fn; fn != nil && !isClass(fn) && f.p.owner[fn] != nil {
			return fn, false
		}
		return nil, false
	}
	recv := f.val(st, d.A)
	var class *ir.Function
	switch {
	case recv.Inst != "":
		class = f.p.classes[recv.Inst]
	case f.fn.Parent != nil && isClass(f.fn.Parent) && len(f.fn.Params) > 0 && d.A.Var == f.fn.Params[0].Name:
		// the receiver of the method being analyzed, of the same type
		class = f.fn.Parent
	}
	if class == nil {
		return nil, false
	}
	if fn := f.p.method(class, d.Name, 0); fn != nil && f.p.owner[fn] != nil {
		return fn, true
	}
	return nil, false
}

// predicate reports whether fn returns true only for a value of the
// parameter that it found equal to data of the program.
func (p *Project) predicate(fn *ir.Function, param string, hasRecv bool) bool {
	derived := derivedFrom(fn, param)
	foreign := map[string]bool{}
	for i, prm := range fn.Params {
		if prm.Name == param || i == 0 && hasRecv {
			continue
		}
		for k := range derivedFrom(fn, prm.Name) {
			foreign[k] = true
		}
	}
	// qualifies reports an equality that holds on its true edge only
	// when the parameter equals data of the program.
	qualifies := func(op ir.Operand) bool {
		d := fn.Defs[op.Var]
		if d == nil {
			return false
		}
		var a, b ir.Operand
		switch {
		case d.Op == ir.Bin && d.Name == "==":
			a, b = d.A, d.B
		case d.Op == ir.Call && d.Name == "EqualFold" && len(d.Args) == 2 && isImport(fn, d.A, "strings"):
			a, b = d.Args[0], d.Args[1]
		default:
			return false
		}
		if derived[b.Var] && !derived[a.Var] {
			a, b = b, a
		}
		return derived[a.Var] && b.Var != "" && !derived[b.Var] && !foreign[b.Var] ||
			derived[a.Var] && b.Const != nil
	}
	// Walk from the entry without crossing the true edge of a qualifying
	// equality; reaching a return of anything but false means some path
	// returns without the check.
	seen := map[*ir.Block]bool{}
	work := []*ir.Block{fn.Entry()}
	found := false
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		t := b.Term
		switch t.Kind {
		case ir.Return:
			if isFalse(t.Value) {
				continue
			}
			if qualifies(t.Value) {
				found = true // return a == b
				continue
			}
			return false
		case ir.Raise:
		case ir.Branch:
			if len(t.Succs) == 2 && qualifies(t.Cond) {
				found = true
				work = append(work, t.Succs[1])
				continue
			}
			work = append(work, t.Succs...)
		default:
			work = append(work, t.Succs...)
		}
	}
	return found
}

func isFalse(o ir.Operand) bool {
	return o.Const != nil && o.Const.Kind == ir.Bool && o.Const.Val == "false"
}

func isImport(fn *ir.Function, o ir.Operand, name string) bool {
	d := fn.Defs[o.Var]
	return d != nil && d.Op == ir.Import && d.Name == name
}

// derivedFrom returns the names of every variable and temporary of fn
// that may hold something computed from the parameter. It ignores the
// order of the instructions, which can only add names.
func derivedFrom(fn *ir.Function, param string) map[string]bool {
	out := map[string]bool{param: true}
	has := func(o ir.Operand) bool { return o.Var != "" && out[o.Var] }
	for changed := true; changed; {
		changed = false
		add := func(name string) {
			if name != "" && !out[name] {
				out[name] = true
				changed = true
			}
		}
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				used := has(in.A) || has(in.B) || has(in.C)
				for _, a := range in.Args {
					used = used || has(a)
				}
				for _, k := range in.Keys2 {
					used = used || has(k)
				}
				if !used {
					continue
				}
				switch in.Op {
				case ir.Store:
					if has(in.B) {
						add(in.A.Var)
					}
				case ir.SetIndex:
					if has(in.B) || has(in.C) {
						add(in.A.Var)
					}
				case ir.Del:
				default:
					add(in.Dst)
				}
			}
		}
	}
	return out
}
