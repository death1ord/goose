package facts

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/death1ord/goose/internal/loader"
)

var (
	exportDirRe   = regexp.MustCompile(`^//export\s+([A-Za-z_][A-Za-z0-9_]*)\s*$`)
	linknameDirRe = regexp.MustCompile(`^//go:linkname\s+([A-Za-z_][A-Za-z0-9_]*)(\s+|$)`)
	pemKeyRe      = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	tokenPrefixRe = regexp.MustCompile(`(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})`)
)

// collectWriteOnlyIdents returns the set of *ast.Ident nodes in file that
// appear exclusively as the target of a simple assignment (=) or as the field
// name key of a struct composite literal.
func collectWriteOnlyIdents(file *ast.File) map[*ast.Ident]bool {
	out := map[*ast.Ident]bool{}
	if file == nil {
		return out
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			for _, elt := range x.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						out[id] = true
					}
				}
			}
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN {
				return true
			}
			for _, lhs := range x.Lhs {
				switch target := lhs.(type) {
				case *ast.Ident:
					out[target] = true
				case *ast.SelectorExpr:
					if target.Sel != nil {
						out[target.Sel] = true
					}
				}
			}
		}
		return true
	})
	return out
}

// collectUnusedParamsAndRecv populates fi.UnusedParams and fi.UnusedReceiver
// using go/types object identity within d.Body.
func (b *builder) collectUnusedParamsAndRecv(e *loader.FileEntry, d *ast.FuncDecl, fi *FuncInfo, info *types.Info) {
	if d == nil || d.Body == nil || info == nil || len(d.Body.List) == 0 {
		return
	}
	if fi.IsTest || fi.IsInit || fi.IsMain {
		return
	}
	// Skip single-statement panic/stub functions.
	if len(d.Body.List) == 1 {
		if exprStmt, ok := d.Body.List[0].(*ast.ExprStmt); ok {
			if call, ok := exprStmt.X.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
					return
				}
			}
		}
	}

	usedInBody := map[types.Object]bool{}
	ast.Inspect(d.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if obj := info.Uses[id]; obj != nil {
				usedInBody[obj] = true
			}
		}
		return true
	})

	// Check receiver.
	if d.Recv != nil && len(d.Recv.List) > 0 && len(d.Recv.List[0].Names) > 0 {
		rIdent := d.Recv.List[0].Names[0]
		if rIdent != nil && rIdent.Name != "_" && rIdent.Name != "" {
			if rObj := info.Defs[rIdent]; rObj != nil && !usedInBody[rObj] {
				pos := b.ld.Fset.Position(rIdent.Pos())
				fi.UnusedReceiver = &ParamFact{
					Name: rIdent.Name,
					Line: pos.Line,
					Col:  pos.Column - 1,
				}
			}
		}
	}

	// Check parameters.
	if d.Type != nil && d.Type.Params != nil {
		for _, fld := range d.Type.Params.List {
			for _, pIdent := range fld.Names {
				if pIdent == nil || pIdent.Name == "_" || pIdent.Name == "" {
					continue
				}
				if pObj := info.Defs[pIdent]; pObj != nil && !usedInBody[pObj] {
					pos := b.ld.Fset.Position(pIdent.Pos())
					fi.UnusedParams = append(fi.UnusedParams, ParamFact{
						Name: pIdent.Name,
						Line: pos.Line,
						Col:  pos.Column - 1,
					})
				}
			}
		}
	}
}

var stdSizes64 = &types.StdSizes{WordSize: 8, MaxAlign: 8}

// hasConcreteSize reports whether t can safely be passed to types.Sizes.Sizeof
// and Alignof without panicking (rejects generic type parameters, unions,
// invalid types, and structs/arrays recursively containing them).
func hasConcreteSize(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if seen[t] {
		return true
	}
	switch u := t.(type) {
	case *types.TypeParam, *types.Union, *types.Tuple:
		return false
	case *types.Basic:
		return u.Kind() != types.Invalid
	case *types.Named:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		return hasConcreteSize(u.Underlying(), seen)
	case *types.Array:
		return hasConcreteSize(u.Elem(), seen)
	case *types.Struct:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		for i := 0; i < u.NumFields(); i++ {
			if !hasConcreteSize(u.Field(i).Type(), seen) {
				return false
			}
		}
		return true
	default:
		// Pointers, slices, maps, chans, funcs, interfaces always have fixed word sizes.
		return true
	}
}

// computeStructPadding calculates the actual 64-bit byte size of st and its
// optimal byte size when fields are sorted by alignment descending.
func computeStructPadding(st *types.Struct) (actual, optimal int64) {
	if st == nil || st.NumFields() < 3 || !hasConcreteSize(st, nil) {
		return 0, 0
	}
	actual = stdSizes64.Sizeof(st)
	fields := make([]*types.Var, st.NumFields())
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		// Zero-sized trailing fields, blank padding fields (`_ [4]byte`), or
		// explicit cache-line padding (e.g., golang.org/x/sys/cpu.CacheLinePad)
		// are intentional and must not be reordered.
		if f.Name() == "_" || isCacheLinePadType(f.Type()) {
			return actual, actual
		}
		fields[i] = types.NewField(f.Pos(), f.Pkg(), f.Name(), f.Type(), f.Embedded())
	}
	sort.SliceStable(fields, func(i, j int) bool {
		ai := stdSizes64.Alignof(fields[i].Type())
		aj := stdSizes64.Alignof(fields[j].Type())
		if ai != aj {
			return ai > aj
		}
		return stdSizes64.Sizeof(fields[i].Type()) > stdSizes64.Sizeof(fields[j].Type())
	})
	optStruct := types.NewStruct(fields, nil)
	optimal = stdSizes64.Sizeof(optStruct)
	return actual, optimal
}

func isCacheLinePadType(t types.Type) bool {
	if t == nil {
		return false
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj() == nil {
		return false
	}
	return named.Obj().Name() == "CacheLinePad"
}

// populateContainingKeys assigns ContainingKey on every recorded UseSite based
// on the innermost entity declaration span in the same file.
func (b *builder) populateContainingKeys(ownSpans map[Key]Span) {
	byFile := map[string][]struct {
		key  Key
		kind Kind
		span Span
	}{}
	for k, sp := range ownSpans {
		e := b.proj.Entities[k]
		if e == nil || e.Kind == KindField || e.InterfaceMethod {
			continue
		}
		byFile[sp.File] = append(byFile[sp.File], struct {
			key  Key
			kind Kind
			span Span
		}{key: k, kind: e.Kind, span: sp})
	}
	for k, sites := range b.proj.Uses {
		for i := range sites {
			u := &sites[i]
			if u.ContainingKey != "" || u.File == "" || u.Line <= 0 {
				continue
			}
			candidates := byFile[u.File]
			bestKey := Key("")
			bestLen := int(1e9)
			bestIsFunc := false
			for _, cand := range candidates {
				if u.Line < cand.span.StartLine || u.Line > cand.span.EndLine {
					continue
				}
				spanLen := cand.span.EndLine - cand.span.StartLine
				isFunc := cand.kind == KindFunc || cand.kind == KindMethod
				if bestKey == "" || (isFunc && !bestIsFunc) || (isFunc == bestIsFunc && spanLen < bestLen) {
					bestKey = cand.key
					bestLen = spanLen
					bestIsFunc = isFunc
				}
			}
			u.ContainingKey = bestKey
		}
		b.proj.Uses[k] = sites
	}
}

// creditDirectives records synthetic uses for symbols targeted by //export or
// //go:linkname comments in their package.
func (b *builder) creditDirectives() {
	for _, ff := range b.proj.Files {
		if len(ff.DirectiveTargets) == 0 {
			continue
		}
		for _, name := range ff.DirectiveTargets {
			for _, kind := range []Kind{KindFunc, KindVar, KindConst, KindType} {
				k := MakeKey(kind, ff.PkgPath, "", name)
				if b.proj.Entity(k) != nil {
					b.recordUse(UseSite{Key: k, Kind: "directive", SelfPackage: true})
				}
			}
		}
	}
}

// creditInactiveBuildTagFiles parses .go files in project package directories
// that were skipped by the active GOOS/GOARCH/build tags so cross-platform
// helpers in shared files are not falsely reported as dead code.
func (b *builder) creditInactiveBuildTagFiles() {
	// A directory can hold a package and its external test package, so each
	// skipped file is matched to a package by its own package clause.
	pkgsByDir := map[string]map[string]string{} // dir -> package name -> path
	for path, ff := range b.proj.Files {
		dir := filepath.Dir(path)
		if pkgsByDir[dir] == nil {
			pkgsByDir[dir] = map[string]string{}
		}
		pkgsByDir[dir][ff.PkgName] = ff.PkgPath
	}
	// Methods and fields by name, so a selector does not scan every entity.
	members := map[string][]*Entity{}
	for _, e := range b.proj.Entities {
		if e != nil && (e.Kind == KindMethod || e.Kind == KindField) {
			members[e.Name] = append(members[e.Name], e)
		}
	}
	fset := token.NewFileSet()
	for dir, pkgs := range pkgsByDir {
		// Methods and fields match by name in every package of the directory:
		// an x_test file calls the methods of package x.
		dirPkgs := map[string]bool{}
		for _, p := range pkgs {
			dirPkgs[p] = true
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			name := de.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				continue
			}
			full := filepath.Join(dir, name)
			if _, loaded := b.ld.Files[full]; loaded {
				continue
			}
			inTest := strings.HasSuffix(name, "_test.go")
			if inTest && !b.ld.Tests {
				continue
			}
			parsed, err := parser.ParseFile(fset, full, nil, 0)
			if err != nil || parsed == nil {
				continue
			}
			pkgPath := pkgs[parsed.Name.Name] // "" if no loaded file shares its package
			identPkgs := []string{pkgPath}    // packages a bare identifier can name
			// Map imported package names to project package paths.
			importAliases := map[string]string{}
			for _, imp := range parsed.Imports {
				ipath, uerr := strconv.Unquote(imp.Path.Value)
				if uerr != nil {
					continue
				}
				if imp.Name != nil && imp.Name.Name == "." {
					identPkgs = append(identPkgs, ipath)
				}
				alias := defaultImportAlias(ipath)
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
					alias = imp.Name.Name
				}
				importAliases[alias] = ipath
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok {
						if targetPkg, ok := importAliases[id.Name]; ok && x.Sel != nil {
							b.creditSymbolByName(targetPkg, x.Sel.Name, full, pkgPath, inTest)
							return false
						}
					}
					if x.Sel != nil {
						b.creditMethodOrFieldByName(members[x.Sel.Name], dirPkgs, full, inTest)
					}
				case *ast.Ident:
					for _, p := range identPkgs {
						if p != "" {
							b.creditSymbolByName(p, x.Name, full, pkgPath, inTest)
						}
					}
				}
				return true
			})
		}
	}
}

func defaultImportAlias(ipath string) string {
	parts := strings.Split(ipath, "/")
	if len(parts) == 0 {
		return ""
	}
	last := parts[len(parts)-1]
	// Handle /v2, /v3 semantic import versioning paths.
	if len(last) >= 2 && last[0] == 'v' && isAllASCII(last[1:]) && len(parts) >= 2 {
		last = parts[len(parts)-2]
	}
	if idx := strings.Index(last, "."); idx > 0 {
		last = last[:idx]
	}
	if idx := strings.LastIndex(last, "-"); idx >= 0 && idx+1 < len(last) {
		last = last[idx+1:]
	}
	return last
}

func isAllASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (b *builder) creditSymbolByName(targetPkg, name, fromFile, fromPkg string, fromTest bool) {
	for _, kind := range []Kind{KindFunc, KindType, KindInterface, KindConst, KindVar} {
		k := MakeKey(kind, targetPkg, "", name)
		if b.proj.Entity(k) != nil {
			b.recordUse(UseSite{
				Key: k, File: fromFile, PkgPath: fromPkg, Line: 1,
				Kind: "buildtag", FromTest: fromTest, SelfPackage: targetPkg == fromPkg,
			})
		}
	}
}

func (b *builder) creditMethodOrFieldByName(members []*Entity, pkgPaths map[string]bool, fromFile string, fromTest bool) {
	for _, e := range members {
		if pkgPaths[e.PkgPath] {
			b.recordUse(UseSite{
				Key: e.Key, File: fromFile, PkgPath: e.PkgPath, Line: 1,
				Kind: "buildtag", FromTest: fromTest, SelfPackage: true,
			})
		}
	}
}

// collectGoIssues inspects a type-checked file for Go-specific correctness
// issues, security sinks, hardcoded secrets, and feature-flag usages.
func (b *builder) collectGoIssues(e *loader.FileEntry, ff *FileFacts) {
	if e == nil || e.Syntax == nil || ff == nil {
		return
	}
	info := e.Pkg.TypesInfo
	fset := b.ld.Fset

	// 1. Scan top-level and function-level constructs.
	taintedStrs := map[types.Object]bool{}
	ast.Inspect(e.Syntax, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			b.checkFuncGoIssues(node, ff, info, fset)
		case *ast.ValueSpec:
			b.checkValueSpecSecrets(node, ff, fset)
			recordTaintedValueSpec(node, taintedStrs, info)
		case *ast.AssignStmt:
			b.checkAssignSecrets(node, ff, fset)
			recordTaintedAssign(node, taintedStrs, info)
		case *ast.KeyValueExpr:
			b.checkKeyValueIssues(node, ff, info, fset)
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				b.checkLiteralSecrets(node, "", ff, fset)
			}
		case *ast.CallExpr:
			b.checkCallIssues(node, taintedStrs, ff, info, fset)
		}
		return true
	})
}

func recordTaintedValueSpec(vs *ast.ValueSpec, tainted map[types.Object]bool, info *types.Info) {
	if info == nil {
		return
	}
	for i, name := range vs.Names {
		if name == nil || i >= len(vs.Values) {
			continue
		}
		if tv := info.Types[vs.Values[i]]; tv.Value == nil && isDynamicStringExpr(vs.Values[i]) {
			if obj := info.Defs[name]; obj != nil {
				tainted[obj] = true
			}
		}
	}
}

func recordTaintedAssign(as *ast.AssignStmt, tainted map[types.Object]bool, info *types.Info) {
	if info == nil {
		return
	}
	for i, lhs := range as.Lhs {
		if i >= len(as.Rhs) {
			continue
		}
		id, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		obj := info.Defs[id]
		if obj == nil {
			obj = info.Uses[id]
		}
		if obj == nil {
			continue
		}
		if as.Tok == token.ADD_ASSIGN {
			tainted[obj] = true
			continue
		}
		if tv := info.Types[as.Rhs[i]]; tv.Value == nil && isDynamicStringExpr(as.Rhs[i]) {
			tainted[obj] = true
		}
	}
}

func (b *builder) checkFuncGoIssues(fn *ast.FuncDecl, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if fn == nil {
		return
	}
	fnName := ""
	if fn.Name != nil {
		fnName = fn.Name.Name
	}

	// Check copylocks on receiver, params, and results.
	if info != nil && !ff.InTest {
		if fn.Recv != nil {
			for _, fld := range fn.Recv.List {
				if lockName := containsLockByValue(info.TypeOf(fld.Type)); lockName != "" {
					pos := fset.Position(fld.Pos())
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "copylocks", Rule: "copylocks", Symbol: fnName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("Method %q passes lock (%s) by value in receiver", fnName, lockName),
						Extra:   map[string]string{"lock_type": lockName},
					})
				}
			}
		}
		if fn.Type != nil && fn.Type.Params != nil {
			for _, fld := range fn.Type.Params.List {
				if lockName := containsLockByValue(info.TypeOf(fld.Type)); lockName != "" {
					pos := fset.Position(fld.Pos())
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "copylocks", Rule: "copylocks", Symbol: fnName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("Function %q accepts lock (%s) by value parameter", fnName, lockName),
						Extra:   map[string]string{"lock_type": lockName},
					})
				}
			}
		}
	}

	if fn.Body == nil {
		return
	}

	// Check defer-in-loop.
	walkDeferInLoop(fn.Body, 0, fnName, ff, fset)

	if info == nil {
		return
	}

	// Check context-leak, unclosed-body, and nil-error-interface.
	b.checkContextAndResourceLeaks(fn, fnName, ff, info, fset)
	b.checkNilErrorInterface(fn, fnName, ff, info, fset)
}

func walkDeferInLoop(stmt ast.Stmt, loopDepth int, fnName string, ff *FileFacts, fset *token.FileSet) {
	if stmt == nil {
		return
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			// A closure resets loop depth for its own body.
			walkDeferInLoop(x.Body, 0, fnName, ff, fset)
			return false
		case *ast.ForStmt:
			walkDeferInLoop(x.Body, loopDepth+1, fnName, ff, fset)
			return false
		case *ast.RangeStmt:
			walkDeferInLoop(x.Body, loopDepth+1, fnName, ff, fset)
			return false
		case *ast.DeferStmt:
			if loopDepth > 0 {
				pos := fset.Position(x.Defer)
				ff.GoIssues = append(ff.GoIssues, GoIssue{
					Kind: "defer-in-loop", Rule: "defer-in-loop", Symbol: fnName,
					Line: pos.Line, Col: pos.Column - 1,
					Message: "Defer statement inside loop will not execute until the enclosing function returns",
				})
			}
		}
		return true
	})
}

func (b *builder) checkContextAndResourceLeaks(fn *ast.FuncDecl, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	// Collect all objects called, returned, or escaped in fn.Body.
	calledObjs := map[types.Object]bool{}
	closedObjs := map[types.Object]bool{}
	escapedObjs := map[types.Object]bool{}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok {
				if obj := info.Uses[id]; obj != nil {
					calledObjs[obj] = true
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil {
				// (*http.Response).Write closes the body after sending it.
				m, _ := info.Uses[sel.Sel].(*types.Func)
				if sel.Sel.Name == "Close" || (m != nil && m.FullName() == "(*net/http.Response).Write") {
					if rootObj := rootIdentObj(sel.X, info); rootObj != nil {
						closedObjs[rootObj] = true
					}
				}
			}
			for _, arg := range x.Args {
				if id := unwrapEscapeIdent(arg, info); id != nil {
					if obj := info.Uses[id]; obj != nil {
						escapedObjs[obj] = true
					}
				}
				if sel, ok := arg.(*ast.SelectorExpr); ok && isResourceSelectorEscape(sel, x, info) {
					if rootObj := rootIdentObj(sel, info); rootObj != nil {
						escapedObjs[rootObj] = true
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				if id := unwrapEscapeIdent(res, info); id != nil {
					if obj := info.Uses[id]; obj != nil {
						escapedObjs[obj] = true
					}
				}
				if sel, ok := res.(*ast.SelectorExpr); ok && isResourceSelectorReturnEscape(sel, info) {
					if rootObj := rootIdentObj(sel, info); rootObj != nil {
						escapedObjs[rootObj] = true
					}
				}
			}
		case *ast.SendStmt:
			if id := unwrapEscapeIdent(x.Value, info); id != nil {
				if obj := info.Uses[id]; obj != nil {
					escapedObjs[obj] = true
				}
			}
			if sel, ok := x.Value.(*ast.SelectorExpr); ok && isResourceSelectorReturnEscape(sel, info) {
				if rootObj := rootIdentObj(sel, info); rootObj != nil {
					escapedObjs[rootObj] = true
				}
			}
		case *ast.AssignStmt:
			// Assigning cancel to a struct field or map escapes it.
			for i, lhs := range x.Lhs {
				if _, isIdent := lhs.(*ast.Ident); !isIdent && i < len(x.Rhs) {
					if id := unwrapEscapeIdent(x.Rhs[i], info); id != nil {
						if obj := info.Uses[id]; obj != nil {
							escapedObjs[obj] = true
						}
					}
				}
			}
		case *ast.CompositeLit:
			// Storing cancel in a literal (&T{cancel: cancel}) escapes it.
			for _, elt := range x.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Value
				}
				if id := unwrapEscapeIdent(elt, info); id != nil {
					if obj := info.Uses[id]; obj != nil {
						escapedObjs[obj] = true
					}
				}
			}
		}
		return true
	})

	// A bare return hands the named results to the caller. Returns inside
	// closures belong to the closure, so they are skipped.
	if fn.Type.Results != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 0 {
				for _, fld := range fn.Type.Results.List {
					for _, name := range fld.Names {
						if obj := info.Defs[name]; obj != nil {
							escapedObjs[obj] = true
						}
					}
				}
			}
			return true
		})
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		calleePkg, calleeName := resolveCalleePkgAndName(call, info)

		// 1. context.WithCancel / WithTimeout / WithDeadline / WithCancelCause / WithTimeoutCause
		if calleePkg == "context" && len(as.Lhs) >= 2 &&
			(calleeName == "WithCancel" || calleeName == "WithTimeout" ||
				calleeName == "WithDeadline" || calleeName == "WithCancelCause" ||
				calleeName == "WithTimeoutCause") {
			if cancelIdent, ok := as.Lhs[1].(*ast.Ident); ok {
				pos := fset.Position(cancelIdent.Pos())
				if cancelIdent.Name == "_" {
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "context-leak", Rule: "context-leak", Symbol: fnName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("CancelFunc returned by context.%s is discarded with '_'", calleeName),
					})
				} else {
					obj := info.Defs[cancelIdent]
					if obj == nil {
						obj = info.Uses[cancelIdent]
					}
					if obj != nil && !calledObjs[obj] && !escapedObjs[obj] {
						ff.GoIssues = append(ff.GoIssues, GoIssue{
							Kind: "context-leak", Rule: "context-leak", Symbol: fnName,
							Line: pos.Line, Col: pos.Column - 1,
							Message: fmt.Sprintf("CancelFunc %q returned by context.%s is never called", cancelIdent.Name, calleeName),
						})
					}
				}
			}
		}

		// 2. Unclosed *http.Response.Body or *sql.Rows
		if len(as.Lhs) >= 1 {
			if resIdent, ok := as.Lhs[0].(*ast.Ident); ok && resIdent.Name != "_" {
				obj := info.Defs[resIdent]
				if obj == nil {
					obj = info.Uses[resIdent]
				}
				// A ResponseRecorder's Result (or test HTTP mock/recorder helper)
				// has an in-memory body: nothing to leak.
				inMemory := (calleePkg == "net/http/httptest" && calleeName == "Result") ||
					(ff.InTest && isTestHTTPMockHelper(calleePkg, calleeName))
				if obj != nil && !closedObjs[obj] && !escapedObjs[obj] && !inMemory {
					tStr := obj.Type().String()
					if tStr == "*net/http.Response" {
						pos := fset.Position(resIdent.Pos())
						ff.GoIssues = append(ff.GoIssues, GoIssue{
							Kind: "unclosed-body", Rule: "unclosed-body", Symbol: fnName,
							Line: pos.Line, Col: pos.Column - 1,
							Message: fmt.Sprintf("HTTP response %q body is never closed (missing defer %s.Body.Close())", resIdent.Name, resIdent.Name),
						})
					} else if tStr == "*database/sql.Rows" {
						pos := fset.Position(resIdent.Pos())
						ff.GoIssues = append(ff.GoIssues, GoIssue{
							Kind: "unclosed-body", Rule: "unclosed-body", Symbol: fnName,
							Line: pos.Line, Col: pos.Column - 1,
							Message: fmt.Sprintf("SQL rows %q is never closed (missing defer %s.Close())", resIdent.Name, resIdent.Name),
						})
					}
				}
			}
		}
		return true
	})
}

// isResourceSelectorReturnEscape returns true when returning a selector like
// `resp.Body` (whose type implements io.Closer or is a cancel func) transfers
// ownership to the caller, while returning `resp.StatusCode` (int) does NOT.
func unwrapEscapeIdent(expr ast.Expr, info *types.Info) *ast.Ident {
	for expr != nil {
		switch x := expr.(type) {
		case *ast.Ident:
			return x
		case *ast.ParenExpr:
			expr = x.X
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				expr = x.X
			} else {
				return nil
			}
		case *ast.CallExpr:
			// Unwrap type conversions such as any(cancel) or context.CancelFunc(cancel).
			if info != nil && len(x.Args) == 1 && info.Types[x.Fun].IsType() {
				expr = x.Args[0]
			} else {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func isTestHTTPMockHelper(pkgPath, name string) bool {
	lowerPkg := strings.ToLower(pkgPath)
	if strings.Contains(lowerPkg, "httptest") || strings.Contains(lowerPkg, "httpmock") {
		return true
	}
	lowerName := strings.ToLower(name)
	for _, kw := range []string{"mock", "fake", "stub", "record"} {
		if strings.Contains(lowerName, kw) {
			return true
		}
	}
	return false
}

func isResourceSelectorReturnEscape(sel *ast.SelectorExpr, info *types.Info) bool {
	if sel == nil || info == nil {
		return false
	}
	if sel.Sel.Name == "Body" {
		return true
	}
	return isCloserOrCancelType(info.TypeOf(sel))
}

// isResourceSelectorEscape returns true when passing a selector like `resp.Body`
// to a helper function that may close it (excluding known non-closing readers
// like io.ReadAll, io.Copy, json.NewDecoder, and bufio.NewScanner).
func isResourceSelectorEscape(sel *ast.SelectorExpr, call *ast.CallExpr, info *types.Info) bool {
	if !isResourceSelectorReturnEscape(sel, info) {
		return false
	}
	pkgPath, name := resolveCalleePkgAndName(call, info)
	switch pkgPath {
	case "io":
		if name == "ReadAll" || name == "Copy" || name == "CopyN" || name == "CopyBuffer" || name == "LimitReader" {
			return false
		}
	case "encoding/json", "encoding/xml":
		if name == "NewDecoder" {
			return false
		}
	case "bufio":
		if name == "NewReader" || name == "NewReaderSize" || name == "NewScanner" {
			return false
		}
	}
	return true
}

func isCloserOrCancelType(t types.Type) bool {
	if t == nil {
		return false
	}
	s := t.String()
	if s == "context.CancelFunc" || s == "*net/http.Response" || s == "*database/sql.Rows" || s == "io.ReadCloser" || s == "io.Closer" {
		return true
	}
	if iface, ok := types.Unalias(t).Underlying().(*types.Interface); ok {
		for i := 0; i < iface.NumMethods(); i++ {
			if iface.Method(i).Name() == "Close" {
				return true
			}
		}
	}
	return false
}

func (b *builder) checkNilErrorInterface(fn *ast.FuncDecl, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if fn.Type == nil || fn.Type.Results == nil {
		return
	}
	var resultTypes []types.Type
	for _, fld := range fn.Type.Results.List {
		t := info.TypeOf(fld.Type)
		if len(fld.Names) == 0 {
			resultTypes = append(resultTypes, t)
		} else {
			for range fld.Names {
				resultTypes = append(resultTypes, t)
			}
		}
	}
	hasIfaceResult := false
	for _, rt := range resultTypes {
		if rt != nil && types.IsInterface(rt) {
			hasIfaceResult = true
			break
		}
	}
	if !hasIfaceResult {
		return
	}

	// Flow-sensitive check for concrete pointer variables (*T) that may still be
	// nil when returned as an interface (e.g. error), including conditional
	// assignments inside if/switch/for without a nil guard before return.
	addrTaken := map[types.Object]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if x, ok := n.(*ast.UnaryExpr); ok && x.Op == token.AND {
			if id, ok := x.X.(*ast.Ident); ok {
				if obj := info.Uses[id]; obj != nil {
					addrTaken[obj] = true
				}
			}
		}
		return true
	})

	mayBeNil := map[types.Object]bool{}
	walkNilErrStmts(fn.Body.List, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset)
}

func cloneObjSet(in map[types.Object]bool) map[types.Object]bool {
	out := make(map[types.Object]bool, len(in))
	for k, v := range in {
		if v {
			out[k] = true
		}
	}
	return out
}

func walkNilErrStmts(stmts []ast.Stmt, mayBeNil, addrTaken map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) bool {
	terminated := false
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			applyNilErrDecl(s, mayBeNil, addrTaken, info)
		case *ast.AssignStmt:
			applyNilErrAssign(s, mayBeNil, addrTaken, info)
		case *ast.ReturnStmt:
			checkNilErrReturn(s, mayBeNil, resultTypes, fnName, ff, info, fset)
			terminated = true
		case *ast.IfStmt:
			if handleNilErrIfStmt(s, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset) {
				terminated = true
			}
		case *ast.BlockStmt:
			if walkNilErrStmts(s.List, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset) {
				terminated = true
			}
		default:
			walkNilErrNestedBranches(stmt, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset)
		}
	}
	return terminated
}

func applyNilErrDecl(s *ast.DeclStmt, mayBeNil, addrTaken map[types.Object]bool, info *types.Info) {
	gd, ok := s.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			obj := info.Defs[name]
			if obj == nil || addrTaken[obj] {
				continue
			}
			if _, isPtr := types.Unalias(obj.Type()).(*types.Pointer); !isPtr {
				continue
			}
			if len(vs.Values) == 0 || (i < len(vs.Values) && isNilExpr(vs.Values[i], info)) {
				mayBeNil[obj] = true
			} else {
				delete(mayBeNil, obj)
			}
		}
	}
}

func handleNilErrIfStmt(s *ast.IfStmt, mayBeNil, addrTaken map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) bool {
	if as, ok := s.Init.(*ast.AssignStmt); ok {
		applyNilErrAssign(as, mayBeNil, addrTaken, info)
	}
	bodyState := cloneObjSet(mayBeNil)
	elseState := cloneObjSet(mayBeNil)
	applyNilGuardCond(s.Cond, bodyState, elseState, info)
	bodyTerm := walkNilErrStmts(s.Body.List, bodyState, addrTaken, resultTypes, fnName, ff, info, fset)
	elseTerm := walkNilErrElse(s.Else, elseState, addrTaken, resultTypes, fnName, ff, info, fset)
	if bodyTerm && elseTerm {
		return true
	}
	mergeNilErrBranchState(mayBeNil, bodyState, elseState, bodyTerm, elseTerm, s.Else != nil)
	return false
}

// applyNilGuardCond refines nilability along true (body) and false (else) branches:
//   - `x != nil` (and any `&&`-conjunct of it) guarantees x is non-nil in bodyState.
//   - `x == nil` (and any `||`-disjunct of it) guarantees x is non-nil in elseState.
func applyNilGuardCond(cond ast.Expr, bodyState, elseState map[types.Object]bool, info *types.Info) {
	if cond == nil {
		return
	}
	if p, ok := cond.(*ast.ParenExpr); ok {
		applyNilGuardCond(p.X, bodyState, elseState, info)
		return
	}
	if cmpObj, cmpOp := nilCompareExpr(cond, info); cmpObj != nil {
		if cmpOp == token.NEQ {
			delete(bodyState, cmpObj)
		} else if cmpOp == token.EQL {
			delete(elseState, cmpObj)
		}
		return
	}
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return
	}
	switch bin.Op {
	case token.LAND:
		// If A && B is true (bodyState), both A and B hold.
		applyNilGuardCond(bin.X, bodyState, nil, info)
		applyNilGuardCond(bin.Y, bodyState, nil, info)
	case token.LOR:
		// If A || B is false (elseState), both A and B are false.
		applyNilGuardCond(bin.X, nil, elseState, info)
		applyNilGuardCond(bin.Y, nil, elseState, info)
	}
}

func walkNilErrElse(el ast.Stmt, state, addrTaken map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) bool {
	switch e := el.(type) {
	case *ast.BlockStmt:
		return walkNilErrStmts(e.List, state, addrTaken, resultTypes, fnName, ff, info, fset)
	case *ast.IfStmt:
		return walkNilErrStmts([]ast.Stmt{e}, state, addrTaken, resultTypes, fnName, ff, info, fset)
	}
	return false
}

func mergeNilErrBranchState(mayBeNil, bodyState, elseState map[types.Object]bool, bodyTerm, elseTerm, hasElse bool) {
	for k := range mayBeNil {
		switch {
		case bodyTerm && !elseState[k]:
			delete(mayBeNil, k)
		case elseTerm && !bodyState[k]:
			delete(mayBeNil, k)
		case hasElse && !bodyState[k] && !elseState[k]:
			delete(mayBeNil, k)
		}
	}
}

func walkNilErrNestedBranches(stmt ast.Stmt, mayBeNil, addrTaken map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	switch s := stmt.(type) {
	case *ast.ForStmt:
		walkNilErrStmts(s.Body.List, cloneObjSet(mayBeNil), addrTaken, resultTypes, fnName, ff, info, fset)
	case *ast.RangeStmt:
		walkNilErrStmts(s.Body.List, cloneObjSet(mayBeNil), addrTaken, resultTypes, fnName, ff, info, fset)
	case *ast.SwitchStmt:
		walkNilErrCaseBlock(s.Body, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset)
	case *ast.TypeSwitchStmt:
		walkNilErrCaseBlock(s.Body, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset)
	case *ast.SelectStmt:
		walkNilErrCaseBlock(s.Body, mayBeNil, addrTaken, resultTypes, fnName, ff, info, fset)
	}
}

func walkNilErrCaseBlock(body *ast.BlockStmt, mayBeNil, addrTaken map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if body == nil {
		return
	}
	for _, cc := range body.List {
		switch cl := cc.(type) {
		case *ast.CaseClause:
			walkNilErrStmts(cl.Body, cloneObjSet(mayBeNil), addrTaken, resultTypes, fnName, ff, info, fset)
		case *ast.CommClause:
			walkNilErrStmts(cl.Body, cloneObjSet(mayBeNil), addrTaken, resultTypes, fnName, ff, info, fset)
		}
	}
}

func applyNilErrAssign(s *ast.AssignStmt, mayBeNil, addrTaken map[types.Object]bool, info *types.Info) {
	if len(s.Lhs) == len(s.Rhs) {
		for i, lhs := range s.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok {
				continue
			}
			obj := info.Defs[id]
			if obj == nil {
				obj = info.Uses[id]
			}
			if obj == nil || addrTaken[obj] {
				continue
			}
			if _, isPtr := types.Unalias(obj.Type()).(*types.Pointer); !isPtr {
				continue
			}
			if isNilExpr(s.Rhs[i], info) {
				mayBeNil[obj] = true
			} else {
				delete(mayBeNil, obj)
			}
		}
		return
	}
	for _, lhs := range s.Lhs {
		if id, ok := lhs.(*ast.Ident); ok {
			if obj := info.Defs[id]; obj != nil {
				delete(mayBeNil, obj)
			}
			if obj := info.Uses[id]; obj != nil {
				delete(mayBeNil, obj)
			}
		}
	}
}

func checkNilErrReturn(ret *ast.ReturnStmt, mayBeNil map[types.Object]bool, resultTypes []types.Type, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if len(ret.Results) != len(resultTypes) {
		return
	}
	for i, res := range ret.Results {
		if resultTypes[i] == nil || !types.IsInterface(resultTypes[i]) {
			continue
		}
		if id, ok := res.(*ast.Ident); ok {
			obj := info.Uses[id]
			if obj != nil && mayBeNil[obj] {
				pos := fset.Position(id.Pos())
				ff.GoIssues = append(ff.GoIssues, GoIssue{
					Kind: "nil-error-interface", Rule: "nil-error-interface", Symbol: fnName,
					Line: pos.Line, Col: pos.Column - 1,
					Message: fmt.Sprintf("Returning typed nil pointer %q (%s) as interface %s creates a non-nil interface value", id.Name, obj.Type().String(), resultTypes[i].String()),
				})
			}
			continue
		}
		// Direct typed-nil conversion: return (*MyErr)(nil).
		// Must verify call.Fun is a type (conversion), NOT a 1-arg function call
		// like ext.NewError(nil) that returns a non-nil pointer.
		if call, ok := res.(*ast.CallExpr); ok && len(call.Args) == 1 && info.Types[call.Fun].IsType() && isNilExpr(call.Args[0], info) {
			if t := info.TypeOf(call); t != nil {
				if _, isPtr := types.Unalias(t).(*types.Pointer); isPtr {
					pos := fset.Position(call.Pos())
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "nil-error-interface", Rule: "nil-error-interface", Symbol: fnName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("Returning typed nil pointer (%s) as interface %s creates a non-nil interface value", t.String(), resultTypes[i].String()),
					})
				}
			}
		}
	}
}

func nilCompareExpr(cond ast.Expr, info *types.Info) (types.Object, token.Token) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
		return nil, token.ILLEGAL
	}
	if id, ok := bin.X.(*ast.Ident); ok && isNilExpr(bin.Y, info) {
		return info.Uses[id], bin.Op
	}
	if id, ok := bin.Y.(*ast.Ident); ok && isNilExpr(bin.X, info) {
		return info.Uses[id], bin.Op
	}
	return nil, token.ILLEGAL
}

func isNilExpr(expr ast.Expr, info *types.Info) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "nil"
	case *ast.CallExpr:
		if len(x.Args) == 1 && info != nil && info.Types[x.Fun].IsType() && isNilExpr(x.Args[0], info) {
			return true
		}
	case *ast.ParenExpr:
		return isNilExpr(x.X, info)
	}
	return false
}

func rootIdentObj(expr ast.Expr, info *types.Info) types.Object {
	for expr != nil {
		switch x := expr.(type) {
		case *ast.Ident:
			return info.Uses[x]
		case *ast.SelectorExpr:
			expr = x.X
		case *ast.ParenExpr:
			expr = x.X
		default:
			return nil
		}
	}
	return nil
}

func resolveCalleePkgAndName(call *ast.CallExpr, info *types.Info) (string, string) {
	if call == nil || info == nil {
		return "", ""
	}
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		if fn.Sel != nil {
			if obj := info.Uses[fn.Sel]; obj != nil && obj.Pkg() != nil {
				return obj.Pkg().Path(), obj.Name()
			}
		}
	case *ast.Ident:
		if obj := info.Uses[fn]; obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path(), obj.Name()
		}
	}
	return "", ""
}

func containsLockByValue(t types.Type) string {
	return containsLockWalk(t, map[types.Type]bool{})
}

func containsLockWalk(t types.Type, seen map[types.Type]bool) string {
	if t == nil {
		return ""
	}
	t = types.Unalias(t)
	if seen[t] {
		return ""
	}
	seen[t] = true
	if named, ok := t.(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
		pkg := named.Obj().Pkg().Path()
		name := named.Obj().Name()
		if pkg == "sync" && (name == "Mutex" || name == "RWMutex" || name == "WaitGroup" || name == "Once" || name == "Cond" || name == "Map") {
			return pkg + "." + name
		}
		if pkg == "sync/atomic" && (name == "Value" || name == "Bool" || name == "Int32" || name == "Int64" || name == "Uint32" || name == "Uint64" || name == "Uintptr" || name == "Pointer") {
			return pkg + "." + name
		}
	}
	if st, ok := t.Underlying().(*types.Struct); ok {
		for i := 0; i < st.NumFields(); i++ {
			ft := st.Field(i).Type()
			// A pointer field does not copy the lock by value.
			if _, isPtr := types.Unalias(ft).(*types.Pointer); isPtr {
				continue
			}
			if got := containsLockWalk(ft, seen); got != "" {
				return got
			}
		}
	}
	return ""
}

func (b *builder) checkKeyValueIssues(kv *ast.KeyValueExpr, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	id, ok := kv.Key.(*ast.Ident)
	if !ok || id == nil {
		return
	}
	// Check InsecureSkipVerify: true (only on crypto/tls.Config when type info is available).
	if id.Name == "InsecureSkipVerify" {
		if valId, ok := kv.Value.(*ast.Ident); ok && valId.Name == "true" {
			isTLSConfig := true
			if info != nil {
				if fldObj := info.Uses[id]; fldObj != nil && fldObj.Pkg() != nil && fldObj.Pkg().Path() != "crypto/tls" {
					isTLSConfig = false
				}
			}
			if isTLSConfig {
				pos := fset.Position(kv.Pos())
				ff.GoIssues = append(ff.GoIssues, GoIssue{
					Kind: "security-sink", Rule: "security-sink", Symbol: "InsecureSkipVerify",
					Line: pos.Line, Col: pos.Column - 1,
					Message: "TLS configuration sets InsecureSkipVerify: true, disabling certificate verification",
					Extra:   map[string]string{"sink": "crypto/tls.InsecureSkipVerify"},
				})
			}
		}
	}
	if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		b.checkLiteralSecrets(lit, id.Name, ff, fset)
	}
}

func (b *builder) checkValueSpecSecrets(vs *ast.ValueSpec, ff *FileFacts, fset *token.FileSet) {
	for i, name := range vs.Names {
		if name == nil || i >= len(vs.Values) {
			continue
		}
		if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			b.checkLiteralSecrets(lit, name.Name, ff, fset)
		}
	}
}

func (b *builder) checkAssignSecrets(as *ast.AssignStmt, ff *FileFacts, fset *token.FileSet) {
	for i, lhs := range as.Lhs {
		if i >= len(as.Rhs) {
			continue
		}
		lit, ok := as.Rhs[i].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		var name string
		switch x := lhs.(type) {
		case *ast.Ident:
			name = x.Name
		case *ast.SelectorExpr:
			if x.Sel != nil {
				name = x.Sel.Name
			}
		}
		if name != "" {
			b.checkLiteralSecrets(lit, name, ff, fset)
		}
	}
}

func (b *builder) checkLiteralSecrets(lit *ast.BasicLit, varName string, ff *FileFacts, fset *token.FileSet) {
	val, err := strconv.Unquote(lit.Value)
	if err != nil || len(val) < 8 {
		return
	}
	pos := fset.Position(lit.Pos())
	// Avoid duplicate secret reports on the same line.
	for _, existing := range ff.GoIssues {
		if existing.Kind == "secret-in-code" && existing.Line == pos.Line {
			return
		}
	}
	if pemKeyRe.MatchString(val) {
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "secret-in-code", Rule: "secrets-in-code", Symbol: varName,
			Line: pos.Line, Col: pos.Column - 1,
			Message: "Hardcoded PEM private key block detected in source literal",
		})
		return
	}
	if tokenPrefixRe.MatchString(val) {
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "secret-in-code", Rule: "secrets-in-code", Symbol: varName,
			Line: pos.Line, Col: pos.Column - 1,
			Message: "Hardcoded credential token prefix detected in source literal",
		})
		return
	}
	if varName != "" && isSecretIdentifier(varName) && !isBenignSecretValue(val) {
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "secret-in-code", Rule: "secrets-in-code", Symbol: varName,
			Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("Identifier %q appears to hold a hardcoded secret or credential literal", varName),
		})
	}
}

func isSecretIdentifier(name string) bool {
	lower := strings.ToLower(name)
	// Exclude non-secret metadata names like tokenCount, secretName, passwordField, tokenKind.
	for _, suffix := range []string{"name", "path", "file", "header", "keyname", "env", "type", "kind", "count", "len", "err", "error", "msg", "message", "prefix", "suffix", "pattern", "re", "regex", "url", "uri"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	for _, kw := range []string{"password", "passwd", "apikey", "api_key", "privatekey", "private_key", "accesstoken", "access_token", "authtoken", "auth_token", "clientsecret", "client_secret", "secretkey", "secret_key", "bearertoken", "bearer_token"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return lower == "secret" || lower == "token"
}

func isBenignSecretValue(val string) bool {
	trim := strings.TrimSpace(val)
	if len(trim) < 8 || strings.Contains(trim, " ") {
		return true
	}
	lower := strings.ToLower(trim)
	for _, benign := range []string{"changeme", "password", "secret", "example", "test", "dummy", "redacted", "placeholder", "none", "null", "undefined", "localhost", "http://", "https://", "file://", "/"} {
		if strings.Contains(lower, benign) {
			return true
		}
	}
	// All uppercase/underscore looks like an env var name, not a secret value.
	allUpper := true
	for _, r := range trim {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			allUpper = false
			break
		}
	}
	return allUpper
}

func (b *builder) checkCallIssues(call *ast.CallExpr, taintedStrs map[types.Object]bool, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if call == nil {
		return
	}
	calleePkg, calleeName := resolveCalleePkgAndName(call, info)
	callName := exprFuncName(call.Fun)
	pos := fset.Position(call.Pos())

	// 1. Security sinks: os/exec and database/sql
	if info != nil {
		if calleePkg == "os/exec" && (calleeName == "Command" || calleeName == "CommandContext") {
			cmdIdx := 0
			if calleeName == "CommandContext" {
				cmdIdx = 1
			}
			if cmdIdx < len(call.Args) {
				tv := info.Types[call.Args[cmdIdx]]
				dynamicCmd := tv.Value == nil || tv.Value.Kind() != constant.String
				if !dynamicCmd && cmdIdx+2 < len(call.Args) {
					flagTV := info.Types[call.Args[cmdIdx+1]]
					argTV := info.Types[call.Args[cmdIdx+2]]
					if flagTV.Value != nil && flagTV.Value.Kind() == constant.String && constant.StringVal(flagTV.Value) == "-c" &&
						(argTV.Value == nil || argTV.Value.Kind() != constant.String) {
						dynamicCmd = true
					}
				}
				if dynamicCmd {
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "security-sink", Rule: "security-sink", Symbol: calleePkg + "." + calleeName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("Call to %s.%s uses a non-constant command expression", calleePkg, calleeName),
						Extra:   map[string]string{"sink": calleePkg + "." + calleeName},
					})
				}
			}
		}
		if calleePkg == "database/sql" &&
			(calleeName == "Query" || calleeName == "QueryContext" ||
				calleeName == "QueryRow" || calleeName == "QueryRowContext" ||
				calleeName == "Exec" || calleeName == "ExecContext") {
			qIdx := 0
			if strings.HasSuffix(calleeName, "Context") {
				qIdx = 1
			}
			if qIdx < len(call.Args) {
				arg := call.Args[qIdx]
				tv := info.Types[arg]
				isTainted := false
				if id, ok := arg.(*ast.Ident); ok {
					if obj := info.Uses[id]; obj != nil && taintedStrs[obj] {
						isTainted = true
					}
				}
				if tv.Value == nil && (isDynamicStringExpr(arg) || isTainted) {
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "security-sink", Rule: "security-sink", Symbol: "sql." + calleeName,
						Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("SQL query passed to %s is dynamically constructed via string concatenation or formatting", calleeName),
						Extra:   map[string]string{"sink": "database/sql." + calleeName},
					})
				}
			}
		}
	}

	// 2. Feature flag calls and os.Getenv / os.LookupEnv
	var litArgs []string
	hasLit := false
	for _, arg := range call.Args {
		if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil {
				litArgs = append(litArgs, s)
				hasLit = true
				continue
			}
		}
		litArgs = append(litArgs, "")
	}
	if !hasLit {
		return
	}
	isEnv := (calleePkg == "os" || strings.HasPrefix(callName, "os.")) &&
		(calleeName == "Getenv" || calleeName == "LookupEnv" || callName == "os.Getenv" || callName == "os.LookupEnv")
	if isEnv || callName != "" {
		ff.FlagCalls = append(ff.FlagCalls, FlagCall{
			FuncName: callName,
			Args:     litArgs,
			FlagName: firstNonEmpty(litArgs),
			Line:     pos.Line,
			Col:      pos.Column - 1,
			IsEnv:    isEnv,
		})
	}
}

func isDynamicStringExpr(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.BinaryExpr:
		return x.Op == token.ADD
	case *ast.CallExpr:
		name := exprFuncName(x.Fun)
		return strings.HasSuffix(name, "Sprintf") || strings.HasSuffix(name, "Sprint")
	}
	return false
}

func exprFuncName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if x.Sel == nil {
			return ""
		}
		prefix := exprFuncName(x.X)
		if prefix != "" {
			return prefix + "." + x.Sel.Name
		}
		return x.Sel.Name
	}
	return ""
}

func firstNonEmpty(ss []string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
