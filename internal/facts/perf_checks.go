package facts

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"github.com/death1ord/goose/internal/loader"
)

var amd64Sizes = types.SizesFor("gc", "amd64")

// rwLockTracker records Lock vs RLock usage across the whole project for
// sync.RWMutex fields and variables.
type rwLockTracker struct {
	locked   map[types.Object]rwLockSite
	rlocked  map[types.Object]bool
	declFile map[types.Object]string
}

type rwLockSite struct {
	file     string
	line     int
	col      int
	symbol   string
	exported bool
}

func (b *builder) initPerfTracker() {
	if b.rwTracker == nil {
		b.rwTracker = &rwLockTracker{
			locked:   map[types.Object]rwLockSite{},
			rlocked:  map[types.Object]bool{},
			declFile: map[types.Object]string{},
		}
	}
}

// collectPerfIssues inspects one non-test file for data-structure and
// algorithmic optimization issues using AST + go/types.
func (b *builder) collectPerfIssues(e *loader.FileEntry, ff *FileFacts) {
	if e == nil || e.Syntax == nil || ff == nil || e.Pkg.TypesInfo == nil {
		return
	}
	b.initPerfTracker()
	info := e.Pkg.TypesInfo
	fset := b.ld.Fset

	if e.InTest {
		// Record RLock/TryRLock/RLocker calls from tests so test coverage of
		// read-locking is respected, without flagging Lock-only test helpers.
		b.recordRWMutexCalls(e.Syntax, info, fset, true)
		return
	}

	// Track RWMutex method calls across the file for whole-program analysis.
	b.recordRWMutexCalls(e.Syntax, info, fset, false)

	for _, decl := range e.Syntax.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := ""
		if fn.Name != nil {
			fnName = fn.Name.Name
		}
		b.checkFuncPerfIssues(fn, fnName, ff, info, fset)
	}
}

// finalizePerfIssues emits whole-program performance findings (such as
// sync.RWMutex instances that are never read-locked anywhere in the project).
func (b *builder) finalizePerfIssues() {
	if b.rwTracker == nil {
		return
	}
	for obj, site := range b.rwTracker.locked {
		if b.rwTracker.rlocked[obj] {
			continue
		}
		ff := b.proj.Files[site.file]
		if ff == nil {
			continue
		}
		var extra map[string]string
		if site.exported {
			extra = map[string]string{"exported_lock": "true"}
		}
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "rwmutex-never-rlocked", Rule: "rwmutex-never-rlocked",
			Symbol: site.symbol, Line: site.line, Col: site.col,
			Message: fmt.Sprintf("sync.RWMutex %q is locked exclusively but RLock is never called; use sync.Mutex instead", site.symbol),
			Extra:   extra,
		})
	}
}

func (b *builder) recordRWMutexCalls(file *ast.File, info *types.Info, fset *token.FileSet, readsOnly bool) {
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		method := sel.Sel.Name
		if method != "Lock" && method != "RLock" && method != "TryRLock" && method != "RLocker" {
			return true
		}
		obj, symName, exportedLock := resolveRWMutexTarget(sel, info)
		if obj == nil {
			return true
		}
		// Never flag a sync.RWMutex owned by an external dependency package.
		if obj.Pkg() == nil || !b.isProjectPkgPath(obj.Pkg().Path()) {
			return true
		}
		if method == "RLock" || method == "TryRLock" || method == "RLocker" {
			b.rwTracker.rlocked[obj] = true
			return true
		}
		if readsOnly {
			return true
		}
		if _, exists := b.rwTracker.locked[obj]; !exists {
			pos := fset.Position(obj.Pos())
			if pos.Filename == "" {
				return true
			}
			b.rwTracker.locked[obj] = rwLockSite{
				file:     pos.Filename,
				line:     pos.Line,
				col:      pos.Column - 1,
				symbol:   symName,
				exported: exportedLock,
			}
		}
		return true
	})
}

// resolveRWMutexTarget returns the types.Object, display symbol, and whether
// external packages can acquire RLock on the mutex (exported package-level var,
// exported field on an exported struct, or embedded sync.RWMutex on an exported
// struct).
func resolveRWMutexTarget(sel *ast.SelectorExpr, info *types.Info) (types.Object, string, bool) {
	recvType := info.TypeOf(sel.X)
	if isSyncRWMutexType(recvType) {
		if obj := selectorTargetObj(sel.X, info); obj != nil {
			exported := obj.Exported()
			if v, ok := obj.(*types.Var); ok && v.IsField() {
				// Exported field is externally lockable only if its parent struct is exported.
				if sx, ok := sel.X.(*ast.SelectorExpr); ok {
					parentType := derefType(info.TypeOf(sx.X))
					if named, ok := types.Unalias(parentType).(*types.Named); ok && named.Obj() != nil {
						exported = exported && named.Obj().Exported()
					}
				}
			}
			return obj, obj.Name(), exported
		}
		return nil, "", false
	}
	selection := info.Selections[sel]
	if selection == nil || selection.Kind() != types.MethodVal {
		return nil, "", false
	}
	fn, ok := selection.Obj().(*types.Func)
	if !ok {
		return nil, "", false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || !isSyncRWMutexType(sig.Recv().Type()) {
		return nil, "", false
	}
	idx := selection.Index()
	if len(idx) < 2 {
		return nil, "", false
	}
	// Walk embedded field indices (all except the final method index) to find the embedded RWMutex field.
	curType := derefType(recvType)
	ownerName := ""
	ownerExported := false
	if named, ok := types.Unalias(curType).(*types.Named); ok && named.Obj() != nil {
		ownerName = named.Obj().Name()
		ownerExported = named.Obj().Exported()
	}
	var field *types.Var
	for _, fi := range idx[:len(idx)-1] {
		st, ok := types.Unalias(curType).Underlying().(*types.Struct)
		if !ok || fi < 0 || fi >= st.NumFields() {
			return nil, "", false
		}
		field = st.Field(fi)
		curType = derefType(field.Type())
	}
	if field == nil || !isSyncRWMutexType(field.Type()) {
		return nil, "", false
	}
	sym := field.Name()
	if ownerName != "" {
		sym = ownerName + "." + sym
	}
	return field, sym, ownerExported
}

func isSyncRWMutexType(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "RWMutex"
}

func selectorTargetObj(expr ast.Expr, info *types.Info) types.Object {
	switch x := expr.(type) {
	case *ast.Ident:
		return info.Uses[x]
	case *ast.SelectorExpr:
		return info.Uses[x.Sel]
	case *ast.ParenExpr:
		return selectorTargetObj(x.X, info)
	}
	return nil
}

func (b *builder) checkFuncPerfIssues(fn *ast.FuncDecl, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	checkLoopPerfIssues(fn, fnName, ff, info, fset)
	checkSortForExtremum(fn.Body, fnName, ff, info, fset)
	checkUnpreallocatedCollections(fn.Body, fnName, ff, info, fset)
	checkBadSyncPool(fn.Body, fnName, ff, info, fset)
	checkLockHeldAcrossIO(fn.Body, fnName, ff, info, fset)
	checkReflectEqualComparable(fn.Body, fnName, ff, info, fset)
	checkExponentialRecursion(fn, fnName, ff, info, fset)
	checkJSONRoundtripClone(fn.Body, fnName, ff, info, fset)
	checkMapBoolSet(fn.Body, fnName, ff, info, fset)
}

// ---------------------------------------------------------------------------
// Loop-scoped optimization checks.
// ---------------------------------------------------------------------------

type loopCtx struct {
	depth        int
	outerDecls   map[types.Object]bool
	loopDecls    map[types.Object]bool
	loopIterVars map[types.Object]bool
	fnHasSem     bool
}

func checkLoopPerfIssues(fn *ast.FuncDecl, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	outerDecls := collectDeclaredObjs(fn.Type, nil, info)
	fnHasSem := funcHasConcurrencyBound(fn.Body, info)
	walkStmtsForLoopPerf(fn.Body.List, &loopCtx{
		depth:        0,
		outerDecls:   outerDecls,
		loopDecls:    map[types.Object]bool{},
		loopIterVars: map[types.Object]bool{},
		fnHasSem:     fnHasSem,
	}, fnName, ff, info, fset)
}

func collectDeclaredObjs(fnType *ast.FuncType, stmts []ast.Stmt, info *types.Info) map[types.Object]bool {
	out := map[types.Object]bool{}
	if fnType != nil && fnType.Params != nil {
		for _, fl := range fnType.Params.List {
			for _, name := range fl.Names {
				if obj := info.Defs[name]; obj != nil {
					out[obj] = true
				}
			}
		}
	}
	for _, st := range stmts {
		collectDeclStmtObjs(st, out, info)
	}
	return out
}

func collectDeclStmtObjs(st ast.Stmt, out map[types.Object]bool, info *types.Info) {
	switch s := st.(type) {
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, sp := range gd.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok {
					for _, n := range vs.Names {
						if obj := info.Defs[n]; obj != nil {
							out[obj] = true
						}
					}
				}
			}
		}
	case *ast.AssignStmt:
		if s.Tok == token.DEFINE {
			for _, lhs := range s.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					if obj := info.Defs[id]; obj != nil {
						out[obj] = true
					}
				}
			}
		}
	}
}

func funcHasConcurrencyBound(body *ast.BlockStmt, info *types.Info) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.SendStmt:
			found = true
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "SetLimit", "Acquire", "TryAcquire", "WithMaxGoroutines", "WaitN", "Allow", "Take", "Submit":
					found = true
				case "Wait":
					// Exempt rate limiters / semaphores (`limiter.Wait(ctx)`), not bare `wg.Wait()`.
					if recvT := info.TypeOf(sel.X); recvT != nil {
						if named, ok := namedOf(recvT); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
							if named.Obj().Pkg().Path() != "sync" {
								found = true
							}
						}
					}
				}
			}
		}
		return !found
	})
	return found
}

func walkStmtsForLoopPerf(stmts []ast.Stmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	for _, st := range stmts {
		if lc.depth == 0 {
			collectDeclStmtObjs(st, lc.outerDecls, info)
		} else {
			collectDeclStmtObjs(st, lc.loopDecls, info)
		}
		switch s := st.(type) {
		case *ast.ForStmt:
			if lc.depth > 0 {
				if s.Init != nil {
					inspectStmtInLoop(s.Init, lc, fnName, ff, info, fset)
				}
				checkNestedForLinearScan(s, lc, fnName, ff, info, fset)
			}
			enterLoopNode(s, s.Body, nil, forInitIterExprs(s.Init), lc, fnName, ff, info, fset)
		case *ast.RangeStmt:
			checkRangeValCopy(s, fnName, ff, info, fset)
			if lc.depth > 0 {
				checkNestedLinearScan(s, lc, fnName, ff, info, fset)
			}
			enterLoopNode(s, s.Body, s.X, []ast.Expr{s.Key, s.Value}, lc, fnName, ff, info, fset)
		case *ast.IfStmt:
			walkIfForLoopPerf(s, lc, fnName, ff, info, fset)
		case *ast.SwitchStmt:
			walkSwitchForLoopPerf(s, lc, fnName, ff, info, fset)
		case *ast.TypeSwitchStmt:
			walkTypeSwitchForLoopPerf(s, lc, fnName, ff, info, fset)
		case *ast.SelectStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CommClause); ok {
						walkStmtsForLoopPerf(cl.Body, lc, fnName, ff, info, fset)
					}
				}
			}
		case *ast.BlockStmt:
			walkStmtsForLoopPerf(s.List, lc, fnName, ff, info, fset)
		default:
			if lc.depth > 0 {
				inspectStmtInLoop(st, lc, fnName, ff, info, fset)
			}
		}
	}
}

func walkIfForLoopPerf(s *ast.IfStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if lc.depth > 0 {
		if s.Init != nil {
			collectDeclStmtObjs(s.Init, lc.loopDecls, info)
			inspectStmtInLoop(s.Init, lc, fnName, ff, info, fset)
		}
		inspectExprsInLoop(s.Cond, lc, fnName, ff, info, fset)
	}
	walkStmtsForLoopPerf(s.Body.List, lc, fnName, ff, info, fset)
	if s.Else != nil {
		walkElseForLoopPerf(s.Else, lc, fnName, ff, info, fset)
	}
}

func walkSwitchForLoopPerf(s *ast.SwitchStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if lc.depth > 0 {
		if s.Init != nil {
			collectDeclStmtObjs(s.Init, lc.loopDecls, info)
			inspectStmtInLoop(s.Init, lc, fnName, ff, info, fset)
		}
		inspectExprsInLoop(s.Tag, lc, fnName, ff, info, fset)
	}
	if s.Body == nil {
		return
	}
	for _, cc := range s.Body.List {
		cl, ok := cc.(*ast.CaseClause)
		if !ok {
			continue
		}
		if lc.depth > 0 {
			for _, expr := range cl.List {
				inspectExprsInLoop(expr, lc, fnName, ff, info, fset)
			}
		}
		walkStmtsForLoopPerf(cl.Body, lc, fnName, ff, info, fset)
	}
}

func walkTypeSwitchForLoopPerf(s *ast.TypeSwitchStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if lc.depth > 0 {
		if s.Init != nil {
			collectDeclStmtObjs(s.Init, lc.loopDecls, info)
			inspectStmtInLoop(s.Init, lc, fnName, ff, info, fset)
		}
		if s.Assign != nil {
			inspectStmtInLoop(s.Assign, lc, fnName, ff, info, fset)
		}
	}
	if s.Body == nil {
		return
	}
	for _, cc := range s.Body.List {
		if cl, ok := cc.(*ast.CaseClause); ok {
			walkStmtsForLoopPerf(cl.Body, lc, fnName, ff, info, fset)
		}
	}
}

func forInitIterExprs(init ast.Stmt) []ast.Expr {
	as, ok := init.(*ast.AssignStmt)
	if !ok {
		return nil
	}
	return as.Lhs
}

func walkElseForLoopPerf(el ast.Stmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	switch e := el.(type) {
	case *ast.BlockStmt:
		walkStmtsForLoopPerf(e.List, lc, fnName, ff, info, fset)
	case *ast.IfStmt:
		walkStmtsForLoopPerf([]ast.Stmt{e}, lc, fnName, ff, info, fset)
	}
}

func enterLoopNode(loopStmt ast.Stmt, body *ast.BlockStmt, rangeExpr ast.Expr, iterExprs []ast.Expr, parent *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if body == nil {
		return
	}
	// Check for slice queue front-shift / backing-array leak across this loop.
	checkSliceQueueShift(body, fnName, ff, info, fset)
	// Check for unbounded goroutine spawn inside a range loop over dynamic collection.
	if rangeExpr != nil && !parent.fnHasSem && isDynamicRangeType(info.TypeOf(rangeExpr)) {
		checkUnboundedGoroutine(body, fnName, ff, fset)
	}

	child := &loopCtx{
		depth:        parent.depth + 1,
		outerDecls:   cloneObjSet(parent.outerDecls),
		loopDecls:    cloneObjSet(parent.loopDecls),
		loopIterVars: cloneObjSet(parent.loopIterVars),
		fnHasSem:     parent.fnHasSem,
	}
	for k := range parent.loopDecls {
		child.outerDecls[k] = true
	}
	for _, ie := range iterExprs {
		if id, ok := ie.(*ast.Ident); ok && id != nil {
			if obj := info.Defs[id]; obj != nil {
				child.loopIterVars[obj] = true
				child.loopDecls[obj] = true
			} else if obj := info.Uses[id]; obj != nil {
				child.loopIterVars[obj] = true
			}
		}
	}
	if fs, ok := loopStmt.(*ast.ForStmt); ok {
		if fs.Cond != nil {
			inspectExprsInLoop(fs.Cond, child, fnName, ff, info, fset)
		}
		if fs.Post != nil {
			inspectStmtInLoop(fs.Post, child, fnName, ff, info, fset)
		}
	}
	walkStmtsForLoopPerf(body.List, child, fnName, ff, info, fset)
}

func isDynamicRangeType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Slice, *types.Map, *types.Chan:
		return true
	}
	return false
}

func inspectStmtInLoop(st ast.Stmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if as, ok := st.(*ast.AssignStmt); ok {
		checkStringConcatInLoop(as, lc, fnName, ff, info, fset)
		checkSlicePrependInLoop(as, fnName, ff, fset)
	}
	ast.Inspect(st, func(n ast.Node) bool {
		if _, isFuncLit := n.(*ast.FuncLit); isFuncLit {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			checkLoopCallPerf(call, lc, fnName, ff, info, fset)
		}
		return true
	})
}

func inspectExprsInLoop(expr ast.Expr, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			checkLoopCallPerf(call, lc, fnName, ff, info, fset)
		}
		return true
	})
}

func checkStringConcatInLoop(as *ast.AssignStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return
	}
	lhsID, ok := as.Lhs[0].(*ast.Ident)
	if !ok {
		return
	}
	obj := info.Uses[lhsID]
	if obj == nil || lc.loopDecls[obj] {
		return
	}
	if !isStringType(obj.Type()) {
		return
	}
	isConcat := as.Tok == token.ADD_ASSIGN
	if !isConcat && as.Tok == token.ASSIGN {
		if bin, ok := as.Rhs[0].(*ast.BinaryExpr); ok && bin.Op == token.ADD {
			if id, ok := bin.X.(*ast.Ident); ok && info.Uses[id] == obj {
				isConcat = true
			} else if id, ok := bin.Y.(*ast.Ident); ok && info.Uses[id] == obj {
				isConcat = true
			}
		}
	}
	if isConcat {
		pos := fset.Position(as.Pos())
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "string-concat-in-loop", Rule: "string-concat-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("String concatenation on %q inside loop causes O(N^2) allocations; use strings.Builder", lhsID.Name),
		})
	}
}

func isStringType(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Kind() == types.String
}

func checkSlicePrependInLoop(as *ast.AssignStmt, fnName string, ff *FileFacts, fset *token.FileSet) {
	if len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return
	}
	lhsName := targetExprName(as.Lhs[0])
	if lhsName == "" {
		return
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok || !call.Ellipsis.IsValid() || len(call.Args) != 2 {
		return
	}
	fnID, ok := call.Fun.(*ast.Ident)
	if !ok || fnID.Name != "append" {
		return
	}
	if _, isComp := call.Args[0].(*ast.CompositeLit); !isComp {
		return
	}
	if targetExprName(call.Args[1]) == lhsName {
		pos := fset.Position(call.Pos())
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "slice-prepend-in-loop", Rule: "slice-prepend-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("Prepending to slice %q inside loop causes O(N^2) copies; append and reverse after the loop", lhsName),
		})
	}
}

func targetExprName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		base := targetExprName(e.X)
		if base == "" {
			return ""
		}
		return base + "." + e.Sel.Name
	}
	return ""
}

func checkSliceQueueShift(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	popped := map[types.Object]token.Pos{}
	appended := map[types.Object]bool{}
	zeroed := map[types.Object]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			checkQueueShiftCall(call, zeroed, fnName, ff, info, fset)
			return true
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		// Record explicit slot zeroing (`q[0] = nil` / `q[0] = zero`) before reslicing.
		if idx, ok := as.Lhs[0].(*ast.IndexExpr); ok && isIntLit(idx.Index, "0") {
			if id, ok := idx.X.(*ast.Ident); ok {
				if obj := info.Uses[id]; obj != nil {
					zeroed[obj] = true
				}
			}
			return true
		}
		lhsID, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		obj := info.Uses[lhsID]
		if obj == nil {
			return true
		}
		if _, isSlice := types.Unalias(obj.Type()).Underlying().(*types.Slice); !isSlice {
			return true
		}
		switch rhs := as.Rhs[0].(type) {
		case *ast.SliceExpr:
			if id, ok := rhs.X.(*ast.Ident); ok && info.Uses[id] == obj && isIntLit(rhs.Low, "1") && rhs.High == nil {
				popped[obj] = as.Pos()
			}
		case *ast.CallExpr:
			if id, ok := rhs.Fun.(*ast.Ident); ok && id.Name == "append" && len(rhs.Args) == 2 {
				if isZeroSliceOf(rhs.Args[0], obj, info) && isOneSliceOf(rhs.Args[1], obj, info) {
					pos := fset.Position(as.Pos())
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "slice-queue-shift", Rule: "slice-queue-shift",
						Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("Shifting slice %q front via append(q[:0], q[1:]...) inside loop is O(N^2); use a ring buffer or head index", lhsID.Name),
					})
					return true
				}
				if id0, ok := rhs.Args[0].(*ast.Ident); ok && info.Uses[id0] == obj {
					appended[obj] = true
				}
			}
			pkgPath, name := resolveCalleePkgAndName(rhs, info)
			if pkgPath == "slices" && name == "Delete" && len(rhs.Args) >= 3 && isIntLit(rhs.Args[1], "0") && isIntLit(rhs.Args[2], "1") {
				pos := fset.Position(rhs.Pos())
				ff.GoIssues = append(ff.GoIssues, GoIssue{
					Kind: "slice-queue-shift", Rule: "slice-queue-shift",
					Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
					Message: fmt.Sprintf("Deleting front element of slice %q via slices.Delete inside loop is O(N^2); use a ring buffer or head cursor", lhsID.Name),
				})
			}
		}
		return true
	})
	for obj, p := range popped {
		pos := fset.Position(p)
		if appended[obj] {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "slice-queue-shift", Rule: "slice-queue-shift",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Reslicing %q = %s[1:] in a loop that also appends leaks the backing array indefinitely; use a ring buffer", obj.Name(), obj.Name()),
			})
			continue
		}
		if !zeroed[obj] && sliceElemHasHeapRef(obj.Type(), nil) {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "slice-queue-shift", Rule: "slice-queue-shift",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Reslicing pointer/reference slice %q = %s[1:] without zeroing %s[0] retains evicted objects in the backing array; zero %s[0] first or use a ring buffer", obj.Name(), obj.Name(), obj.Name(), obj.Name()),
			})
		}
	}
}

func checkQueueShiftCall(call *ast.CallExpr, zeroed map[types.Object]bool, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return
	}
	if id.Name == "copy" && len(call.Args) == 2 {
		dstID, ok := call.Args[0].(*ast.Ident)
		if !ok {
			return
		}
		obj := info.Uses[dstID]
		if obj != nil && isOneSliceOf(call.Args[1], obj, info) {
			pos := fset.Position(call.Pos())
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "slice-queue-shift", Rule: "slice-queue-shift",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Shifting slice %q front via copy(%s, %s[1:]) inside loop is O(N^2); use a ring buffer or head index", dstID.Name, dstID.Name, dstID.Name),
			})
		}
		return
	}
	if id.Name == "clear" && len(call.Args) == 1 {
		if se, ok := call.Args[0].(*ast.SliceExpr); ok {
			if baseID, ok := se.X.(*ast.Ident); ok {
				if obj := info.Uses[baseID]; obj != nil {
					zeroed[obj] = true
				}
			}
		}
	}
}

func sliceElemHasHeapRef(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	sl, ok := types.Unalias(t).Underlying().(*types.Slice)
	if !ok {
		return false
	}
	return typeHasHeapRef(sl.Elem(), seen)
}

func typeHasHeapRef(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if seen[t] {
		return false
	}
	switch u := t.(type) {
	case *types.Pointer, *types.Interface, *types.Map, *types.Chan, *types.Signature:
		return true
	case *types.Named:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		return typeHasHeapRef(u.Underlying(), seen)
	case *types.Array:
		return typeHasHeapRef(u.Elem(), seen)
	case *types.Struct:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		for i := 0; i < u.NumFields(); i++ {
			if typeHasHeapRef(u.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

func isZeroSliceOf(e ast.Expr, obj types.Object, info *types.Info) bool {
	se, ok := e.(*ast.SliceExpr)
	if !ok {
		return false
	}
	id, ok := se.X.(*ast.Ident)
	return ok && info.Uses[id] == obj && se.Low == nil && isIntLit(se.High, "0")
}

func isOneSliceOf(e ast.Expr, obj types.Object, info *types.Info) bool {
	se, ok := e.(*ast.SliceExpr)
	if !ok {
		return false
	}
	id, ok := se.X.(*ast.Ident)
	return ok && info.Uses[id] == obj && isIntLit(se.Low, "1") && se.High == nil
}

func isIntLit(e ast.Expr, val string) bool {
	bl, ok := e.(*ast.BasicLit)
	return ok && bl.Kind == token.INT && bl.Value == val
}

func checkLoopCallPerf(call *ast.CallExpr, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	pkgPath, name := resolveCalleePkgAndName(call, info)
	if pkgPath == "" {
		return
	}
	pos := fset.Position(call.Pos())
	switch pkgPath {
	case "slices":
		checkLoopSlicesCall(call, name, lc, fnName, pos, ff, info)
	case "sort":
		checkLoopSortCall(call, name, lc, fnName, pos, ff, info)
	case "regexp", "text/template", "html/template":
		checkLoopCompileCall(call, pkgPath, name, fnName, pos, ff, info)
	case "strings", "bytes":
		checkLoopBytesStringConv(call, pkgPath, name, fnName, pos, ff, info)
	}
}

func checkLoopSlicesCall(call *ast.CallExpr, name string, lc *loopCtx, fnName string, pos token.Position, ff *FileFacts, info *types.Info) {
	switch name {
	case "Contains", "ContainsFunc", "Index", "IndexFunc":
		if len(call.Args) >= 2 {
			if argID, ok := call.Args[0].(*ast.Ident); ok {
				if obj := info.Uses[argID]; obj != nil && !lc.loopDecls[obj] {
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "linear-search-in-loop", Rule: "linear-search-in-loop",
						Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
						Message: fmt.Sprintf("slices.%s(%s, ...) inside loop is O(N*M); pre-index %q into a map outside the loop", name, argID.Name, argID.Name),
					})
				}
			}
		}
	case "Insert":
		if len(call.Args) >= 3 && isIntLit(call.Args[1], "0") {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "slice-prepend-in-loop", Rule: "slice-prepend-in-loop",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: "slices.Insert at index 0 inside loop causes O(N^2) shifts; append and reverse after the loop",
			})
		}
	case "Sort", "SortFunc", "SortStableFunc":
		checkLoopOuterSliceSort(call, lc, fnName, pos, ff, info)
	}
}

func checkLoopSortCall(call *ast.CallExpr, name string, lc *loopCtx, fnName string, pos token.Position, ff *FileFacts, info *types.Info) {
	switch name {
	case "Slice", "SliceStable", "Strings", "Ints", "Float64s", "Sort":
		checkLoopOuterSliceSort(call, lc, fnName, pos, ff, info)
	}
}

func checkLoopOuterSliceSort(call *ast.CallExpr, lc *loopCtx, fnName string, pos token.Position, ff *FileFacts, info *types.Info) {
	if len(call.Args) < 1 {
		return
	}
	name := targetExprName(call.Args[0])
	if name == "" {
		return
	}
	rootObj := rootIdentObj(call.Args[0], info)
	if rootObj == nil || lc.loopDecls[rootObj] {
		return
	}
	ff.GoIssues = append(ff.GoIssues, GoIssue{
		Kind: "sort-in-loop", Rule: "sort-in-loop",
		Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
		Message: fmt.Sprintf("Sorting outer slice %q inside loop is O(N^2 log N); sort once after the loop or use container/heap", name),
	})
}

func checkLoopCompileCall(call *ast.CallExpr, pkgPath, name, fnName string, pos token.Position, ff *FileFacts, info *types.Info) {
	isRegexpCompile := pkgPath == "regexp" && isPackageLevelFunc(call, info) &&
		(name == "Compile" || name == "MustCompile" || name == "CompilePOSIX" || name == "MustCompilePOSIX" ||
			name == "MatchString" || name == "Match" || name == "MatchReader")
	isTemplateParse := (pkgPath == "text/template" || pkgPath == "html/template") && name == "Parse"
	if !isRegexpCompile && !isTemplateParse {
		return
	}
	ff.GoIssues = append(ff.GoIssues, GoIssue{
		Kind: "compile-in-loop", Rule: "compile-in-loop",
		Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
		Message: fmt.Sprintf("%s.%s called inside loop recompiles on every iteration; hoist outside the loop", pkgPath, name),
	})
}

func checkLoopBytesStringConv(call *ast.CallExpr, pkgPath, name, fnName string, pos token.Position, ff *FileFacts, info *types.Info) {
	if !hasBytesMirror(name) || len(call.Args) < 1 {
		return
	}
	if pkgPath == "strings" && isBytesToStringConv(call.Args[0], info) {
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "bytes-string-conv-in-loop", Rule: "bytes-string-conv-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("strings.%s(string(b), ...) inside loop allocates per iteration; use bytes.%s directly", name, name),
		})
		return
	}
	if pkgPath == "bytes" && isStringToBytesConv(call.Args[0], info) {
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "bytes-string-conv-in-loop", Rule: "bytes-string-conv-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("bytes.%s([]byte(s), ...) inside loop allocates per iteration; use strings.%s directly", name, name),
		})
	}
}

func isPackageLevelFunc(call *ast.CallExpr, info *types.Info) bool {
	if call == nil || info == nil {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	return ok && sig.Recv() == nil
}

func hasBytesMirror(name string) bool {
	switch name {
	case "Contains", "HasPrefix", "HasSuffix", "Index", "LastIndex", "EqualFold", "Split", "TrimSpace", "TrimPrefix", "TrimSuffix", "Count", "Fields":
		return true
	}
	return false
}

func isBytesToStringConv(e ast.Expr, info *types.Info) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "string" {
		return false
	}
	return isByteSliceType(info.TypeOf(call.Args[0]))
}

func isStringToBytesConv(e ast.Expr, info *types.Info) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	return isByteSliceType(info.TypeOf(call)) && isStringType(info.TypeOf(call.Args[0]))
}

func isByteSliceType(t types.Type) bool {
	if t == nil {
		return false
	}
	sl, ok := types.Unalias(t).Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := types.Unalias(sl.Elem()).Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func checkNestedLinearScan(inner *ast.RangeStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	sliceID, ok := inner.X.(*ast.Ident)
	if !ok {
		return
	}
	sliceObj := info.Uses[sliceID]
	if sliceObj == nil || lc.loopDecls[sliceObj] {
		return
	}
	if _, isSlice := types.Unalias(sliceObj.Type()).Underlying().(*types.Slice); !isSlice {
		return
	}
	var innerValObj types.Object
	if id, ok := inner.Value.(*ast.Ident); ok && id != nil && id.Name != "_" {
		innerValObj = info.Defs[id]
	}
	if innerValObj == nil || inner.Body == nil {
		return
	}
	// Look for `if innerVal == outerIterVar` (or `==` comparing innerVal against an outer loop variable).
	foundMatch := false
	ast.Inspect(inner.Body, func(n ast.Node) bool {
		if foundMatch {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		bin, ok := ifStmt.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.EQL {
			return true
		}
		xObj := rootIdentObj(bin.X, info)
		yObj := rootIdentObj(bin.Y, info)
		if (xObj == innerValObj && exprUsesOuterIterVar(bin.Y, lc.loopIterVars, info)) ||
			(yObj == innerValObj && exprUsesOuterIterVar(bin.X, lc.loopIterVars, info)) {
			foundMatch = true
		}
		return !foundMatch
	})
	if foundMatch {
		pos := fset.Position(inner.Pos())
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "linear-search-in-loop", Rule: "linear-search-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("Nested linear scan over slice %q inside loop is O(N*M); pre-index %q into a map outside the outer loop", sliceID.Name, sliceID.Name),
		})
	}
}

func checkNestedForLinearScan(inner *ast.ForStmt, lc *loopCtx, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if inner == nil || inner.Body == nil || inner.Cond == nil {
		return
	}
	idxObj, sliceID, sliceObj := extractIndexedSliceLoop(inner, info)
	if idxObj == nil || sliceObj == nil || lc.loopDecls[sliceObj] {
		return
	}
	foundMatch := false
	ast.Inspect(inner.Body, func(n ast.Node) bool {
		if foundMatch {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		bin, ok := ifStmt.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.EQL {
			return true
		}
		xInner := exprIndexesSliceWith(bin.X, sliceObj, idxObj, info)
		yInner := exprIndexesSliceWith(bin.Y, sliceObj, idxObj, info)
		xOuter := exprUsesOuterIterVar(bin.X, lc.loopIterVars, info)
		yOuter := exprUsesOuterIterVar(bin.Y, lc.loopIterVars, info)
		if (xInner && yOuter) || (yInner && xOuter) {
			foundMatch = true
		}
		return !foundMatch
	})
	if foundMatch {
		pos := fset.Position(inner.Pos())
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "linear-search-in-loop", Rule: "linear-search-in-loop",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("Nested linear scan over slice %q inside loop is O(N*M); pre-index %q into a map outside the outer loop", sliceID.Name, sliceID.Name),
		})
	}
}

// extractIndexedSliceLoop recognizes `for j := 0; j < len(b); j++` over a slice `b`.
func extractIndexedSliceLoop(fs *ast.ForStmt, info *types.Info) (types.Object, *ast.Ident, types.Object) {
	bin, ok := fs.Cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LSS {
		return nil, nil, nil
	}
	idxID, ok := bin.X.(*ast.Ident)
	if !ok {
		return nil, nil, nil
	}
	idxObj := info.Uses[idxID]
	if idxObj == nil {
		return nil, nil, nil
	}
	call, ok := bin.Y.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, nil, nil
	}
	lenID, ok := call.Fun.(*ast.Ident)
	if !ok || lenID.Name != "len" {
		return nil, nil, nil
	}
	sliceID, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return nil, nil, nil
	}
	sliceObj := info.Uses[sliceID]
	if sliceObj == nil {
		return nil, nil, nil
	}
	if _, isSlice := types.Unalias(sliceObj.Type()).Underlying().(*types.Slice); !isSlice {
		return nil, nil, nil
	}
	return idxObj, sliceID, sliceObj
}

func exprIndexesSliceWith(expr ast.Expr, sliceObj, idxObj types.Object, info *types.Info) bool {
	matched := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if matched {
			return false
		}
		ix, ok := n.(*ast.IndexExpr)
		if !ok {
			return true
		}
		sID, ok1 := ix.X.(*ast.Ident)
		iID, ok2 := ix.Index.(*ast.Ident)
		if ok1 && ok2 && info.Uses[sID] == sliceObj && info.Uses[iID] == idxObj {
			matched = true
		}
		return !matched
	})
	return matched
}

func exprUsesOuterIterVar(expr ast.Expr, outerIters map[types.Object]bool, info *types.Info) bool {
	matched := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if matched {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if obj := info.Uses[id]; obj != nil && outerIters[obj] {
				matched = true
			}
		}
		return !matched
	})
	return matched
}

func checkRangeValCopy(rs *ast.RangeStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if rs.Value == nil || amd64Sizes == nil {
		return
	}
	id, ok := rs.Value.(*ast.Ident)
	if !ok || id.Name == "_" {
		return
	}
	t := info.TypeOf(rs.X)
	if t == nil {
		return
	}
	var elem types.Type
	isMap := false
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Slice:
		elem = u.Elem()
	case *types.Array:
		elem = u.Elem()
	case *types.Map:
		elem = u.Elem()
		isMap = true
	default:
		return
	}
	if !hasConcreteSize(elem, nil) {
		return
	}
	sz := amd64Sizes.Sizeof(elem)
	if sz >= 128 {
		pos := fset.Position(id.Pos())
		msg := fmt.Sprintf("Range value %q copies %d-byte element on every iteration; iterate by index instead", id.Name, sz)
		if isMap {
			msg = fmt.Sprintf("Range value %q copies %d-byte map value on every iteration; store pointers (*T) in the map if iterated on hot paths", id.Name, sz)
		}
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "range-val-copy", Rule: "range-val-copy",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: msg,
			Extra:   map[string]string{"bytes": fmt.Sprint(sz)},
		})
	}
}

func checkUnboundedGoroutine(body *ast.BlockStmt, fnName string, ff *FileFacts, fset *token.FileSet) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		if gs, ok := n.(*ast.GoStmt); ok {
			pos := fset.Position(gs.Go)
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "unbounded-goroutine-loop", Rule: "unbounded-goroutine-loop",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: "Spawning unbounded goroutines inside range loop without semaphore or worker limit can exhaust memory/FDs",
			})
			return false
		}
		return true
	})
}

// ---------------------------------------------------------------------------
// Function-level data-structure & micro-optimization checks.
// ---------------------------------------------------------------------------

func checkSortForExtremum(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	type sortRec struct {
		pos  token.Pos
		end  token.Pos
		name string
	}
	sortedObjs := map[types.Object]sortRec{}
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 1 {
			return true
		}
		pkgPath, name := resolveCalleePkgAndName(call, info)
		if (pkgPath == "slices" && (name == "Sort" || name == "SortFunc")) ||
			(pkgPath == "sort" && (name == "Ints" || name == "Strings" || name == "Float64s" || name == "Slice")) {
			if id, ok := call.Args[0].(*ast.Ident); ok {
				if obj := info.Uses[id]; obj != nil {
					sortedObjs[obj] = sortRec{pos: call.Pos(), end: call.End(), name: id.Name}
				}
			}
		}
		return true
	})
	if len(sortedObjs) == 0 {
		return
	}
	for obj, rec := range sortedObjs {
		sawExtremum := false
		sawOtherUse := false
		ast.Inspect(body, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			if n.End() <= rec.end {
				return false
			}
			if n.Pos() < rec.end {
				return true
			}
			switch x := n.(type) {
			case *ast.IndexExpr:
				if id, ok := x.X.(*ast.Ident); ok && info.Uses[id] == obj {
					if isExtremumIndex(x.Index, obj, info) {
						sawExtremum = true
					} else {
						sawOtherUse = true
					}
					return false
				}
			case *ast.CallExpr:
				// Ignore len(obj) calls used in len(obj)-1.
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "len" && len(x.Args) == 1 {
					if a0, ok := x.Args[0].(*ast.Ident); ok && info.Uses[a0] == obj {
						return false
					}
				}
			case *ast.Ident:
				if info.Uses[x] == obj {
					sawOtherUse = true
				}
			}
			return true
		})
		if sawExtremum && !sawOtherUse {
			pos := fset.Position(rec.pos)
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "sort-for-extremum", Rule: "sort-for-extremum",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Sorting %q (O(N log N)) only to read min/max element; use slices.Min/slices.Max or a linear scan (O(N))", rec.name),
			})
		}
	}
}

func isExtremumIndex(idx ast.Expr, obj types.Object, info *types.Info) bool {
	if isIntLit(idx, "0") {
		return true
	}
	bin, ok := idx.(*ast.BinaryExpr)
	if !ok || bin.Op != token.SUB || !isIntLit(bin.Y, "1") {
		return false
	}
	call, ok := bin.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	fnID, ok := call.Fun.(*ast.Ident)
	if !ok || fnID.Name != "len" {
		return false
	}
	argID, ok := call.Args[0].(*ast.Ident)
	return ok && info.Uses[argID] == obj
}

func checkUnpreallocatedCollections(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	unprealloc := map[types.Object]string{} // obj -> "slice" | "map"
	for _, st := range body.List {
		recordUnpreallocDecl(st, unprealloc, info)
		rs, ok := st.(*ast.RangeStmt)
		if !ok || rs.Body == nil || !isKnownLenRangeType(info.TypeOf(rs.X)) {
			continue
		}
		for _, bst := range rs.Body.List {
			if isControlFlowGuard(bst) {
				break
			}
			as, ok := bst.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
				continue
			}
			if lhsID, ok := as.Lhs[0].(*ast.Ident); ok {
				if obj := info.Uses[lhsID]; obj != nil && unprealloc[obj] == "slice" {
					if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
						if fnID, ok := call.Fun.(*ast.Ident); ok && fnID.Name == "append" && len(call.Args) >= 2 {
							if a0, ok := call.Args[0].(*ast.Ident); ok && info.Uses[a0] == obj {
								pos := fset.Position(obj.Pos())
								ff.GoIssues = append(ff.GoIssues, GoIssue{
									Kind: "unpreallocated-collection", Rule: "unpreallocated-collection",
									Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
									Message: fmt.Sprintf("Slice %q is appended unconditionally over known-size range; preallocate with make([]T, 0, len(...))", obj.Name()),
								})
								delete(unprealloc, obj)
							}
						}
					}
				}
			}
			if idx, ok := as.Lhs[0].(*ast.IndexExpr); ok {
				if mapID, ok := idx.X.(*ast.Ident); ok {
					if obj := info.Uses[mapID]; obj != nil && unprealloc[obj] == "map" {
						pos := fset.Position(obj.Pos())
						ff.GoIssues = append(ff.GoIssues, GoIssue{
							Kind: "unpreallocated-collection", Rule: "unpreallocated-collection",
							Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
							Message: fmt.Sprintf("Map %q is populated unconditionally over known-size range; preallocate with make(map[K]V, len(...))", obj.Name()),
						})
						delete(unprealloc, obj)
					}
				}
			}
		}
	}
}

func recordUnpreallocDecl(st ast.Stmt, out map[types.Object]string, info *types.Info) {
	switch s := st.(type) {
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			return
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok || len(vs.Values) != 0 {
				continue
			}
			for _, n := range vs.Names {
				if obj := info.Defs[n]; obj != nil {
					if _, isSlice := types.Unalias(obj.Type()).Underlying().(*types.Slice); isSlice {
						out[obj] = "slice"
					}
				}
			}
		}
	case *ast.AssignStmt:
		if s.Tok != token.DEFINE || len(s.Lhs) != 1 || len(s.Rhs) != 1 {
			return
		}
		id, ok := s.Lhs[0].(*ast.Ident)
		if !ok {
			return
		}
		obj := info.Defs[id]
		if obj == nil {
			return
		}
		switch rhs := s.Rhs[0].(type) {
		case *ast.CompositeLit:
			if len(rhs.Elts) == 0 {
				switch types.Unalias(obj.Type()).Underlying().(type) {
				case *types.Slice:
					out[obj] = "slice"
				case *types.Map:
					out[obj] = "map"
				}
			}
		case *ast.CallExpr:
			if fnID, ok := rhs.Fun.(*ast.Ident); ok && fnID.Name == "make" {
				if _, isMap := types.Unalias(obj.Type()).Underlying().(*types.Map); isMap && len(rhs.Args) == 1 {
					out[obj] = "map"
				}
				if _, isSlice := types.Unalias(obj.Type()).Underlying().(*types.Slice); isSlice && len(rhs.Args) == 2 && isIntLit(rhs.Args[1], "0") {
					out[obj] = "slice"
				}
			}
		}
	}
}

func isKnownLenRangeType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Slice, *types.Array, *types.Map:
		return true
	}
	return false
}

func isControlFlowGuard(st ast.Stmt) bool {
	switch st.(type) {
	case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.BranchStmt, *ast.ReturnStmt:
		return true
	}
	return false
}

func checkBadSyncPool(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	cappedBufObjs := map[types.Object]bool{}
	anyBufCapCheck := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Cap" {
			return true
		}
		recvT := info.TypeOf(sel.X)
		if recvT != nil {
			if ptr, ok := types.Unalias(recvT).(*types.Pointer); ok && isGrowableBufferPtr(ptr.Elem()) {
				anyBufCapCheck = true
				if obj := rootIdentObj(sel.X, info); obj != nil {
					cappedBufObjs[obj] = true
				}
			} else if isGrowableBufferPtr(recvT) {
				anyBufCapCheck = true
				if obj := rootIdentObj(sel.X, info); obj != nil {
					cappedBufObjs[obj] = true
				}
			}
		}
		return true
	})

	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Put" {
			return true
		}
		if !isSyncPoolType(info.TypeOf(sel.X)) {
			return true
		}
		argT := info.TypeOf(call.Args[0])
		if argT == nil {
			return true
		}
		pos := fset.Position(call.Pos())
		unaliased := types.Unalias(argT)
		switch u := unaliased.Underlying().(type) {
		case *types.Pointer:
			if isGrowableBufferPtr(u.Elem()) {
				argObj := rootIdentObj(call.Args[0], info)
				guarded := (argObj != nil && cappedBufObjs[argObj]) || (argObj == nil && anyBufCapCheck)
				if !guarded {
					ff.GoIssues = append(ff.GoIssues, GoIssue{
						Kind: "bad-sync-pool", Rule: "bad-sync-pool",
						Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
						Message: "Returning *bytes.Buffer/*strings.Builder to sync.Pool without checking Cap() can retain arbitrarily large allocations",
					})
				}
			}
		case *types.Interface:
			// Interface value already boxed; skip.
		default:
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "bad-sync-pool", Rule: "bad-sync-pool",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("sync.Pool.Put(%s) passes a non-pointer value, forcing a heap allocation on every Put; store a pointer instead", argT.String()),
			})
		}
		return true
	})
}

func isSyncPoolType(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "Pool"
}

func isGrowableBufferPtr(elem types.Type) bool {
	named, ok := types.Unalias(elem).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	pkg := named.Obj().Pkg().Path()
	name := named.Obj().Name()
	return (pkg == "bytes" && name == "Buffer") || (pkg == "strings" && name == "Builder")
}

func checkLockHeldAcrossIO(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	walkLockIOStmts(body.List, map[types.Object]bool{}, fnName, ff, info, fset)
}

func walkLockIOStmts(stmts []ast.Stmt, held map[types.Object]bool, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) (map[types.Object]bool, bool) {
	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.ReturnStmt:
			if len(held) > 0 {
				inspectLockIOCalls(s, fnName, ff, info, fset)
			}
			return held, true
		case *ast.BranchStmt:
			return held, true
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok {
				if isMutexLockCall(call, info) {
					if obj := mutexCallKey(call, info); obj != nil {
						held[obj] = true
					}
					continue
				}
				if isMutexUnlockCall(call, info) {
					if obj := mutexCallKey(call, info); obj != nil {
						delete(held, obj)
					} else {
						clear(held)
					}
					continue
				}
			}
			if len(held) > 0 {
				inspectLockIOCalls(s.X, fnName, ff, info, fset)
			}
		case *ast.DeferStmt:
			// defer mu.Unlock() keeps the lock held until function return.
			continue
		case *ast.BlockStmt:
			var term bool
			held, term = walkLockIOStmts(s.List, held, fnName, ff, info, fset)
			if term {
				return held, true
			}
		case *ast.IfStmt:
			if len(held) > 0 {
				if s.Init != nil {
					inspectLockIOCalls(s.Init, fnName, ff, info, fset)
				}
				inspectLockIOCalls(s.Cond, fnName, ff, info, fset)
			}
			bodyHeld, bodyTerm := walkLockIOStmts(s.Body.List, cloneObjSet(held), fnName, ff, info, fset)
			elseHeld, elseTerm := cloneObjSet(held), false
			if s.Else != nil {
				elseHeld, elseTerm = walkLockIOStmts([]ast.Stmt{s.Else}, elseHeld, fnName, ff, info, fset)
			}
			if s.Else != nil && bodyTerm && elseTerm {
				return map[types.Object]bool{}, true
			}
			held = mergeHeldLocks(bodyHeld, bodyTerm, elseHeld, elseTerm, s.Else != nil)
		case *ast.ForStmt:
			if s.Body != nil {
				walkLockIOStmts(s.Body.List, cloneObjSet(held), fnName, ff, info, fset)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				walkLockIOStmts(s.Body.List, cloneObjSet(held), fnName, ff, info, fset)
			}
		case *ast.SwitchStmt:
			if len(held) > 0 && s.Tag != nil {
				inspectLockIOCalls(s.Tag, fnName, ff, info, fset)
			}
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CaseClause); ok {
						walkLockIOStmts(cl.Body, cloneObjSet(held), fnName, ff, info, fset)
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CaseClause); ok {
						walkLockIOStmts(cl.Body, cloneObjSet(held), fnName, ff, info, fset)
					}
				}
			}
		case *ast.SelectStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CommClause); ok {
						walkLockIOStmts(cl.Body, cloneObjSet(held), fnName, ff, info, fset)
					}
				}
			}
		default:
			if len(held) > 0 {
				inspectLockIOCalls(st, fnName, ff, info, fset)
			}
		}
	}
	return held, false
}

func mergeHeldLocks(bodyHeld map[types.Object]bool, bodyTerm bool, elseHeld map[types.Object]bool, elseTerm bool, hasElse bool) map[types.Object]bool {
	if hasElse {
		if bodyTerm && !elseTerm {
			return elseHeld
		}
		if !bodyTerm && elseTerm {
			return bodyHeld
		}
		if bodyTerm && elseTerm {
			return map[types.Object]bool{}
		}
	} else if bodyTerm {
		// If-body returned/branched unconditionally; fallthrough only comes from not taking the if.
		return elseHeld
	}
	merged := cloneObjSet(bodyHeld)
	for k := range elseHeld {
		merged[k] = true
	}
	return merged
}

func mutexCallKey(call *ast.CallExpr, info *types.Info) types.Object {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if obj := selectorTargetObj(sel.X, info); obj != nil {
		return obj
	}
	return rootIdentObj(sel.X, info)
}

func inspectLockIOCalls(node ast.Node, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	ast.Inspect(node, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		pkgPath, name := resolveCalleePkgAndName(call, info)
		if isBlockingIOCall(call, info, pkgPath, name) {
			pos := fset.Position(call.Pos())
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "lock-held-across-io", Rule: "lock-held-across-io",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Blocking call %s.%s executed while mutex lock is held; release lock before I/O or sleep", pkgPath, name),
			})
			return false
		}
		return true
	})
}

func isMutexLockCall(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Lock" && sel.Sel.Name != "RLock") {
		return false
	}
	return isMutexSelector(sel, info)
}

func isMutexUnlockCall(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Unlock" && sel.Sel.Name != "RUnlock") {
		return false
	}
	return isMutexSelector(sel, info)
}

func isMutexSelector(sel *ast.SelectorExpr, info *types.Info) bool {
	if isSyncMutexOrRWMutex(info.TypeOf(sel.X)) {
		return true
	}
	if selection := info.Selections[sel]; selection != nil && selection.Kind() == types.MethodVal {
		if fn, ok := selection.Obj().(*types.Func); ok {
			if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
				return isSyncMutexOrRWMutex(sig.Recv().Type())
			}
		}
	}
	return false
}

func isSyncMutexOrRWMutex(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	return named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex"
}

func calleeReceiverTypeName(call *ast.CallExpr, info *types.Info) string {
	if call == nil || info == nil {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return ""
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok {
		return ""
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ""
	}
	if named, ok := namedOf(sig.Recv().Type()); ok && named.Obj() != nil {
		return named.Obj().Name()
	}
	return ""
}

func isBlockingIOCall(call *ast.CallExpr, info *types.Info, pkgPath, name string) bool {
	recv := calleeReceiverTypeName(call, info)
	switch pkgPath {
	case "net/http":
		// Exclude pure in-memory map lookups such as http.Header.Get!
		if recv != "" && recv != "Client" && recv != "Transport" && recv != "RoundTripper" {
			return false
		}
		return name == "Get" || name == "Post" || name == "PostForm" || name == "Head" || name == "Do" || name == "RoundTrip"
	case "database/sql":
		if recv != "" && recv != "DB" && recv != "Tx" && recv != "Conn" && recv != "Stmt" {
			return false
		}
		return name == "Query" || name == "QueryContext" || name == "QueryRow" || name == "QueryRowContext" || name == "Exec" || name == "ExecContext"
	case "net":
		if recv != "" && recv != "Dialer" {
			return false
		}
		return name == "Dial" || name == "DialTimeout" || name == "DialContext"
	case "os/exec":
		if recv != "" && recv != "Cmd" {
			return false
		}
		return name == "Run" || name == "Output" || name == "CombinedOutput"
	case "os":
		switch name {
		case "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "CreateTemp",
			"Stat", "Lstat", "ReadDir", "Remove", "RemoveAll", "Mkdir", "MkdirAll", "Rename":
			return recv == "" || recv == "File" || recv == "Root"
		}
	case "io":
		return recv == "" && (name == "ReadAll" || name == "Copy" || name == "CopyN" || name == "CopyBuffer")
	case "time":
		return recv == "" && name == "Sleep"
	}
	return false
}

func checkReflectEqualComparable(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		pkgPath, name := resolveCalleePkgAndName(call, info)
		if pkgPath != "reflect" || name != "DeepEqual" {
			return true
		}
		tA := info.TypeOf(call.Args[0])
		tB := info.TypeOf(call.Args[1])
		if tA == nil || tB == nil || !types.Identical(tA, tB) {
			return true
		}
		if types.IsInterface(tA) {
			return true
		}
		pos := fset.Position(call.Pos())
		if isSafeValueEqual(tA, nil) {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "reflect-equal-comparable", Rule: "reflect-equal-comparable",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("reflect.DeepEqual on comparable value type %s can be replaced with == for faster zero-reflection comparison", tA.String()),
			})
			return true
		}
		if sl, ok := types.Unalias(tA).Underlying().(*types.Slice); ok && isSafeValueEqual(sl.Elem(), nil) {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "reflect-equal-comparable", Rule: "reflect-equal-comparable",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("reflect.DeepEqual on %s can be replaced with slices.Equal", tA.String()),
			})
		} else if mp, ok := types.Unalias(tA).Underlying().(*types.Map); ok && isSafeValueEqual(mp.Elem(), nil) {
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "reflect-equal-comparable", Rule: "reflect-equal-comparable",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("reflect.DeepEqual on %s can be replaced with maps.Equal", tA.String()),
			})
		}
		return true
	})
}

// isSafeValueEqual reports whether Go's `==` operator has identical deep-value
// semantics to reflect.DeepEqual for t (excludes pointers, interfaces, channels,
// unsafe.Pointer, slices, maps, and structs/arrays recursively containing them).
func isSafeValueEqual(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if seen[t] {
		return true
	}
	switch u := t.(type) {
	case *types.Basic:
		return u.Kind() != types.Invalid && u.Kind() != types.UnsafePointer
	case *types.Named:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		return isSafeValueEqual(u.Underlying(), seen)
	case *types.Array:
		return isSafeValueEqual(u.Elem(), seen)
	case *types.Struct:
		if seen == nil {
			seen = map[types.Type]bool{}
		}
		seen[t] = true
		for i := 0; i < u.NumFields(); i++ {
			if !isSafeValueEqual(u.Field(i).Type(), seen) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func checkExponentialRecursion(fn *ast.FuncDecl, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	if fn.Name == nil {
		return
	}
	fnObj := info.Defs[fn.Name]
	if fnObj == nil {
		return
	}
	// If the function reads from a map/slice (memoized or slice indexing) or
	// splits slices (divide-and-conquer like merge sort), skip to avoid false positives.
	hasCacheOrSliceOp := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SliceExpr:
			hasCacheOrSliceOp = true
		case *ast.IndexExpr:
			if t := info.TypeOf(x.X); t != nil {
				switch types.Unalias(t).Underlying().(type) {
				case *types.Map, *types.Slice:
					hasCacheOrSliceOp = true
				}
			}
		}
		return !hasCacheOrSliceOp
	})
	if hasCacheOrSliceOp {
		return
	}
	// Find the maximum number of self-calls executed along a single non-mutually-exclusive
	// execution path (catching both `return fib(n-1) + fib(n-2)` and split-variable
	// `a := fib(n-1); b := fib(n-2); return a + b`, on both functions and methods),
	// while skipping disjoint tree/AST child traversals like `walk(n.Left) + walk(n.Right)`.
	calls := maxSelfCallsInStmts(fn.Body.List, fnObj, info)
	if len(calls) >= 2 && !isDisjointChildTraversal(calls, info) {
		pos := fset.Position(calls[0].Pos())
		ff.GoIssues = append(ff.GoIssues, GoIssue{
			Kind: "exponential-recursion", Rule: "exponential-recursion",
			Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
			Message: fmt.Sprintf("Function %q makes multiple unmemoized recursive self-calls per invocation (potential O(2^N)); add memoization or dynamic programming", fnName),
		})
	}
}

func maxSelfCallsInStmts(stmts []ast.Stmt, fnObj types.Object, info *types.Info) []*ast.CallExpr {
	var seq []*ast.CallExpr
	var best []*ast.CallExpr
	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.IfStmt:
			if s.Init != nil {
				seq = append(seq, collectSelfCallsNode(s.Init, fnObj, info)...)
			}
			seq = append(seq, collectSelfCallsNode(s.Cond, fnObj, info)...)
			b1 := maxSelfCallsInStmts(s.Body.List, fnObj, info)
			var b2 []*ast.CallExpr
			if s.Else != nil {
				b2 = maxSelfCallsInStmts([]ast.Stmt{s.Else}, fnObj, info)
			}
			branchMax := b1
			if len(b2) > len(branchMax) {
				branchMax = b2
			}
			if combined := len(seq) + len(branchMax); combined > len(best) {
				best = append(append([]*ast.CallExpr(nil), seq...), branchMax...)
			}
			// If neither branch returns unconditionally, both could fall through;
			// conservatively keep only unconditional sequential calls in seq.
		case *ast.SwitchStmt:
			if s.Tag != nil {
				seq = append(seq, collectSelfCallsNode(s.Tag, fnObj, info)...)
			}
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CaseClause); ok {
						bc := maxSelfCallsInStmts(cl.Body, fnObj, info)
						if len(seq)+len(bc) > len(best) {
							best = append(append([]*ast.CallExpr(nil), seq...), bc...)
						}
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if cl, ok := cc.(*ast.CaseClause); ok {
						bc := maxSelfCallsInStmts(cl.Body, fnObj, info)
						if len(seq)+len(bc) > len(best) {
							best = append(append([]*ast.CallExpr(nil), seq...), bc...)
						}
					}
				}
			}
		case *ast.BlockStmt:
			seq = append(seq, maxSelfCallsInStmts(s.List, fnObj, info)...)
		case *ast.ForStmt, *ast.RangeStmt:
			// A recursive call inside a loop is usually tree/graph DFS over children.
			continue
		default:
			seq = append(seq, collectSelfCallsNode(st, fnObj, info)...)
		}
		if len(seq) > len(best) {
			best = append([]*ast.CallExpr(nil), seq...)
		}
	}
	return best
}

func collectSelfCallsNode(root ast.Node, fnObj types.Object, info *types.Info) []*ast.CallExpr {
	if root == nil {
		return nil
	}
	var calls []*ast.CallExpr
	ast.Inspect(root, func(node ast.Node) bool {
		if _, isLit := node.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := call.Fun.(type) {
		case *ast.Ident:
			if info.Uses[f] == fnObj {
				calls = append(calls, call)
			}
		case *ast.SelectorExpr:
			if info.Uses[f.Sel] == fnObj {
				calls = append(calls, call)
			}
		}
		return true
	})
	return calls
}

// isDisjointChildTraversal returns true when recursive calls descend into
// distinct pointer/struct/interface child fields (e.g. walk(n.Left) + walk(n.Right)),
// which visits each tree/AST node once in O(N) rather than O(2^N).
func isDisjointChildTraversal(calls []*ast.CallExpr, info *types.Info) bool {
	seenFields := map[string]bool{}
	for _, c := range calls {
		selField := ""
		for _, arg := range c.Args {
			sel, ok := arg.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			t := info.TypeOf(sel)
			if t == nil {
				continue
			}
			switch types.Unalias(t).Underlying().(type) {
			case *types.Pointer, *types.Interface, *types.Struct:
				selField = sel.Sel.Name
			}
			if selField != "" {
				break
			}
		}
		if selField == "" || seenFields[selField] {
			return false
		}
		seenFields[selField] = true
	}
	return len(seenFields) == len(calls)
}

func checkJSONRoundtripClone(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	marshaledTypes := map[types.Object]types.Type{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
				if call, ok := x.Rhs[0].(*ast.CallExpr); ok && len(call.Args) == 1 {
					pkgPath, name := resolveCalleePkgAndName(call, info)
					if pkgPath == "encoding/json" && (name == "Marshal" || name == "MarshalIndent") {
						srcT := derefType(info.TypeOf(call.Args[0]))
						if id, ok := x.Lhs[0].(*ast.Ident); ok && srcT != nil {
							if obj := info.Defs[id]; obj != nil {
								marshaledTypes[obj] = srcT
							} else if obj := info.Uses[id]; obj != nil {
								marshaledTypes[obj] = srcT
							}
						}
					}
				}
			}
		case *ast.CallExpr:
			pkgPath, name := resolveCalleePkgAndName(x, info)
			if pkgPath == "encoding/json" && name == "Unmarshal" && len(x.Args) >= 2 {
				if id, ok := x.Args[0].(*ast.Ident); ok {
					if obj := info.Uses[id]; obj != nil {
						if srcT, exists := marshaledTypes[obj]; exists {
							dstT := derefType(info.TypeOf(x.Args[1]))
							if dstT != nil && types.Identical(srcT, dstT) {
								pos := fset.Position(x.Pos())
								ff.GoIssues = append(ff.GoIssues, GoIssue{
									Kind: "json-roundtrip-clone", Rule: "json-roundtrip-clone",
									Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
									Message: fmt.Sprintf("json.Marshal followed by json.Unmarshal on identical type %s is an inefficient deep clone; write a direct copy helper", srcT.String()),
								})
							}
						}
					}
				}
			}
		}
		return true
	})
}

func derefType(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

func checkMapBoolSet(body *ast.BlockStmt, fnName string, ff *FileFacts, info *types.Info, fset *token.FileSet) {
	candidates := map[types.Object]token.Pos{}
	disqualified := map[types.Object]bool{}
	writtenTrue := map[types.Object]bool{}

	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE && len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if id, ok := x.Lhs[0].(*ast.Ident); ok {
					if obj := info.Defs[id]; obj != nil && isMapToBool(obj.Type()) {
						candidates[obj] = id.Pos()
					}
				}
				return true
			}
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if idx, ok := x.Lhs[0].(*ast.IndexExpr); ok {
					if id, ok := idx.X.(*ast.Ident); ok {
						if obj := info.Uses[id]; obj != nil {
							if vID, ok := x.Rhs[0].(*ast.Ident); ok && vID.Name == "true" {
								writtenTrue[obj] = true
							} else {
								disqualified[obj] = true
							}
							return false
						}
					}
				}
			}
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if obj := rootIdentObj(r, info); obj != nil {
					disqualified[obj] = true
				}
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "delete" || id.Name == "clear") {
				return true
			}
			for _, a := range x.Args {
				if id, ok := a.(*ast.Ident); ok {
					if obj := info.Uses[id]; obj != nil {
						disqualified[obj] = true
					}
				}
			}
		}
		return true
	})

	for obj, p := range candidates {
		if writtenTrue[obj] && !disqualified[obj] {
			pos := fset.Position(p)
			ff.GoIssues = append(ff.GoIssues, GoIssue{
				Kind: "map-bool-set", Rule: "map-bool-set",
				Symbol: fnName, Line: pos.Line, Col: pos.Column - 1,
				Message: fmt.Sprintf("Local set %q (map[K]bool) only ever stores true; use map[K]struct{} to avoid value-byte storage overhead", obj.Name()),
			})
		}
	}
}

func isMapToBool(t types.Type) bool {
	if t == nil {
		return false
	}
	mp, ok := types.Unalias(t).Underlying().(*types.Map)
	if !ok {
		return false
	}
	b, ok := types.Unalias(mp.Elem()).Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}
