package facts

import (
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/death1ord/goose/internal/loader"

	"golang.org/x/tools/go/packages"
)

// Build collects the entity and usage view of a loaded project.
func moduleInfoFromLoader(m loader.Module) ModuleInfo {
	mi := ModuleInfo{
		Path:              m.Path,
		Dir:               m.Dir,
		Requires:          m.Requires,
		Replaces:          m.Replaces,
		IndirectRequires:  m.IndirectRequires,
		Tools:             m.Tools,
		TransitiveModules: m.TransitiveModules,
		Vendor:            m.Vendor,
		WorkFile:          m.WorkFile,
		Workspaces:        m.Workspaces,
	}
	if len(m.WorkspaceModules) > 0 {
		mi.WorkspaceModules = make([]ModuleInfo, len(m.WorkspaceModules))
		for i, sub := range m.WorkspaceModules {
			mi.WorkspaceModules[i] = moduleInfoFromLoader(sub)
		}
	}
	return mi
}

func Build(ld *loader.Loaded) *Project {
	b := newBuilder(ld)
	for _, entry := range ld.Files {
		if !ld.IsProjectPkg(entry.Pkg) || entry.Syntax == nil {
			continue
		}
		b.collectFile(entry)
	}
	for _, entry := range ld.Files {
		if !ld.IsProjectPkg(entry.Pkg) || entry.Syntax == nil || entry.Pkg.TypesInfo == nil {
			continue
		}
		b.collectUses(entry)
	}
	b.finish()
	return b.proj
}

// BuildStreaming parses and type-checks one metadata-loaded project package at
// a time (via ld.CheckPackage), extracts all facts, and immediately discards
// each package's AST and TypesInfo before moving to the next package. This
// keeps peak memory bounded to O(1 package) instead of O(entire repository).
func BuildStreaming(ld *loader.Loaded) *Project {
	b := newBuilder(ld)
	b.instConcretes = map[Key][]types.Type{}
	b.instIfaces = map[Key][]*types.Interface{}
	b.instSeen = map[Key]map[string]bool{}
	b.instCollected = true
	b.reflectScanned = true

	waves := ld.OrderedProjectWaves()
	needVariantTypes := map[*packages.Package]bool{}
	for _, wave := range waves {
		for _, p := range wave {
			for _, dep := range p.Imports {
				if loader.IsTestVariant(dep) {
					needVariantTypes[dep] = true
				}
			}
		}
	}

	batchSize := runtime.NumCPU()
	if batchSize > 4 {
		batchSize = 4
	}
	if batchSize < 1 {
		batchSize = 1
	}

	type checkedPkg struct {
		pkg    *packages.Package
		syntax []*ast.File
		paths  []string
		srcs   [][]byte
		info   *types.Info
		tpkg   *types.Package
	}

	processed := map[string]bool{}
	for _, wave := range waves {
		for start := 0; start < len(wave); start += batchSize {
			end := start + batchSize
			if end > len(wave) {
				end = len(wave)
			}
			chunk := wave[start:end]
			results := make([]checkedPkg, len(chunk))
			if len(chunk) == 1 {
				p := chunk[0]
				syn, paths, srcs, info, tpkg := ld.CheckPackage(p)
				results[0] = checkedPkg{pkg: p, syntax: syn, paths: paths, srcs: srcs, info: info, tpkg: tpkg}
			} else {
				var wg sync.WaitGroup
				wg.Add(len(chunk))
				for i, p := range chunk {
					go func(idx int, pkg *packages.Package) {
						defer wg.Done()
						syn, paths, srcs, info, tpkg := ld.CheckPackage(pkg)
						results[idx] = checkedPkg{pkg: pkg, syntax: syn, paths: paths, srcs: srcs, info: info, tpkg: tpkg}
					}(i, p)
				}
				wg.Wait()
			}

			for i := range results {
				cp := &results[i]
				pkg := cp.pkg
				if len(cp.syntax) == 0 {
					continue
				}
				pkg.TypesInfo = cp.info
				var entries []*loader.FileEntry
				for j, f := range cp.syntax {
					path := cp.paths[j]
					if path == "" || processed[path] {
						continue
					}
					processed[path] = true
					skipped := false
					if meta := ld.Files[path]; meta != nil {
						skipped = meta.Skipped
					}
					entries = append(entries, &loader.FileEntry{
						Path:    path,
						Pkg:     pkg,
						Syntax:  f,
						Types:   cp.tpkg,
						Src:     cp.srcs[j],
						InTest:  strings.HasSuffix(path, "_test.go"),
						Skipped: skipped,
					})
				}
				for _, entry := range entries {
					b.collectFile(entry)
					entry.Src = nil
				}
				if cp.info != nil {
					for _, entry := range entries {
						b.collectUses(entry)
						b.scanReflectCalls(entry)
					}
					b.recordInstantiatedTypes(cp.info)
				}
				// Release per-package ASTs, source bytes, and TypesInfo immediately.
				hasTestTypeOrMethod := false
				for _, entry := range entries {
					if ff := b.proj.Files[entry.Path]; ff != nil {
						for _, key := range ff.Entities {
							ent := b.proj.Entities[key]
							if ent != nil && (ent.Kind == KindType || ent.Kind == KindInterface || ent.Kind == KindMethod) {
								hasTestTypeOrMethod = true
							}
							clearEntityAST(ent)
						}
					}
					entry.Syntax = nil
					entry.Src = nil
					entry.Pkg = nil
					entry.Types = nil
				}
				pkg.TypesInfo = nil
				pkg.Syntax = nil
				cp.syntax = nil
				cp.srcs = nil
				cp.info = nil
				if loader.IsTestVariant(pkg) && !hasTestTypeOrMethod && !needVariantTypes[pkg] {
					pkg.Types = nil
				}
			}
		}
	}
	b.finish()
	return b.proj
}

func newBuilder(ld *loader.Loaded) *builder {
	projPkgs := map[string]bool{}
	for _, p := range ld.Pkgs {
		if p != nil && ld.IsProjectPkg(p) {
			projPkgs[p.PkgPath] = true
		}
	}
	return &builder{
		ld:              ld,
		projPkgPaths:    projPkgs,
		objectKeys:      map[types.Object]Key{},
		methodRecv:      map[Key]string{},
		fieldKeys:       map[string][]Key{},
		extInstSeen:     map[string]bool{},
		inlineIfaceSeen: map[string]bool{},
		proj: &Project{
			Module:               moduleInfoFromLoader(ld.Module),
			Files:                map[string]*FileFacts{},
			Entities:             map[Key]*Entity{},
			Uses:                 map[Key][]UseSite{},
			EntryPkgs:            map[string]bool{},
			InterfaceMethods:     map[Key][]Key{},
			InterfaceSatisfied:   map[Key]bool{},
			ReflectivePkgs:       map[string]bool{},
			SignatureTypes:       map[Key][]Key{},
			EmbeddedTypes:        map[Key][]Key{},
			UsedAsFuncVal:        map[Key]bool{},
			ExternalIfaceMethods: map[Key]bool{},
			SkippedFiles:         map[string]bool{},
			EntitySpans:          map[Key][]Span{},
			Fset:                 ld.Fset,
		},
	}
}

func (b *builder) isProjectPkgPath(pkgPath string) bool {
	if pkgPath == "" {
		return false
	}
	return b.projPkgPaths[pkgPath]
}

func (b *builder) recordSignatureTypes(key Key, t types.Type) {
	if key == "" || t == nil {
		return
	}
	var refs []Key
	b.collectReferencedProjectTypes(t, 0, map[types.Type]bool{}, &refs, map[Key]bool{})
	if len(refs) > 0 {
		b.proj.SignatureTypes[key] = append(b.proj.SignatureTypes[key], refs...)
	}
}

func (b *builder) finish() {
	ownSpans := map[Key]Span{}
	for k, sps := range b.proj.EntitySpans {
		if len(sps) > 0 {
			ownSpans[k] = sps[0]
		}
	}
	b.computeTypeSpans()
	b.resolve()
	b.finalizePerfIssues()
	b.populateContainingKeys(ownSpans)
	for _, e := range b.proj.Entities {
		clearEntityAST(e)
	}
}

func clearEntityAST(e *Entity) {
	if e == nil {
		return
	}
	e.DeclNode = nil
	if e.Func != nil {
		e.Func.Node = nil
		e.Func.Body = nil
	}
}

// builder holds one collection pass.
type builder struct {
	ld           *loader.Loaded
	proj         *Project
	projPkgPaths map[string]bool
	objectKeys   map[types.Object]Key
	methodRecv   map[Key]string // method key -> receiver type name
	// fieldKeys indexes field keys by "pkg\x1fname" so a field object from a
	// test-binary package variant (a duplicate compilation with fresh
	// types.Objects) can still resolve to its entity when the name is unique.
	fieldKeys map[string][]Key
	rwTracker *rwLockTracker

	instConcretes   map[Key][]types.Type
	instIfaces      map[Key][]*types.Interface
	instSeen        map[Key]map[string]bool
	extInstIfaces   []*types.Interface
	extInstSeen     map[string]bool
	inlineIfaces    []*types.Interface
	inlineIfaceSeen map[string]bool
	instCollected   bool
	reflectScanned  bool
}

// resolveObjKey maps a used object to its entity key. Identity is the fast
// path; on a miss the key is derived from the object itself and verified
// against the registered entities. The miss is the common case for test
// files: go/packages type-checks the project twice under Tests mode (the
// base package and the .test variant), and the variant's objects are
// different instances of the same symbols. Derivation keeps test-file uses
// credited everywhere (fallow's dependency reachability), and membership
// against Entities guarantees a derived key exists and resolves to the
// symbol the declarations pass registered.
func (b *builder) resolveObjKey(obj types.Object) (Key, bool) {
	if obj == nil {
		return "", false
	}
	if k, ok := b.objectKeys[obj]; ok {
		return k, true
	}
	pkgPath := ""
	if obj.Pkg() != nil {
		pkgPath = obj.Pkg().Path()
	}
	switch o := obj.(type) {
	case *types.TypeName:
		kind := KindType
		if _, isIface := o.Type().Underlying().(*types.Interface); isIface && !o.IsAlias() {
			kind = KindInterface
		}
		k := MakeKey(kind, pkgPath, "", o.Name())
		if b.proj.Entity(k) != nil {
			return k, true
		}
		return "", false
	case *types.Func:
		recv := ""
		kind := KindFunc
		if sig, ok := o.Type().(*types.Signature); ok && sig.Recv() != nil {
			kind = KindMethod
			recv = namedTypeName(sig.Recv().Type())
		}
		k := MakeKey(kind, pkgPath, recv, o.Name())
		if b.proj.Entity(k) != nil {
			return k, true
		}
		return "", false
	case *types.Var:
		if o.IsField() {
			ks := b.fieldKeys[pkgPath+"\x1f"+o.Name()]
			if len(ks) == 1 {
				return ks[0], true
			}
			if len(ks) > 1 && o.Pos().IsValid() {
				pos := b.ld.Fset.Position(o.Pos())
				for _, cand := range ks {
					if ent := b.proj.Entity(cand); ent != nil && ent.File == pos.Filename && ent.Line == pos.Line {
						return cand, true
					}
				}
			}
			return "", false // unknown or ambiguous field name
		}
		var found Key
		for _, kind := range []Kind{KindVar, KindConst} {
			if k := MakeKey(kind, pkgPath, "", o.Name()); b.proj.Entity(k) != nil {
				if found != "" {
					return "", false // const and var share the name: ambiguous
				}
				found = k
			}
		}
		return found, found != ""
	}
	return "", false
}

// collectFile collects declarations of one project file.
func (b *builder) collectFile(e *loader.FileEntry) {
	ff := &FileFacts{
		Path:    e.Path,
		Rel:     b.rel(e.Path),
		PkgPath: e.Pkg.PkgPath,
		InTest:  e.InTest,
	}
	if len(e.Src) > 0 {
		ff.Src = string(e.Src)
		ff.Loc = countLines(e.Src)
	} else if data, err := os.ReadFile(e.Path); err == nil {
		ff.Src = string(data)
		ff.Loc = countLines(data)
	}
	if e.Types != nil {
		ff.PkgName = e.Types.Name()
	} else if e.Syntax != nil && e.Syntax.Name != nil {
		ff.PkgName = e.Syntax.Name.Name
	}
	b.proj.Files[e.Path] = ff
	b.collectFileTrivia(e, ff)

	info := e.Pkg.TypesInfo
	for _, imp := range e.Syntax.Imports {
		ipath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if ipath == "C" {
			ff.HasCgo = true
			continue
		}
		ii := ImportInfo{Path: ipath, File: e.Path}
		pos := b.ld.Fset.Position(imp.Pos())
		ii.Line, ii.Col = pos.Line, pos.Column-1
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				ii.Blank = true
			case ".":
				ii.Dot = true
			default:
				ii.Name = imp.Name.Name
			}
		}
		ff.Imports = append(ff.Imports, ii)
	}
	if e.Skipped {
		// Size guard: uses and imports are collected; declarations are skipped
		// so a large file can never be reported dead. This keeps its imports
		// crediting other symbols (fallow's off-graph distortion guard).
		b.proj.SkippedFiles[ff.Rel] = true
		return
	}
	if info == nil {
		for _, decl := range e.Syntax.Decls {
			b.collectDeclSyntax(e, ff, decl)
		}
		if !ff.Generated {
			b.collectGoIssues(e, ff)
		}
		return
	}
	for _, decl := range e.Syntax.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			b.collectFunc(e, ff, d, info)
		case *ast.GenDecl:
			b.collectGenDecl(e, ff, d, info)
		}
	}
	if !ff.Generated {
		b.collectGoIssues(e, ff)
		b.collectPerfIssues(e, ff)
	}
}

var (
	buildTagRe = regexp.MustCompile(`^//go:build\s+(.*)$`)
	suppressRe = regexp.MustCompile(`^\s*//\s*(goose|fallow)-ignore-(file|next-line|start|end)(\s|$)`)
)

// collectFileTrivia records build tags and goose-ignore markers from real Go
// AST comments (never from string or raw-string literals).
func (b *builder) collectFileTrivia(e *loader.FileEntry, ff *FileFacts) {
	if e.Syntax == nil {
		return
	}
	ff.Generated = ast.IsGenerated(e.Syntax)
	for _, cg := range e.Syntax.Comments {
		for _, c := range cg.List {
			trim := strings.TrimSpace(c.Text)
			if m := buildTagRe.FindStringSubmatch(trim); m != nil {
				ff.BuildTags = append(ff.BuildTags, strings.Fields(m[1])...)
			}
			if m := exportDirRe.FindStringSubmatch(trim); m != nil {
				ff.DirectiveTargets = append(ff.DirectiveTargets, m[1])
			}
			if m := linknameDirRe.FindStringSubmatch(trim); m != nil {
				ff.DirectiveTargets = append(ff.DirectiveTargets, m[1])
			}
			if m := suppressRe.FindStringSubmatch(trim); m != nil {
				toolPrefix, kind := m[1], m[2]
				full := strings.TrimSpace(strings.TrimPrefix(trim, "//"))
				body := strings.TrimSpace(strings.TrimPrefix(full, toolPrefix+"-ignore-"+kind))
				typesPart, reason := cutSupp(body)
				pos := b.ld.Fset.Position(c.Slash)
				col := pos.Column - 1
				if col < 0 {
					col = 0
				}
				s := &Suppression{
					Kind: kind, Line: pos.Line, Col: col, Raw: trim,
					Types: parseSuppTypes(typesPart), Reason: reason,
					HasReason: reason != "",
				}
				ff.Suppressions = append(ff.Suppressions, s)
			}
		}
	}
}

func cutSupp(s string) (string, string) {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '-' || s[i+1] != '-' {
			continue
		}
		prevOK := i == 0 || unicode.IsSpace(rune(s[i-1]))
		nextOK := i+2 == len(s) || unicode.IsSpace(rune(s[i+2]))
		if prevOK && nextOK {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+2:])
		}
	}
	return s, ""
}

func parseSuppTypes(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
}

// ---------------------------------------------------------------------------
// Declarations.
// ---------------------------------------------------------------------------

func (b *builder) collectFunc(e *loader.FileEntry, ff *FileFacts, d *ast.FuncDecl, info *types.Info) {
	obj := info.Defs[d.Name]
	if obj == nil || obj.Pkg() != e.Types {
		return
	}
	kind := KindFunc
	recv := ""
	if sig, ok := obj.Type().(*types.Signature); ok && sig.Recv() != nil {
		kind = KindMethod
		recv = namedTypeName(sig.Recv().Type())
	}
	key := MakeKey(kind, obj.Pkg().Path(), recv, obj.Name())
	pos := b.ld.Fset.Position(d.Pos())
	endPos := b.ld.Fset.Position(d.End())
	fi := &FuncInfo{
		Node: d, Loc: endPos.Line - pos.Line + 1,
		RecvTypeName: recv,
		IsTest:       ff.InTest && isTestName(d.Name.Name),
		IsInit:       d.Name.Name == "init",
		IsMain:       kind == KindFunc && d.Name.Name == "main" && obj.Pkg().Name() == "main",
	}
	if d.Body != nil {
		fi.Body = d.Body
		fi.BodyLoc = b.ld.Fset.Position(d.Body.End()).Line - pos.Line + 1
		cx := ComputeComplexity(b.ld.Fset, d)
		fi.Cyclomatic = cx.Cyclomatic
		fi.Cognitive = cx.Cognitive
		fi.Statements = cx.Statements
	}
	if sig, ok := obj.Type().(*types.Signature); ok {
		fi.Params = sig.Params().Len()
		fi.Results = sig.Results().Len()
	}
	b.collectUnusedParamsAndRecv(e, d, fi, info)
	doc := ""
	if d.Doc != nil {
		doc = d.Doc.Text()
	}
	b.addEntity(ff, &Entity{
		Key: key, Kind: kind,
		PkgPath: obj.Pkg().Path(), PkgName: ff.PkgName,
		Recv: recv, Name: obj.Name(),
		File: e.Path, Line: pos.Line, Col: pos.Column - 1,
		Exported: obj.Exported(), DeclNode: d,
		Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
		TestFile: ff.InTest, Func: fi, DocTags: parseDocTags(doc),
	})
	b.objectKeys[obj] = key
	if obj.Exported() {
		b.recordSignatureTypes(key, obj.Type())
	}
	if kind == KindMethod {
		b.methodRecv[key] = recv
	}
	b.addSpan(key, e.Path, pos.Line, endPos.Line)
}

func (b *builder) collectGenDecl(e *loader.FileEntry, ff *FileFacts, g *ast.GenDecl, info *types.Info) {
	switch g.Tok {
	case token.TYPE:
		for _, spec := range g.Specs {
			if sp, ok := spec.(*ast.TypeSpec); ok {
				b.collectTypeSpec(e, ff, g, sp, info)
			}
		}
	case token.CONST, token.VAR:
		pkgScope := e.Types.Scope()
		for _, spec := range g.Specs {
			sp, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			kind := KindVar
			if g.Tok == token.CONST {
				kind = KindConst
			}
			for _, name := range sp.Names {
				if name.Name == "_" {
					continue
				}
				obj := info.Defs[name]
				if obj == nil || obj.Pkg() != e.Types {
					continue
				}
				if obj.Parent() != nil && obj.Parent() != pkgScope {
					continue // function-local: never a reported entity
				}
				doc := valueDoc(g, sp)
				key := MakeKey(kind, obj.Pkg().Path(), "", name.Name)
				pos := b.ld.Fset.Position(name.Pos())
				b.addEntity(ff, &Entity{
					Key: key, Kind: kind,
					PkgPath: obj.Pkg().Path(), PkgName: ff.PkgName,
					Name: name.Name, File: e.Path,
					Line: pos.Line, Col: pos.Column - 1,
					Exported: obj.Exported(), DeclNode: sp,
					Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
					TestFile: ff.InTest, DocTags: parseDocTags(doc),
				})
				b.objectKeys[obj] = key
				if obj.Exported() {
					b.recordSignatureTypes(key, obj.Type())
				}
				b.addSpan(key, e.Path, pos.Line, pos.Line)
			}
		}
	}
}

func valueDoc(g *ast.GenDecl, sp *ast.ValueSpec) string {
	if sp.Doc != nil {
		return sp.Doc.Text()
	}
	if g.Doc != nil {
		return g.Doc.Text()
	}
	return ""
}

func (b *builder) collectTypeSpec(e *loader.FileEntry, ff *FileFacts, g *ast.GenDecl, sp *ast.TypeSpec, info *types.Info) {
	obj := info.Defs[sp.Name]
	tn, ok := obj.(*types.TypeName)
	if !ok || obj == nil || tn.Pkg() != e.Types {
		return
	}
	kind := KindType
	if _, isIface := tn.Type().Underlying().(*types.Interface); isIface && !tn.IsAlias() {
		kind = KindInterface
	}
	key := MakeKey(kind, tn.Pkg().Path(), "", sp.Name.Name)
	doc := typeDoc(g, sp)
	pos := b.ld.Fset.Position(sp.Pos())
	endPos := b.ld.Fset.Position(sp.End())
	b.addEntity(ff, &Entity{
		Key: key, Kind: kind,
		PkgPath: tn.Pkg().Path(), PkgName: ff.PkgName,
		Name: sp.Name.Name, File: e.Path,
		Line: pos.Line, Col: pos.Column - 1,
		Exported: tn.Exported(), DeclNode: sp,
		Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
		TestFile: ff.InTest, DocTags: parseDocTags(doc),
	})
	b.objectKeys[obj] = key
	b.addSpan(key, e.Path, pos.Line, endPos.Line)
	if tn.Exported() {
		if tn.IsAlias() {
			b.recordSignatureTypes(key, types.Unalias(tn.Type()))
		} else {
			b.recordSignatureTypes(key, tn.Type().Underlying())
		}
	}
	if !tn.IsAlias() {
		if kind == KindInterface {
			b.collectInterfaceMethods(e, ff, tn)
		}
		if st := structOf(tn.Type()); st != nil {
			if ent := b.proj.Entity(key); ent != nil && !ff.HasCgo {
				ent.StructSize, ent.OptimalStructSize = computeStructPadding(st)
			}
			b.collectFields(e, ff, sp, tn, st)
			for i := 0; i < st.NumFields(); i++ {
				fld := st.Field(i)
				if !fld.Embedded() {
					continue
				}
				if named, ok := namedOf(fld.Type()); ok && named.Obj() != nil && named.Obj().Pkg() != nil && b.isProjectPkgPath(named.Obj().Pkg().Path()) {
					embKind := KindType
					if _, isIface := named.Underlying().(*types.Interface); isIface {
						embKind = KindInterface
					}
					embKey := MakeKey(embKind, named.Obj().Pkg().Path(), "", named.Obj().Name())
					if !containsKey(b.proj.EmbeddedTypes[key], embKey) {
						b.proj.EmbeddedTypes[key] = append(b.proj.EmbeddedTypes[key], embKey)
					}
				}
			}
		}
	}
}

// typeDoc returns the doc comment text of a type declaration.
func typeDoc(g *ast.GenDecl, sp *ast.TypeSpec) string {
	if sp.Doc != nil {
		return sp.Doc.Text()
	}
	if g.Doc != nil {
		return g.Doc.Text()
	}
	return ""
}

// collectInterfaceMethods registers one entity per explicit interface method.
func (b *builder) collectInterfaceMethods(e *loader.FileEntry, ff *FileFacts, obj *types.TypeName) {
	it, ok := obj.Type().Underlying().(*types.Interface)
	if !ok {
		return
	}
	ifaceKey := MakeKey(KindInterface, obj.Pkg().Path(), "", obj.Name())
	for i := 0; i < it.NumExplicitMethods(); i++ {
		m := it.ExplicitMethod(i)
		key := MakeKey(KindMethod, m.Pkg().Path(), obj.Name(), m.Name())
		mpos := b.ld.Fset.Position(m.Pos())
		if !m.Pos().IsValid() {
			mpos = b.ld.Fset.Position(obj.Pos())
		}
		b.addEntity(ff, &Entity{
			Key: key, Kind: KindMethod,
			PkgPath: m.Pkg().Path(), PkgName: obj.Pkg().Name(),
			Recv: obj.Name(), Name: m.Name(),
			File: e.Path, Line: mpos.Line,
			Exported: m.Exported(), InterfaceMethod: true,
			TestFile: ff.InTest,
		})
		b.objectKeys[m] = key
		b.proj.InterfaceMethods[ifaceKey] = append(b.proj.InterfaceMethods[ifaceKey], key)
	}
}

// collectFields registers the fields of one named struct.
func (b *builder) collectFields(e *loader.FileEntry, ff *FileFacts, sp *ast.TypeSpec, obj *types.TypeName, st *types.Struct) {
	tags := astFieldTags(sp)
	pos := b.ld.Fset.Position(obj.Pos())
	for i := 0; i < st.NumFields(); i++ {
		fld := st.Field(i)
		if fld.Pkg() != obj.Pkg() || fld.Name() == "_" {
			continue
		}
		key := MakeKey(KindField, obj.Pkg().Path(), obj.Name(), fld.Name())
		fk := obj.Pkg().Path() + "\x1f" + fld.Name()
		if !containsKey(b.fieldKeys[fk], key) {
			b.fieldKeys[fk] = append(b.fieldKeys[fk], key)
		}
		fi := &FieldInfo{Struct: obj.Name(), Embedded: fld.Embedded(), Tag: tags[fld.Name()]}
		fi.TagNames = parseTagNames(fi.Tag)
		fpos := b.ld.Fset.Position(fld.Pos())
		if !fld.Pos().IsValid() {
			fpos = pos
		}
		b.addEntity(ff, &Entity{
			Key: key, Kind: KindField,
			PkgPath: obj.Pkg().Path(), PkgName: obj.Pkg().Name(),
			Recv: obj.Name(), Name: fld.Name(),
			File: e.Path, Line: fpos.Line, Col: fpos.Column,
			Exported: fld.Exported(), TestFile: ff.InTest, Field: fi,
		})
		b.objectKeys[fld] = key
		b.addSpan(key, e.Path, fpos.Line, fpos.Line)
	}
}

func astFieldTags(sp *ast.TypeSpec) map[string]string {
	out := map[string]string{}
	st, ok := sp.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return out
	}
	for _, f := range st.Fields.List {
		tag := ""
		if f.Tag != nil {
			if v, err := strconv.Unquote(f.Tag.Value); err == nil {
				tag = v
			}
		}
		for _, n := range f.Names {
			out[n.Name] = tag
		}
		if len(f.Names) == 0 {
			if en := embeddedFieldName(f.Type); en != "" {
				out[en] = tag
			}
		}
	}
	return out
}

func embeddedFieldName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.StarExpr:
		return embeddedFieldName(x.X)
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.IndexExpr:
		return embeddedFieldName(x.X)
	case *ast.IndexListExpr:
		return embeddedFieldName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return ""
}

// ---------------------------------------------------------------------------
// Uses.
// ---------------------------------------------------------------------------

func (b *builder) collectUses(e *loader.FileEntry) {
	info := e.Pkg.TypesInfo
	selfPkgPath := e.Pkg.PkgPath
	writeOnly := collectWriteOnlyIdents(e.Syntax)
	directCalls := collectDirectCallIdents(e.Syntax)
	for ident, obj := range info.Uses {
		pos := b.ld.Fset.Position(ident.Pos())
		if pos.Filename != e.Path {
			continue
		}
		key, ok := b.resolveObjKey(obj)
		if !ok || key == "" {
			continue
		}
		kind := "ident"
		switch o := obj.(type) {
		case *types.Var:
			if o.IsField() {
				kind = "field"
			}
		case *types.Func:
			if sig, ok := o.Type().(*types.Signature); ok && sig.Recv() != nil {
				kind = "method"
			}
			if !directCalls[ident] {
				b.proj.UsedAsFuncVal[key] = true
			}
		case *types.TypeName:
			kind = "type"
		}
		b.recordUse(UseSite{
			Key: key, File: pos.Filename, PkgPath: selfPkgPath,
			Line: pos.Line, Off: pos.Offset, Kind: kind,
			FromTest: e.InTest, SelfPackage: key.Pkg() == selfPkgPath,
			WriteOnly: writeOnly[ident],
		})
	}
	// Positional (unkeyed) struct composite literals like Pair{1, 2} depend on
	// every initialized field's existence to compile, even though no field
	// identifier appears in info.Uses.
	b.collectPositionalStructUses(e, info, selfPkgPath)
	// Field promotion through embedding: the intermediate embedded field is
	// used even though it never appears as an identifier.
	for expr, sel := range info.Selections {
		pos := b.ld.Fset.Position(expr.Pos())
		if pos.Filename != e.Path {
			continue
		}
		// Index() is a path through the receiver's struct, not the selected field's type.
		base := structOf(sel.Recv())
		if base == nil {
			continue
		}
		idx := sel.Index()
		for i := 0; i+1 < len(idx) && base != nil && idx[i] < base.NumFields(); i++ {
			fld := base.Field(idx[i])
			base = structOf(fld.Type())
			if key, ok := b.resolveObjKey(fld); ok {
				b.recordUse(UseSite{
					Key: key, File: pos.Filename, PkgPath: selfPkgPath, Line: pos.Line,
					Kind: "embed", FromTest: e.InTest, SelfPackage: key.Pkg() == selfPkgPath,
				})
			}
		}
	}
}

func (b *builder) collectPositionalStructUses(e *loader.FileEntry, info *types.Info, selfPkgPath string) {
	if e == nil || e.Syntax == nil || info == nil {
		return
	}
	ast.Inspect(e.Syntax, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || len(lit.Elts) == 0 {
			return true
		}
		// Only unkeyed (positional) struct literals omit field identifiers from info.Uses.
		if _, keyed := lit.Elts[0].(*ast.KeyValueExpr); keyed {
			return true
		}
		st := structOf(info.TypeOf(lit))
		if st == nil {
			return true
		}
		pos := b.ld.Fset.Position(lit.Pos())
		for i := 0; i < len(lit.Elts) && i < st.NumFields(); i++ {
			fieldObj := st.Field(i)
			key, ok := b.resolveObjKey(fieldObj)
			if !ok || key == "" {
				continue
			}
			b.recordUse(UseSite{
				Key: key, File: pos.Filename, PkgPath: selfPkgPath,
				Line: pos.Line, Off: pos.Offset, Kind: "field",
				FromTest: e.InTest, SelfPackage: key.Pkg() == selfPkgPath,
				WriteOnly: true,
			})
		}
		return true
	})
}

func (b *builder) recordUse(u UseSite) {
	if u.Key == "" {
		return
	}
	_ = u.Containing()
	if u.File == "" && u.Line == 0 {
		for _, prev := range b.proj.Uses[u.Key] {
			if prev == u {
				return
			}
		}
	}
	b.proj.Uses[u.Key] = append(b.proj.Uses[u.Key], u)
}

// ---------------------------------------------------------------------------
// Spans and self-use suppression.
// ---------------------------------------------------------------------------

// computeTypeSpans extends every named type's span with its own methods'
// spans, so a type whose only "uses" are its receivers reports as unused.
func (b *builder) computeTypeSpans() {
	byType := map[Key][]Key{} // type key -> method keys
	for mKey := range b.methodRecv {
		tKey := MakeKey(KindType, mKey.Pkg(), "", mKey.Container())
		byType[tKey] = append(byType[tKey], mKey)
	}
	for tKey, methods := range byType {
		for _, mKey := range methods {
			for _, sp := range b.proj.EntitySpans[mKey] {
				b.addSpan(tKey, sp.File, sp.StartLine, sp.EndLine)
			}
		}
	}
}

// addSpan records one span of an entity, merging overlaps.
func (b *builder) addSpan(key Key, file string, start, end int) {
	spans := b.proj.EntitySpans[key]
	spans = append(spans, Span{File: file, StartLine: start, EndLine: end})
	b.proj.EntitySpans[key] = spans
}

// insideOwnSpan reports whether a use lies within the declaring entity.
func insideOwnSpan(p *Project, key Key, u UseSite) bool {
	for _, sp := range p.EntitySpans[key] {
		if sp.File == u.File && u.Line >= sp.StartLine && u.Line <= sp.EndLine {
			return true
		}
	}
	return false
}

// LiveUses returns the use sites of an entity that count toward keeping it
// alive: references outside the entity's own declaration, restricted to the
// declaring package for unexported symbols.
func (p *Project) LiveUses(key Key) []UseSite {
	e := p.Entities[key]
	if e == nil {
		return nil
	}
	var out []UseSite
	for _, u := range p.Uses[key] {
		if insideOwnSpan(p, key, u) {
			continue
		}
		if !e.Exported && !u.SelfPackage {
			// Unexported symbols cannot be seen from another package.
			continue
		}
		out = append(out, u)
	}
	return out
}

// ---------------------------------------------------------------------------
// Project-level resolution.
// ---------------------------------------------------------------------------

func (b *builder) resolve() {
	b.creditDirectives()
	b.creditInactiveBuildTagFiles()
	b.creditInterfaces()
	b.creditLoadedInterfaces()
	b.creditReflection()
	b.creditEmbeddedFields()
	b.markEntryPackages()
}

// creditLoadedInterfaces credits the methods a live project type uses to
// satisfy any named interface in the load (standard library, third-party
// module, or project package and its test variant) or error. Code outside
// the module calls these methods with no call site in the repo, for example
// through http.Client.Transport, flag.FlagSet.Var, or a generated gRPC
// registrar, so the interface need not be referenced in the project.
func (b *builder) creditLoadedInterfaces() {
	instConcretes, _ := b.collectInstantiatedTypes()
	byFirst, extMethodSigs := b.interfacesByFirstMethod()
	errIface := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	byFirst["Error"] = append(byFirst["Error"], errIface)
	gormV1 := hasTransitiveModule(b.proj.Module, gormV1Path)
	if !gormV1 {
		for _, pkg := range b.ld.Pkgs {
			if b.ld.IsProjectPkg(pkg) && pkg.Imports[gormV1Path] != nil {
				gormV1 = true
				break
			}
		}
	}
	checkedLen := map[Key]int{}
	credited := map[Key]bool{}
	recordMethod := func(mKey Key) {
		if !credited[mKey] && b.proj.Entity(mKey) != nil {
			credited[mKey] = true
			b.recordUse(UseSite{Key: mKey, Kind: "iface", SelfPackage: true})
		}
	}
	creditPromoted := func(ownerObj *types.TypeName, mset *types.MethodSet, mName string) {
		recordMethod(MakeKey(KindMethod, ownerObj.Pkg().Path(), ownerObj.Name(), mName))
		if mset == nil {
			return
		}
		sel := mset.Lookup(ownerObj.Pkg(), mName)
		if sel == nil {
			sel = mset.Lookup(nil, mName)
		}
		if sel == nil {
			return
		}
		if fn, ok := sel.Obj().(*types.Func); ok {
			if k, ok := b.resolveObjKey(fn); ok {
				recordMethod(k)
			}
		}
		idx := sel.Index()
		if len(idx) >= 2 {
			if st := structOf(ownerObj.Type()); st != nil && idx[0] < st.NumFields() {
				if fKey, ok := b.resolveObjKey(st.Field(idx[0])); ok {
					b.recordUse(UseSite{Key: fKey, Kind: "embed", SelfPackage: true})
				}
			}
		}
	}

	// Mark project interface methods whose name+signature matches an external
	// loaded interface or well-known Go structural interface, so opt-in
	// unused-interface-methods does not flag methods called by external deps.
	b.markExternalInterfaceMethods(extMethodSigs)

	// Every loaded variant: types declared in _test.go files exist only in the
	// test variant's scope, and test files may also attach methods to non-test types.
	for _, pkg := range b.ld.Pkgs {
		if pkg.Types == nil || !b.ld.IsProjectPkg(pkg) {
			continue
		}
		scope := pkg.Types.Scope()
		for _, name := range scope.Names() {
			obj, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || obj.Pkg() != pkg.Types {
				continue
			}
			if _, isIface := obj.Type().Underlying().(*types.Interface); isIface {
				continue
			}
			typeKey := MakeKey(KindType, obj.Pkg().Path(), "", obj.Name())
			if b.proj.Entity(typeKey) == nil {
				continue
			}
			// Only a live type can credit its contract methods.
			if len(b.proj.UsesOf(typeKey)) == 0 && !b.proj.InterfaceSatisfied[typeKey] {
				continue
			}
			mset := types.NewMethodSet(types.NewPointer(obj.Type()))
			if prev, ok := checkedLen[typeKey]; ok && prev >= mset.Len() {
				continue
			}
			checkedLen[typeKey] = mset.Len()
			candidates := append([]types.Type{obj.Type()}, instConcretes[typeKey]...)
			for m := 0; m < mset.Len(); m++ {
				mObj := mset.At(m).Obj()
				mName := mObj.Name()
				if fn, ok := mObj.(*types.Func); ok {
					if sig, ok := fn.Type().(*types.Signature); ok &&
						(isWellKnownStructuralMethod(mName, sig) || (gormV1 && isGormV1Hook(mName, sig))) {
						creditPromoted(obj, mset, mName)
					}
				}
				for _, it := range byFirst[mName] {
					if !satisfiesAny(candidates, it) {
						continue
					}
					for i := 0; i < it.NumMethods(); i++ {
						creditPromoted(obj, mset, it.Method(i).Name())
					}
					if it == errIface {
						for _, em := range []string{"Unwrap", "Is", "As"} {
							creditPromoted(obj, mset, em)
						}
					}
				}
			}
			if matchSortInterface(mset) {
				for _, sm := range []string{"Len", "Less", "Swap"} {
					creditPromoted(obj, mset, sm)
				}
			}
			if matchFlagValue(mset) {
				for _, fm := range []string{"String", "Set"} {
					creditPromoted(obj, mset, fm)
				}
			}
		}
	}
}

func (b *builder) markExternalInterfaceMethods(extMethodSigs map[string][]*types.Signature) {
	for ifaceKey, mKeys := range b.proj.InterfaceMethods {
		t, ok := b.projectType(ifaceKey.Pkg(), ifaceKey.Name())
		if !ok {
			continue
		}
		it, ok := t.Underlying().(*types.Interface)
		if !ok {
			continue
		}
		for i := 0; i < it.NumExplicitMethods(); i++ {
			m := it.ExplicitMethod(i)
			sig, ok := m.Type().(*types.Signature)
			if !ok {
				continue
			}
			mKey := MakeKey(KindMethod, m.Pkg().Path(), ifaceKey.Name(), m.Name())
			if !containsKey(mKeys, mKey) {
				continue
			}
			if isWellKnownStructuralMethod(m.Name(), sig) {
				b.proj.ExternalIfaceMethods[mKey] = true
				continue
			}
			for _, extSig := range extMethodSigs[m.Name()] {
				if types.Identical(sig, extSig) {
					b.proj.ExternalIfaceMethods[mKey] = true
					break
				}
			}
		}
	}
}

// satisfies reports whether T or *T implements the interface it.
func satisfies(T types.Type, it *types.Interface) bool {
	if it == nil || !it.IsMethodSet() || it.NumMethods() == 0 {
		return false
	}
	return types.Implements(T, it) || types.Implements(types.NewPointer(T), it)
}

func satisfiesAny(ts []types.Type, it *types.Interface) bool {
	for _, t := range ts {
		if satisfies(t, it) {
			return true
		}
	}
	return false
}

func (b *builder) collectInstantiatedTypes() (concretes map[Key][]types.Type, ifaces map[Key][]*types.Interface) {
	if !b.instCollected {
		b.instConcretes = map[Key][]types.Type{}
		b.instIfaces = map[Key][]*types.Interface{}
		b.instSeen = map[Key]map[string]bool{}
		for _, pkg := range b.ld.Pkgs {
			if pkg.TypesInfo == nil || !b.ld.IsProjectPkg(pkg) {
				continue
			}
			b.recordInstantiatedTypes(pkg.TypesInfo)
		}
		b.instCollected = true
	}
	return b.instConcretes, b.instIfaces
}

func (b *builder) recordInstantiatedTypes(info *types.Info) {
	if info == nil {
		return
	}
	visited := map[types.Type]bool{}
	var add func(t types.Type, depth int)
	add = func(t types.Type, depth int) {
		if t == nil || depth > 3 {
			return
		}
		t = types.Unalias(t)
		if ptr, ok := t.(*types.Pointer); ok {
			t = types.Unalias(ptr.Elem())
		}
		if visited[t] {
			return
		}
		switch u := t.(type) {
		case *types.Signature:
			visited[t] = true
			if p := u.Params(); p != nil {
				for i := 0; i < p.Len(); i++ {
					add(p.At(i).Type(), depth+1)
				}
			}
			if r := u.Results(); r != nil {
				for i := 0; i < r.Len(); i++ {
					add(r.At(i).Type(), depth+1)
				}
			}
			return
		case *types.Slice:
			add(u.Elem(), depth+1)
			return
		case *types.Array:
			add(u.Elem(), depth+1)
			return
		case *types.Chan:
			add(u.Elem(), depth+1)
			return
		case *types.Map:
			add(u.Key(), depth+1)
			add(u.Elem(), depth+1)
			return
		case *types.Interface:
			if u.IsMethodSet() && u.NumMethods() > 0 {
				sig := u.String()
				if !b.inlineIfaceSeen[sig] {
					b.inlineIfaceSeen[sig] = true
					b.inlineIfaces = append(b.inlineIfaces, u)
				}
			}
			return
		}
		named, ok := t.(*types.Named)
		if !ok || named.TypeArgs().Len() == 0 {
			return
		}
		visited[t] = true
		for i := 0; i < named.TypeArgs().Len(); i++ {
			add(named.TypeArgs().At(i), depth+1)
		}
		origObj := named.Origin().Obj()
		if origObj == nil || origObj.Pkg() == nil {
			return
		}
		sig := named.String()
		if it, isIface := named.Underlying().(*types.Interface); isIface {
			key := MakeKey(KindInterface, origObj.Pkg().Path(), "", origObj.Name())
			if _, ok := b.proj.InterfaceMethods[key]; ok {
				if b.instSeen[key] == nil {
					b.instSeen[key] = map[string]bool{}
				}
				if !b.instSeen[key][sig] {
					b.instSeen[key][sig] = true
					b.instIfaces[key] = append(b.instIfaces[key], it)
				}
				return
			}
			// Instantiated external generic interface (e.g. ext.Repository[K, V]).
			if it.IsMethodSet() && it.NumMethods() > 0 && !b.extInstSeen[sig] {
				b.extInstSeen[sig] = true
				b.extInstIfaces = append(b.extInstIfaces, it)
			}
			return
		}
		key := MakeKey(KindType, origObj.Pkg().Path(), "", origObj.Name())
		if _, ok := b.proj.Entities[key]; !ok {
			return
		}
		if b.instSeen[key] == nil {
			b.instSeen[key] = map[string]bool{}
		}
		if !b.instSeen[key][sig] {
			b.instSeen[key][sig] = true
			b.instConcretes[key] = append(b.instConcretes[key], named)
		}
	}
	for _, inst := range info.Instances {
		add(inst.Type, 0)
	}
	for _, tv := range info.Types {
		add(tv.Type, 0)
	}
}

// interfacesByFirstMethod indexes every named interface in the loaded packages
// and their import closure by its first method name. A type can only satisfy
// an interface whose first method it has, so this keeps the scan cheap.
// Dependency packages are not in ld.Pkgs; they hang off the Imports of each
// loaded package, and indirect export-data dependencies are completed via
// ld.CompleteTypes so interfaces like fmt.Stringer remain visible.
func (b *builder) interfacesByFirstMethod() (map[string][]*types.Interface, map[string][]*types.Signature) {
	out := map[string][]*types.Interface{}
	extMethodSigs := map[string][]*types.Signature{}
	seenPkg := map[*packages.Package]bool{}
	seenTypes := map[*types.Package]bool{}
	seenIface := map[*types.Interface]bool{}
	seenInlineSig := map[string]bool{}
	recordExtMethods := func(it *types.Interface) {
		for i := 0; i < it.NumMethods(); i++ {
			m := it.Method(i)
			if sig, ok := m.Type().(*types.Signature); ok {
				extMethodSigs[m.Name()] = append(extMethodSigs[m.Name()], sig)
			}
		}
	}
	var walk func(p *packages.Package)
	walk = func(p *packages.Package) {
		if p == nil || seenPkg[p] {
			return
		}
		seenPkg[p] = true
		isProj := b.ld.IsProjectPkg(p)
		tp := p.Types
		if !isProj {
			tp = b.ld.CompleteTypes(p)
		}
		if tp != nil && !seenTypes[tp] {
			seenTypes[tp] = true
			scope := tp.Scope()
			inlineSeen := map[types.Type]bool{}
			for _, name := range scope.Names() {
				obj := scope.Lookup(name)
				if !isProj && !obj.Exported() {
					continue
				}
				switch o := obj.(type) {
				case *types.TypeName:
					if it, ok := o.Type().Underlying().(*types.Interface); ok && it.IsMethodSet() && it.NumMethods() > 0 && !seenIface[it] {
						seenIface[it] = true
						first := it.Method(0).Name()
						out[first] = append(out[first], it)
						if !isProj {
							recordExtMethods(it)
						}
					}
					if !isProj {
						collectInlineInterfaces(o.Type().Underlying(), 0, inlineSeen, out, seenInlineSig)
						if named, ok := o.Type().(*types.Named); ok {
							for i := 0; i < named.NumMethods(); i++ {
								if m := named.Method(i); m.Exported() {
									collectInlineInterfaces(m.Type(), 0, inlineSeen, out, seenInlineSig)
								}
							}
						}
					}
				case *types.Func:
					if !isProj {
						collectInlineInterfaces(o.Type(), 0, inlineSeen, out, seenInlineSig)
					}
				case *types.Var:
					if !isProj {
						collectInlineInterfaces(o.Type(), 0, inlineSeen, out, seenInlineSig)
					}
				}
			}
		}
		for _, dep := range p.Imports {
			walk(dep)
		}
	}
	for _, p := range b.ld.Pkgs {
		walk(p)
	}
	for _, it := range b.extInstIfaces {
		if it != nil && it.IsMethodSet() && it.NumMethods() > 0 && !seenIface[it] {
			seenIface[it] = true
			out[it.Method(0).Name()] = append(out[it.Method(0).Name()], it)
			recordExtMethods(it)
		}
	}
	for _, it := range b.inlineIfaces {
		if it != nil && it.IsMethodSet() && it.NumMethods() > 0 {
			sig := it.String()
			if !seenInlineSig[sig] {
				seenInlineSig[sig] = true
				out[it.Method(0).Name()] = append(out[it.Method(0).Name()], it)
			}
		}
	}
	return out, extMethodSigs
}

// creditInterfaces keeps an interface and its contract alive when the
// interface is referenced, embedded by another used interface, or implemented
// by a project type.
func (b *builder) creditInterfaces() {
	used := map[Key]bool{}
	for key, uses := range b.proj.Uses {
		if key.KindOf() != KindInterface {
			continue
		}
		for _, u := range uses {
			if u.Kind != "iface" && !insideOwnSpan(b.proj, key, u) {
				used[key] = true
				break
			}
		}
	}
	// Embedding closure over project interfaces.
	for changed := true; changed; {
		changed = false
		for key := range used {
			for _, emb := range b.embeddedInterfaces(key) {
				if _, ok := b.proj.InterfaceMethods[emb]; ok && !used[emb] {
					used[emb] = true
					changed = true
				}
			}
		}
	}
	implementors := b.interfaceImplementors(used)
	for key := range implementors {
		used[key] = true
	}
	for key := range used {
		b.proj.InterfaceSatisfied[key] = true
		for _, mKey := range b.proj.InterfaceMethods[key] {
			b.recordUse(UseSite{Key: mKey, Kind: "iface", SelfPackage: true})
		}
	}
	// Implementor methods are callable through the interface, so credit them
	// (resolving promoted methods declared on embedded structs as well).
	for ifaceKey, types_ := range implementors {
		sigs := b.interfaceMethodNames(ifaceKey)
		for _, typeKey := range types_ {
			var mset *types.MethodSet
			var ownerPkg *types.Package
			var ownerType types.Type
			if pt, ok := b.projectType(typeKey.Pkg(), typeKey.Name()); ok {
				ownerType = pt
				mset = types.NewMethodSet(types.NewPointer(pt))
				if named, ok := namedOf(pt); ok && named.Obj() != nil {
					ownerPkg = named.Obj().Pkg()
				}
			}
			for name := range sigs {
				mKey := MakeKey(KindMethod, typeKey.Pkg(), typeKey.Name(), name)
				if _, ok := b.proj.Entities[mKey]; ok {
					b.recordUse(UseSite{Key: mKey, Kind: "iface", SelfPackage: true})
				}
				if mset != nil {
					sel := mset.Lookup(ownerPkg, name)
					if sel == nil {
						sel = mset.Lookup(nil, name)
					}
					if sel != nil {
						if fn, ok := sel.Obj().(*types.Func); ok {
							if k, ok := b.resolveObjKey(fn); ok && k != mKey {
								b.recordUse(UseSite{Key: k, Kind: "iface", SelfPackage: true})
							}
						}
						idx := sel.Index()
						if len(idx) >= 2 && ownerType != nil {
							if st := structOf(ownerType); st != nil && idx[0] < st.NumFields() {
								if fKey, ok := b.resolveObjKey(st.Field(idx[0])); ok {
									b.recordUse(UseSite{Key: fKey, Kind: "embed", SelfPackage: true})
								}
							}
						}
					}
				}
			}
		}
	}
}

func (b *builder) embeddedInterfaces(ifaceKey Key) []Key {
	t, ok := b.projectType(ifaceKey.Pkg(), ifaceKey.Name())
	if !ok {
		return nil
	}
	it, ok := t.Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var out []Key
	for i := 0; i < it.NumEmbeddeds(); i++ {
		if named, ok := namedOf(it.EmbeddedType(i)); ok && named.Obj().Pkg() != nil {
			out = append(out, MakeKey(KindInterface, named.Obj().Pkg().Path(), "", named.Obj().Name()))
		}
	}
	return out
}

func (b *builder) interfaceMethodNames(ifaceKey Key) map[string]bool {
	out := map[string]bool{}
	t, ok := b.projectType(ifaceKey.Pkg(), ifaceKey.Name())
	if !ok {
		return out
	}
	it, ok := t.Underlying().(*types.Interface)
	if !ok {
		return out
	}
	for i := 0; i < it.NumMethods(); i++ {
		out[it.Method(i).Name()] = true
	}
	return out
}

// interfaceImplementors returns, per candidate interface, the project named
// types that satisfy it (including concrete and interface generic instantiations).
func (b *builder) interfaceImplementors(used map[Key]bool) map[Key][]Key {
	out := map[Key][]Key{}
	instConcretes, instIfaces := b.collectInstantiatedTypes()
	candidates := map[Key][]*types.Interface{}
	for key := range b.proj.InterfaceMethods {
		t, ok := b.projectType(key.Pkg(), key.Name())
		if !ok {
			continue
		}
		if it, ok := t.Underlying().(*types.Interface); ok && it.IsMethodSet() && it.NumMethods() > 0 {
			candidates[key] = append(candidates[key], it)
		}
		for _, instIt := range instIfaces[key] {
			if instIt.IsMethodSet() && instIt.NumMethods() > 0 {
				candidates[key] = append(candidates[key], instIt)
			}
		}
	}
	if len(candidates) == 0 {
		return out
	}
	for _, pkg := range b.ld.Pkgs {
		if pkg.Types == nil || !b.ld.IsProjectPkg(pkg) {
			continue
		}
		scope := pkg.Types.Scope()
		names := scope.Names()
		for _, name := range names {
			obj, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || obj.Pkg() != pkg.Types {
				continue
			}
			if _, isIface := obj.Type().Underlying().(*types.Interface); isIface {
				continue
			}
			typeKey := MakeKey(KindType, obj.Pkg().Path(), "", obj.Name())
			if _, exists := b.proj.Entities[typeKey]; !exists {
				continue
			}
			// Only a type that is itself live can credit an interface.
			if len(b.proj.LiveUses(typeKey)) == 0 && !b.proj.InterfaceSatisfied[typeKey] {
				continue
			}
			concreteTypes := append([]types.Type{obj.Type()}, instConcretes[typeKey]...)
			for ifaceKey, ifaceList := range candidates {
				if ifaceKey.Pkg() == obj.Pkg().Path() && ifaceKey.Name() == obj.Name() {
					continue
				}
				matched := false
				for _, it := range ifaceList {
					if satisfiesAny(concreteTypes, it) {
						matched = true
						break
					}
				}
				if matched {
					out[ifaceKey] = append(out[ifaceKey], typeKey)
				}
			}
		}
	}
	return out
}

func (b *builder) projectType(pkgPath, name string) (types.Type, bool) {
	for _, pkg := range b.ld.Pkgs {
		if pkg.PkgPath != pkgPath || pkg.Types == nil {
			continue
		}
		obj, ok := pkg.Types.Scope().Lookup(name).(*types.TypeName)
		if !ok {
			return nil, false
		}
		return obj.Type(), true
	}
	return nil, false
}

// reflectCodecs marshal structs by reflection, which makes their tagged
// fields reachable at runtime.
var reflectCodecs = map[string]bool{
	"encoding/json":    true,
	"encoding/xml":     true,
	"encoding/gob":     true,
	"gopkg.in/yaml.v3": true,
	"gopkg.in/yaml.v2": true,
	"reflect":          true,
}

var reflectFuncs = map[string]bool{
	"Marshal": true, "MarshalIndent": true, "Unmarshal": true,
	"NewDecoder": true, "NewEncoder": true, "Encode": true, "Decode": true,
	"TypeOf": true, "ValueOf": true, "DeepEqual": true,
}

func (b *builder) scanReflectCalls(entry *loader.FileEntry) {
	if entry == nil || entry.Syntax == nil || entry.Pkg == nil || entry.Pkg.TypesInfo == nil {
		return
	}
	info := entry.Pkg.TypesInfo
	ast.Inspect(entry.Syntax, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, isSel := call.Fun.(*ast.SelectorExpr)
		if !isSel {
			return true
		}
		obj := info.Uses[sel.Sel]
		if obj == nil || obj.Pkg() == nil {
			return true
		}
		if !isReflectiveExternalCall(obj, sel.Sel.Name) {
			return true
		}
		b.proj.ReflectivePkgs[entry.Pkg.PkgPath] = true
		for _, arg := range call.Args {
			if t := info.TypeOf(arg); t != nil {
				b.creditFieldsOf(t, entry.Pkg.PkgPath)
			}
		}
		return true
	})
}

func (b *builder) creditReflection() {
	if !b.reflectScanned {
		for _, entry := range b.ld.Files {
			if !b.ld.IsProjectPkg(entry.Pkg) {
				continue
			}
			b.scanReflectCalls(entry)
		}
		b.reflectScanned = true
	}
	hasAnyReflectPkg := len(b.proj.ReflectivePkgs) > 0
	seen := map[Key]bool{}
	for _, pkg := range b.ld.Pkgs {
		if pkg.Types == nil || !b.ld.IsProjectPkg(pkg) {
			continue
		}
		scope := pkg.Types.Scope()
		for _, name := range scope.Names() {
			obj, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || obj.Pkg() != pkg.Types {
				continue
			}
			st, ok := obj.Type().Underlying().(*types.Struct)
			if !ok {
				continue
			}
			typeKey := MakeKey(KindType, obj.Pkg().Path(), "", obj.Name())
			if seen[typeKey] {
				continue
			}
			seen[typeKey] = true
			if b.proj.Entity(typeKey) == nil {
				continue
			}
			if len(b.proj.LiveUses(typeKey)) == 0 && !b.proj.InterfaceSatisfied[typeKey] {
				continue
			}
			hasKnownTag := false
			hasAnyTag := false
			for i := 0; i < st.NumFields(); i++ {
				fld := st.Field(i)
				tag := st.Tag(i)
				if hasKnownReflectTag(tag) {
					hasKnownTag = true
					break
				}
				if hasAnyReflectPkg {
					fKey := MakeKey(KindField, obj.Pkg().Path(), obj.Name(), fld.Name())
					if ent := b.proj.Entity(fKey); ent != nil && ent.Field != nil && len(ent.Field.TagNames) > 0 {
						hasAnyTag = true
					}
				}
			}
			if hasKnownTag || (hasAnyReflectPkg && hasAnyTag) {
				b.creditFieldsOf(obj.Type(), obj.Pkg().Path())
			}
		}
	}
}

// creditEmbeddedFields keeps an embedded field of a live struct when the
// field promotes a method into the struct's method set. That is how a struct
// satisfies an interface without naming the field: a gRPC server embeds its
// Unimplemented*Server, a test double embeds the interface it fakes. Removing
// the field breaks the build, so it is not dead the way an unread field is.
func (b *builder) creditEmbeddedFields() {
	seen := map[Key]bool{}
	for _, pkg := range b.ld.Pkgs {
		if pkg.Types == nil || !b.ld.IsProjectPkg(pkg) {
			continue
		}
		scope := pkg.Types.Scope()
		for _, name := range scope.Names() {
			obj, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || obj.Pkg() != pkg.Types {
				continue
			}
			st, ok := obj.Type().Underlying().(*types.Struct)
			if !ok {
				continue
			}
			typeKey := MakeKey(KindType, obj.Pkg().Path(), "", obj.Name())
			if seen[typeKey] || b.proj.Entity(typeKey) == nil {
				continue
			}
			seen[typeKey] = true
			if len(b.proj.LiveUses(typeKey)) == 0 {
				continue
			}
			mset := types.NewMethodSet(types.NewPointer(obj.Type()))
			for i := 0; i < mset.Len(); i++ {
				idx := mset.At(i).Index()
				if len(idx) < 2 {
					continue // declared on the struct itself
				}
				fKey := MakeKey(KindField, obj.Pkg().Path(), obj.Name(), st.Field(idx[0]).Name())
				if b.proj.Entity(fKey) != nil {
					// Contained by the struct, so the field is only as live as it.
					b.recordUse(UseSite{Key: fKey, Kind: "embed", SelfPackage: true, ContainingKey: typeKey})
				}
			}
			// Embedded external structs/interfaces (e.g., gorm.Model,
			// metav1.ObjectMeta, protoimpl.MessageState) contribute schema/wire
			// fields or markers even when they promote zero methods.
			for i := 0; i < st.NumFields(); i++ {
				fld := st.Field(i)
				if !fld.Embedded() {
					continue
				}
				named, ok := namedOf(fld.Type())
				if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
					continue
				}
				if b.isProjectPkgPath(named.Obj().Pkg().Path()) {
					continue
				}
				fKey := MakeKey(KindField, obj.Pkg().Path(), obj.Name(), fld.Name())
				if b.proj.Entity(fKey) != nil {
					b.recordUse(UseSite{Key: fKey, Kind: "embed", SelfPackage: true, ContainingKey: typeKey})
				}
			}
		}
	}
}

// creditFieldsOf marks the fields of a reflect-reached type used. Reflection
// can populate a whole struct tree from one marshal or unmarshal call, so the
// credit recurses through nested named struct types. Only exported fields are
// credited, because encoding/json and yaml ignore unexported ones.
func (b *builder) creditFieldsOf(t types.Type, viaPkg string) {
	b.creditRecurse(t, viaPkg, map[*types.Named]bool{}, 0)
}

func (b *builder) creditRecurse(t types.Type, viaPkg string, seen map[*types.Named]bool, depth int) {
	if depth > 6 || t == nil {
		return
	}
	for {
		if alias, ok := t.(*types.Alias); ok {
			if key, ok := b.resolveObjKey(alias.Obj()); ok {
				b.recordUse(UseSite{Key: key, Kind: "tag", SelfPackage: true})
			}
			t = types.Unalias(alias)
			continue
		}
		switch x := t.(type) {
		case *types.Pointer:
			t = x.Elem()
			continue
		case *types.Slice:
			t = x.Elem()
			continue
		case *types.Array:
			t = x.Elem()
			continue
		case *types.Map:
			b.creditRecurse(x.Key(), viaPkg, seen, depth+1)
			t = x.Elem()
			continue
		case *types.Chan:
			t = x.Elem()
			continue
		}
		break
	}
	switch x := t.(type) {
	case *types.Named:
		if seen[x] {
			return
		}
		seen[x] = true
		if key, ok := b.resolveObjKey(x.Obj()); ok {
			b.recordUse(UseSite{Key: key, Kind: "tag", SelfPackage: true})
		}
		// Instantiated generic named types (e.g., exthttp.Response[MyDTO]):
		// recurse into concrete type arguments before jumping to the generic origin.
		for i := 0; i < x.TypeArgs().Len(); i++ {
			b.creditRecurse(x.TypeArgs().At(i), viaPkg, seen, depth+1)
		}
		// An alias or instantiated type resolves to the referenced named type.
		obj := x.Obj()
		if obj.Type() != x {
			b.creditRecurse(obj.Type(), viaPkg, seen, depth)
			return
		}
		if st, ok := x.Underlying().(*types.Struct); ok {
			b.creditStructFields(st, viaPkg)
			for i := 0; i < st.NumFields(); i++ {
				b.creditRecurse(st.Field(i).Type(), viaPkg, seen, depth+1)
			}
		}
	case *types.Struct:
		b.creditStructFields(x, viaPkg)
		for i := 0; i < x.NumFields(); i++ {
			b.creditRecurse(x.Field(i).Type(), viaPkg, seen, depth+1)
		}
	}
}

// creditStructFields records a reflective use of every exported field not
// explicitly excluded by struct tags (e.g. `json:"-"`).
func (b *builder) creditStructFields(st *types.Struct, viaPkg string) {
	b.proj.ReflectivePkgs[viaPkg] = true
	for i := 0; i < st.NumFields(); i++ {
		fld := st.Field(i)
		if isTagExcluded(st.Tag(i)) {
			continue
		}
		if !fld.Exported() {
			// Go's encoding/json and other codecs serialize exported fields
			// promoted through unexported embedded structs.
			if !fld.Embedded() || !structHasExportedSerializableField(fld.Type(), nil) {
				continue
			}
		}
		if key, ok := b.resolveObjKey(fld); ok {
			b.recordUse(UseSite{Key: key, Kind: "tag", SelfPackage: true})
		}
	}
}

// markEntryPackages flags main packages as reachability roots. The Go rule is
// the package *name* main (plus a main function), not the last path element:
// module/foo/cmd can be a library named cmd, and module/cmd/bar can be main.
func (b *builder) markEntryPackages() {
	for _, entry := range b.proj.Files {
		if entry.InTest {
			continue
		}
		if entry.PkgName == "main" {
			b.proj.EntryPkgs[entry.PkgPath] = true
		}
	}
}

// addEntity registers one entity. The declaration with a body wins for
// methods declared once, and duplicates (same name across files) keep first.
func (b *builder) addEntity(ff *FileFacts, e *Entity) {
	if e == nil || e.Key == "" {
		return
	}
	if e.Exported && e.DeclNode != nil && len(e.PrivateTypeCandidates) == 0 {
		e.PrivateTypeCandidates = extractPrivateTypeCandidates(e.DeclNode)
	}
	if existing, ok := b.proj.Entities[e.Key]; ok {
		if existing.Func != nil && existing.Func.Node != nil && existing.Func.Node.Body == nil &&
			e.Func != nil && e.Func.Node != nil && e.Func.Node.Body != nil {
			b.proj.Entities[e.Key] = e
		}
		return
	}
	b.proj.Entities[e.Key] = e
	if ff != nil {
		ff.Entities = append(ff.Entities, e.Key)
	}
}

// collectDeclSyntax collects top-level entities from AST when type info is not
// loaded (e.g. fast syntax-only runs for dupes, list, and architecture).
func (b *builder) collectDeclSyntax(e *loader.FileEntry, ff *FileFacts, decl ast.Decl) {
	pkgPath := e.Pkg.PkgPath
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Name == nil {
			return
		}
		kind := KindFunc
		recv := ""
		if d.Recv != nil && len(d.Recv.List) > 0 {
			kind = KindMethod
			recv = embeddedFieldName(d.Recv.List[0].Type)
		}
		key := MakeKey(kind, pkgPath, recv, d.Name.Name)
		pos := b.ld.Fset.Position(d.Pos())
		endPos := b.ld.Fset.Position(d.End())
		fi := &FuncInfo{
			Node: d, Loc: endPos.Line - pos.Line + 1,
			RecvTypeName: recv,
			IsTest:       ff.InTest && isTestName(d.Name.Name),
			IsInit:       d.Name.Name == "init",
			IsMain:       kind == KindFunc && d.Name.Name == "main" && ff.PkgName == "main",
		}
		if d.Type != nil {
			if d.Type.Params != nil {
				fi.Params = d.Type.Params.NumFields()
			}
			if d.Type.Results != nil {
				fi.Results = d.Type.Results.NumFields()
			}
		}
		if d.Body != nil {
			fi.Body = d.Body
			fi.BodyLoc = b.ld.Fset.Position(d.Body.End()).Line - pos.Line + 1
			cx := ComputeComplexity(b.ld.Fset, d)
			fi.Cyclomatic = cx.Cyclomatic
			fi.Cognitive = cx.Cognitive
			fi.Statements = cx.Statements
		}
		doc := ""
		if d.Doc != nil {
			doc = d.Doc.Text()
		}
		b.addEntity(ff, &Entity{
			Key: key, Kind: kind,
			PkgPath: pkgPath, PkgName: ff.PkgName,
			Recv: recv, Name: d.Name.Name,
			File: e.Path, Line: pos.Line, Col: pos.Column - 1,
			Exported: ast.IsExported(d.Name.Name), DeclNode: d,
			Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
			TestFile: ff.InTest, Func: fi, DocTags: parseDocTags(doc),
		})
		if kind == KindMethod {
			b.methodRecv[key] = recv
		}
		b.addSpan(key, e.Path, pos.Line, endPos.Line)
	case *ast.GenDecl:
		switch d.Tok {
		case token.TYPE:
			for _, spec := range d.Specs {
				sp, ok := spec.(*ast.TypeSpec)
				if !ok || sp.Name == nil {
					continue
				}
				kind := KindType
				if _, isIface := sp.Type.(*ast.InterfaceType); isIface {
					kind = KindInterface
				}
				key := MakeKey(kind, pkgPath, "", sp.Name.Name)
				doc := typeDoc(d, sp)
				pos := b.ld.Fset.Position(sp.Pos())
				endPos := b.ld.Fset.Position(sp.End())
				b.addEntity(ff, &Entity{
					Key: key, Kind: kind,
					PkgPath: pkgPath, PkgName: ff.PkgName,
					Name: sp.Name.Name, File: e.Path,
					Line: pos.Line, Col: pos.Column - 1,
					Exported: ast.IsExported(sp.Name.Name), DeclNode: sp,
					Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
					TestFile: ff.InTest, DocTags: parseDocTags(doc),
				})
				b.addSpan(key, e.Path, pos.Line, endPos.Line)
			}
		case token.CONST, token.VAR:
			for _, spec := range d.Specs {
				sp, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				kind := KindVar
				if d.Tok == token.CONST {
					kind = KindConst
				}
				doc := valueDoc(d, sp)
				for _, name := range sp.Names {
					if name == nil || name.Name == "_" {
						continue
					}
					key := MakeKey(kind, pkgPath, "", name.Name)
					pos := b.ld.Fset.Position(name.Pos())
					b.addEntity(ff, &Entity{
						Key: key, Kind: kind,
						PkgPath: pkgPath, PkgName: ff.PkgName,
						Name: name.Name, File: e.Path,
						Line: pos.Line, Col: pos.Column - 1,
						Exported: ast.IsExported(name.Name), DeclNode: sp,
						Doc: doc, Deprecated: strings.Contains(doc, "Deprecated:"),
						TestFile: ff.InTest, DocTags: parseDocTags(doc),
					})
					b.addSpan(key, e.Path, pos.Line, pos.Line)
				}
			}
		}
	}
}

func extractPrivateTypeCandidates(decl ast.Node) []string {
	var exprs []ast.Expr
	typeParams := map[string]bool{}
	collectTypeParams := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, fld := range fl.List {
			for _, nm := range fld.Names {
				if nm != nil {
					typeParams[nm.Name] = true
				}
			}
		}
	}
	switch node := decl.(type) {
	case *ast.FuncDecl:
		if node.Type != nil {
			collectTypeParams(node.Type.TypeParams)
			if node.Type.Params != nil {
				for _, fld := range node.Type.Params.List {
					exprs = append(exprs, fld.Type)
				}
			}
			if node.Type.Results != nil {
				for _, fld := range node.Type.Results.List {
					exprs = append(exprs, fld.Type)
				}
			}
		}
	case *ast.TypeSpec:
		collectTypeParams(node.TypeParams)
		if st, ok := node.Type.(*ast.StructType); ok && st.Fields != nil {
			for _, fld := range st.Fields.List {
				isExp := len(fld.Names) == 0
				for _, name := range fld.Names {
					if name.IsExported() {
						isExp = true
						break
					}
				}
				if isExp {
					exprs = append(exprs, fld.Type)
				}
			}
		} else {
			exprs = append(exprs, node.Type)
		}
	case *ast.ValueSpec:
		if node.Type != nil {
			exprs = append(exprs, node.Type)
		}
	}
	var out []string
	for _, expr := range exprs {
		WalkTypeExprIdents(expr, func(name string) {
			if !ast.IsExported(name) && !typeParams[name] {
				out = append(out, name)
			}
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

func (b *builder) rel(abs string) string {
	if b.proj.Module.Dir != "" && strings.HasPrefix(abs, b.proj.Module.Dir+"/") {
		return strings.ReplaceAll(strings.TrimPrefix(abs, b.proj.Module.Dir+"/"), `\`, "/")
	}
	return strings.ReplaceAll(abs, `\`, "/")
}

func structOf(t types.Type) *types.Struct {
	for t != nil {
		t = types.Unalias(t)
		switch x := t.(type) {
		case *types.Pointer:
			t = x.Elem()
		case *types.Named:
			t = x.Underlying()
		case *types.Struct:
			return x
		default:
			return nil
		}
	}
	return nil
}

func namedOf(t types.Type) (*types.Named, bool) {
	for t != nil {
		t = types.Unalias(t)
		switch x := t.(type) {
		case *types.Pointer:
			t = x.Elem()
		case *types.Named:
			return x, true
		default:
			return nil, false
		}
	}
	return nil, false
}

func namedTypeName(t types.Type) string {
	if n, ok := namedOf(t); ok {
		return n.Obj().Name()
	}
	return "unknown"
}

func isTestName(name string) bool {
	for _, p := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func parseDocTags(doc string) map[string]bool {
	if doc == "" || !strings.Contains(doc, "@") {
		return nil
	}
	var out map[string]bool
	for len(doc) > 0 {
		var line string
		if nl := strings.IndexByte(doc, '\n'); nl >= 0 {
			line = doc[:nl]
			doc = doc[nl+1:]
		} else {
			line = doc
			doc = ""
		}
		line = strings.TrimSpace(line)
		if len(line) > 1 && line[0] == '@' {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] != "@" {
				if out == nil {
					out = map[string]bool{}
				}
				out[fields[0]] = true
			}
		}
	}
	return out
}

var structTagRe = regexp.MustCompile(`(\w+):"([^"]*)"`)

func parseTagNames(tag string) []string {
	var out []string
	for _, m := range structTagRe.FindAllStringSubmatch(tag, -1) {
		val := m[2]
		if val == "" || val == "-" {
			continue
		}
		name := strings.Split(val, ",")[0]
		if name == "" {
			// Options-only tags such as `json:",omitempty"` or `yaml:",inline"`
			// serialize under the Go field name via this codec key.
			out = append(out, m[1])
			continue
		}
		if name != "-" {
			out = append(out, name)
		}
	}
	return out
}

// isTagExcluded reports whether a struct field's tag explicitly excludes the
// field from serialization (`json:"-"`, `yaml:"-"`, etc.) and declares no
// active serialization tag.
func isTagExcluded(tag string) bool {
	if tag == "" {
		return false
	}
	matches := structTagRe.FindAllStringSubmatch(tag, -1)
	if len(matches) == 0 {
		return false
	}
	sawDash := false
	for _, m := range matches {
		if m[2] == "-" {
			sawDash = true
			continue
		}
		return false
	}
	return sawDash
}

func countLines(data []byte) int {
	s := string(data)
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

var _ = token.NoPos

func containsKey(list []Key, k Key) bool {
	for _, x := range list {
		if x == k {
			return true
		}
	}
	return false
}
