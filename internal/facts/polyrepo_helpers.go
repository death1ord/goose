package facts

import (
	"go/ast"
	"go/types"
	"strings"
)

// knownReflectTagKeys lists struct tag keys consumed by Go serialization, ORM,
// config, validation, and wire codecs via reflection (even when the declaring
// package does not directly import encoding/json).
var knownReflectTagKeys = map[string]bool{
	"json":         true,
	"yaml":         true,
	"yml":          true,
	"xml":          true,
	"toml":         true,
	"bson":         true,
	"db":           true,
	"gorm":         true,
	"sql":          true,
	"bun":          true,
	"ent":          true,
	"protobuf":     true,
	"proto":        true,
	"mapstructure": true,
	"validate":     true,
	"binding":      true,
	"env":          true,
	"envconfig":    true,
	"koanf":        true,
	"cbor":         true,
	"msgpack":      true,
	"form":         true,
	"query":        true,
	"header":       true,
	"uri":          true,
	"path":         true,
	"schema":       true,
	"url":          true,
	"hcl":          true,
	"ini":          true,
	"avro":         true,
	"parquet":      true,
	"csv":          true,
	"flag":         true,
	"kong":         true,
	"arg":          true,
	"cli":          true,
	"graphql":      true,
	"gqlgen":       true,
	"redis":        true,
	"dynamo":       true,
	"dynamodbav":   true,
	"firestore":    true,
	"spanner":      true,
	"bigquery":     true,
	"datastore":    true,
	"ch":           true,
	"clickhouse":   true,
}

// hasKnownReflectTag reports whether tag declares at least one active
// (non-"-") key in knownReflectTagKeys.
func hasKnownReflectTag(tag string) bool {
	if tag == "" {
		return false
	}
	for _, m := range structTagRe.FindAllStringSubmatch(tag, -1) {
		if m[2] == "-" {
			continue
		}
		if knownReflectTagKeys[m[1]] {
			return true
		}
	}
	return false
}

// isReflectiveExternalCall reports whether an external function/method call is
// a likely reflection-based codec, ORM, validator, or polyrepo wrapper taking
// `any` (e.g., gorm.Find, sqlx.Select, gin.Context.JSON, httpx.WriteJSON).
func isReflectiveExternalCall(obj types.Object, fnName string) bool {
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	pkgPath := obj.Pkg().Path()
	if reflectCodecs[pkgPath] && reflectFuncs[fnName] {
		return true
	}
	if extendedReflectCodecs[pkgPath] {
		return true
	}
	// External wrapper function taking `any`/`interface{}` with a codec-like name.
	sig, ok := obj.Type().(*types.Signature)
	if !ok || !sigHasEmptyInterfaceParam(sig) {
		return false
	}
	return isReflectiveWrapperName(fnName)
}

var extendedReflectCodecs = map[string]bool{
	"google.golang.org/protobuf/encoding/protojson": true,
	"google.golang.org/protobuf/proto":              true,
	"github.com/goccy/go-json":                      true,
	"github.com/bytedance/sonic":                    true,
	"github.com/json-iterator/go":                   true,
	"github.com/mailru/easyjson":                    true,
	"sigs.k8s.io/yaml":                              true,
	"github.com/BurntSushi/toml":                    true,
	"github.com/pelletier/go-toml":                  true,
	"github.com/pelletier/go-toml/v2":               true,
	"go.mongodb.org/mongo-driver/bson":              true,
	"go.mongodb.org/mongo-driver/v2/bson":           true,
	"github.com/vmihailenco/msgpack":                true,
	"github.com/vmihailenco/msgpack/v5":             true,
	"github.com/fxamacker/cbor/v2":                  true,
	"github.com/mitchellh/mapstructure":             true,
	"github.com/go-viper/mapstructure/v2":           true,
	"github.com/spf13/viper":                        true,
	"gorm.io/gorm":                                  true,
	"github.com/jmoiron/sqlx":                       true,
	"github.com/go-playground/validator/v10":        true,
	"github.com/caarlos0/env":                       true,
	"github.com/caarlos0/env/v6":                    true,
	"github.com/caarlos0/env/v10":                   true,
	"github.com/caarlos0/env/v11":                   true,
	"github.com/kelseyhightower/envconfig":          true,
	"github.com/gin-gonic/gin":                      true,
	"github.com/labstack/echo/v4":                   true,
	"github.com/gofiber/fiber/v2":                   true,
	"github.com/google/go-cmp/cmp":                  true,
}

func sigHasEmptyInterfaceParam(sig *types.Signature) bool {
	if sig == nil {
		return false
	}
	params := sig.Params()
	for i := 0; i < params.Len(); i++ {
		t := params.At(i).Type()
		if sl, ok := t.(*types.Slice); ok && sig.Variadic() && i == params.Len()-1 {
			t = sl.Elem()
		}
		if iface, ok := types.Unalias(t).Underlying().(*types.Interface); ok && iface.NumMethods() == 0 && iface.IsMethodSet() {
			return true
		}
	}
	return false
}

func isReflectiveWrapperName(name string) bool {
	switch name {
	case "Marshal", "MarshalIndent", "Unmarshal", "Encode", "Decode",
		"WriteJSON", "ReadJSON", "DecodeJSON", "EncodeJSON", "JSON", "IndentedJSON",
		"XML", "YAML", "TOML", "Bind", "BindJSON", "BindYAML", "BindXML", "BindQuery",
		"ShouldBind", "ShouldBindJSON", "ShouldBindYAML", "ShouldBindQuery", "ShouldBindUri",
		"StructScan", "Select", "SelectContext", "Get", "GetContext",
		"Validate", "Struct", "StructCtx", "Parse", "Process", "DecodeHook",
		"Find", "First", "Take", "Last", "Create", "Save", "Updates", "Scan":
		return true
	}
	for _, pref := range []string{"Marshal", "Unmarshal", "Encode", "Decode", "WriteJSON", "ReadJSON"} {
		if strings.HasPrefix(name, pref) {
			return true
		}
	}
	return false
}

// collectDirectCallIdents returns every *ast.Ident in file that is directly
// invoked as the callee of a *ast.CallExpr (either `fn(...)` or `x.Method(...)`).
// Function/method identifiers NOT in this set are used as function values
// (e.g., callbacks registered with external frameworks/routers).
func collectDirectCallIdents(file *ast.File) map[*ast.Ident]bool {
	out := map[*ast.Ident]bool{}
	if file == nil {
		return out
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun := call.Fun
		for {
			switch x := fun.(type) {
			case *ast.ParenExpr:
				fun = x.X
				continue
			case *ast.IndexExpr:
				fun = x.X
				continue
			case *ast.IndexListExpr:
				fun = x.X
				continue
			case *ast.Ident:
				out[x] = true
			case *ast.SelectorExpr:
				if x.Sel != nil {
					out[x.Sel] = true
				}
			}
			break
		}
		return true
	})
	return out
}

// structHasExportedSerializableField reports whether t's underlying struct
// (directly or through nested embedded structs) exposes at least one exported
// field not excluded by tags (e.g., `json:"-"`). Go's encoding/json and other
// codecs serialize exported fields promoted through unexported embedded structs.
func structHasExportedSerializableField(t types.Type, seen map[*types.Struct]bool) bool {
	st := structOf(t)
	if st == nil {
		return false
	}
	if seen == nil {
		seen = map[*types.Struct]bool{}
	}
	if seen[st] {
		return false
	}
	seen[st] = true
	for i := 0; i < st.NumFields(); i++ {
		fld := st.Field(i)
		if isTagExcluded(st.Tag(i)) {
			continue
		}
		if fld.Exported() {
			return true
		}
		if fld.Embedded() && structHasExportedSerializableField(fld.Type(), seen) {
			return true
		}
	}
	return false
}

// collectInlineInterfaces walks t up to depth and records any non-empty
// anonymous *types.Interface (e.g., `interface{ Unwrap() http.ResponseWriter }`
// or `interface{ Validate() error }`) found in external dependency signatures.
func collectInlineInterfaces(t types.Type, depth int, seen map[types.Type]bool, out map[string][]*types.Interface, seenIface map[string]bool) {
	if t == nil || depth > 3 {
		return
	}
	t = types.Unalias(t)
	if seen[t] {
		return
	}
	switch u := t.(type) {
	case *types.Interface:
		if u.IsMethodSet() && u.NumMethods() > 0 {
			sig := u.String()
			if !seenIface[sig] {
				seenIface[sig] = true
				first := u.Method(0).Name()
				out[first] = append(out[first], u)
			}
		}
	case *types.Pointer:
		collectInlineInterfaces(u.Elem(), depth+1, seen, out, seenIface)
	case *types.Slice:
		collectInlineInterfaces(u.Elem(), depth+1, seen, out, seenIface)
	case *types.Array:
		collectInlineInterfaces(u.Elem(), depth+1, seen, out, seenIface)
	case *types.Chan:
		collectInlineInterfaces(u.Elem(), depth+1, seen, out, seenIface)
	case *types.Map:
		collectInlineInterfaces(u.Key(), depth+1, seen, out, seenIface)
		collectInlineInterfaces(u.Elem(), depth+1, seen, out, seenIface)
	case *types.Signature:
		seen[t] = true
		if params := u.Params(); params != nil {
			for i := 0; i < params.Len(); i++ {
				collectInlineInterfaces(params.At(i).Type(), depth+1, seen, out, seenIface)
			}
		}
		if results := u.Results(); results != nil {
			for i := 0; i < results.Len(); i++ {
				collectInlineInterfaces(results.At(i).Type(), depth+1, seen, out, seenIface)
			}
		}
	case *types.Struct:
		seen[t] = true
		for i := 0; i < u.NumFields(); i++ {
			if u.Field(i).Exported() || u.Field(i).Embedded() {
				collectInlineInterfaces(u.Field(i).Type(), depth+1, seen, out, seenIface)
			}
		}
	}
}

// isWellKnownStructuralMethod reports whether (name, sig) matches a canonical
// Go standard-library or ecosystem structural interface method that types
// frequently implement without importing the interface's declaring package
// (e.g., fmt.Stringer, encoding/json.Marshaler, database/sql.Scanner, io.Closer).
func isWellKnownStructuralMethod(name string, sig *types.Signature) bool {
	if sig == nil {
		return false
	}
	params := sig.Params()
	results := sig.Results()
	pLen := params.Len()
	rLen := results.Len()

	switch name {
	case "String", "GoString":
		return pLen == 0 && rLen == 1 && isBasicKind(results.At(0).Type(), types.String)
	case "Error":
		return pLen == 0 && rLen == 1 && isBasicKind(results.At(0).Type(), types.String)
	case "Unwrap":
		if pLen != 0 || rLen != 1 {
			return false
		}
		rt := results.At(0).Type()
		if isErrorType(rt) {
			return true
		}
		if sl, ok := types.Unalias(rt).(*types.Slice); ok && isErrorType(sl.Elem()) {
			return true
		}
		return false
	case "Is":
		return pLen == 1 && rLen == 1 && isErrorType(params.At(0).Type()) && isBasicKind(results.At(0).Type(), types.Bool)
	case "As":
		return pLen == 1 && rLen == 1 && isEmptyIface(params.At(0).Type()) && isBasicKind(results.At(0).Type(), types.Bool)
	case "MarshalJSON", "MarshalText", "MarshalBinary", "MarshalBSON", "MarshalCBOR", "MarshalMsgpack", "MarshalTOML":
		return pLen == 0 && rLen == 2 && isByteSlice(results.At(0).Type()) && isErrorType(results.At(1).Type())
	case "UnmarshalJSON", "UnmarshalText", "UnmarshalBinary", "UnmarshalBSON", "UnmarshalCBOR", "UnmarshalMsgpack", "UnmarshalTOML":
		return pLen == 1 && rLen == 1 && isByteSlice(params.At(0).Type()) && isErrorType(results.At(0).Type())
	case "AppendText", "AppendBinary":
		return pLen == 1 && rLen == 2 && isByteSlice(params.At(0).Type()) && isByteSlice(results.At(0).Type()) && isErrorType(results.At(1).Type())
	case "MarshalYAML":
		return pLen == 0 && rLen == 2 && isEmptyIface(results.At(0).Type()) && isErrorType(results.At(1).Type())
	case "Scan":
		return pLen == 1 && rLen == 1 && isEmptyIface(params.At(0).Type()) && isErrorType(results.At(0).Type())
	case "Read", "Write":
		return pLen == 1 && rLen == 2 && isByteSlice(params.At(0).Type()) && isBasicKind(results.At(0).Type(), types.Int) && isErrorType(results.At(1).Type())
	case "Close":
		return pLen == 0 && rLen == 1 && isErrorType(results.At(0).Type())
	case "WriteString":
		return pLen == 1 && rLen == 2 && isBasicKind(params.At(0).Type(), types.String) && isBasicKind(results.At(0).Type(), types.Int) && isErrorType(results.At(1).Type())
	case "ReadByte":
		return pLen == 0 && rLen == 2 && isBasicKind(results.At(0).Type(), types.Uint8) && isErrorType(results.At(1).Type())
	case "WriteByte":
		return pLen == 1 && rLen == 1 && isBasicKind(params.At(0).Type(), types.Uint8) && isErrorType(results.At(0).Type())
	case "Seek":
		return pLen == 2 && rLen == 2 && isBasicKind(params.At(0).Type(), types.Int64) && isBasicKind(params.At(1).Type(), types.Int) &&
			isBasicKind(results.At(0).Type(), types.Int64) && isErrorType(results.At(1).Type())
	case "Flush":
		if pLen != 0 {
			return false
		}
		return rLen == 0 || (rLen == 1 && isErrorType(results.At(0).Type()))
	}
	return false
}

const gormV1Path = "github.com/jinzhu/gorm"

// gormV1Hooks are the model methods gorm v1 looks up with
// reflect.Value.MethodByName around create, update, delete and query.
var gormV1Hooks = map[string]bool{
	"BeforeSave": true, "BeforeCreate": true, "AfterCreate": true, "AfterSave": true,
	"BeforeUpdate": true, "AfterUpdate": true, "BeforeDelete": true, "AfterDelete": true,
	"AfterFind": true,
}

func hasTransitiveModule(mod ModuleInfo, target string) bool {
	for _, tm := range mod.TransitiveModules {
		if tm == target {
			return true
		}
	}
	for _, sub := range mod.WorkspaceModules {
		if hasTransitiveModule(sub, target) {
			return true
		}
	}
	return false
}

// isGormV1Hook reports whether name and sig match a hook gorm v1 calls: one of
// gormV1Hooks with no parameter or a *gorm.Scope or *gorm.DB, returning
// nothing or an error.
func isGormV1Hook(name string, sig *types.Signature) bool {
	params, results := sig.Params(), sig.Results()
	if !gormV1Hooks[name] || params.Len() > 1 || results.Len() > 1 ||
		(results.Len() == 1 && !isErrorType(results.At(0).Type())) {
		return false
	}
	if params.Len() == 0 {
		return true
	}
	ptr, ok := types.Unalias(params.At(0).Type()).(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != gormV1Path {
		return false
	}
	return named.Obj().Name() == "Scope" || named.Obj().Name() == "DB"
}

// matchSortInterface checks whether mset satisfies sort.Interface (Len/Less/Swap).
func matchSortInterface(mset *types.MethodSet) bool {
	if mset == nil {
		return false
	}
	var hasLen, hasLess, hasSwap bool
	for i := 0; i < mset.Len(); i++ {
		fn, ok := mset.At(i).Obj().(*types.Func)
		if !ok {
			continue
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok {
			continue
		}
		p, r := sig.Params(), sig.Results()
		switch fn.Name() {
		case "Len":
			hasLen = p.Len() == 0 && r.Len() == 1 && isBasicKind(r.At(0).Type(), types.Int)
		case "Less":
			hasLess = p.Len() == 2 && r.Len() == 1 &&
				isBasicKind(p.At(0).Type(), types.Int) && isBasicKind(p.At(1).Type(), types.Int) &&
				isBasicKind(r.At(0).Type(), types.Bool)
		case "Swap":
			hasSwap = p.Len() == 2 && r.Len() == 0 &&
				isBasicKind(p.At(0).Type(), types.Int) && isBasicKind(p.At(1).Type(), types.Int)
		}
	}
	return hasLen && hasLess && hasSwap
}

// matchFlagValue checks whether mset satisfies flag.Value (String() string + Set(string) error).
func matchFlagValue(mset *types.MethodSet) bool {
	if mset == nil {
		return false
	}
	var hasStr, hasSet bool
	for i := 0; i < mset.Len(); i++ {
		fn, ok := mset.At(i).Obj().(*types.Func)
		if !ok {
			continue
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok {
			continue
		}
		p, r := sig.Params(), sig.Results()
		switch fn.Name() {
		case "String":
			hasStr = p.Len() == 0 && r.Len() == 1 && isBasicKind(r.At(0).Type(), types.String)
		case "Set":
			hasSet = p.Len() == 1 && r.Len() == 1 && isBasicKind(p.At(0).Type(), types.String) && isErrorType(r.At(0).Type())
		}
	}
	return hasStr && hasSet
}

func isBasicKind(t types.Type, k types.BasicKind) bool {
	if t == nil {
		return false
	}
	b, ok := types.Unalias(t).(*types.Basic)
	return ok && b.Kind() == k
}

func isByteSlice(t types.Type) bool {
	if t == nil {
		return false
	}
	sl, ok := types.Unalias(t).(*types.Slice)
	if !ok {
		return false
	}
	b, ok := types.Unalias(sl.Elem()).(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func isErrorType(t types.Type) bool {
	if t == nil {
		return false
	}
	errType := types.Universe.Lookup("error").Type()
	return types.Identical(t, errType)
}

func isEmptyIface(t types.Type) bool {
	if t == nil {
		return false
	}
	it, ok := types.Unalias(t).Underlying().(*types.Interface)
	return ok && it.IsMethodSet() && it.NumMethods() == 0
}

// WalkTypeExprIdents visits every unqualified type-reference identifier inside
// a Go type expression without falsely visiting parameter names, struct field
// names, or interface method names.
func WalkTypeExprIdents(expr ast.Expr, fn func(name string)) {
	if expr == nil {
		return
	}
	switch x := expr.(type) {
	case *ast.Ident:
		fn(x.Name)
	case *ast.SelectorExpr:
		// Qualified external/imported package type (pkg.Type): never a local unexported type.
		return
	case *ast.StarExpr:
		WalkTypeExprIdents(x.X, fn)
	case *ast.ParenExpr:
		WalkTypeExprIdents(x.X, fn)
	case *ast.Ellipsis:
		WalkTypeExprIdents(x.Elt, fn)
	case *ast.ArrayType:
		WalkTypeExprIdents(x.Elt, fn)
	case *ast.MapType:
		WalkTypeExprIdents(x.Key, fn)
		WalkTypeExprIdents(x.Value, fn)
	case *ast.ChanType:
		WalkTypeExprIdents(x.Value, fn)
	case *ast.IndexExpr:
		WalkTypeExprIdents(x.X, fn)
		WalkTypeExprIdents(x.Index, fn)
	case *ast.IndexListExpr:
		WalkTypeExprIdents(x.X, fn)
		for _, idx := range x.Indices {
			WalkTypeExprIdents(idx, fn)
		}
	case *ast.UnaryExpr:
		WalkTypeExprIdents(x.X, fn)
	case *ast.BinaryExpr:
		WalkTypeExprIdents(x.X, fn)
		WalkTypeExprIdents(x.Y, fn)
	case *ast.FuncType:
		if x.Params != nil {
			for _, fld := range x.Params.List {
				WalkTypeExprIdents(fld.Type, fn)
			}
		}
		if x.Results != nil {
			for _, fld := range x.Results.List {
				WalkTypeExprIdents(fld.Type, fn)
			}
		}
	case *ast.StructType:
		if x.Fields != nil {
			for _, fld := range x.Fields.List {
				isExp := len(fld.Names) == 0
				for _, nm := range fld.Names {
					if nm.IsExported() {
						isExp = true
						break
					}
				}
				if isExp {
					WalkTypeExprIdents(fld.Type, fn)
				}
			}
		}
	case *ast.InterfaceType:
		if x.Methods != nil {
			for _, fld := range x.Methods.List {
				if len(fld.Names) == 0 {
					// Embedded interface or type constraint.
					WalkTypeExprIdents(fld.Type, fn)
				} else {
					// Interface method signature: inspect only param/result types, not method name.
					WalkTypeExprIdents(fld.Type, fn)
				}
			}
		}
	}
}

// collectReferencedProjectTypes collects project-local named type/interface
// keys reachable inside t (used for transitive public-API propagation).
func (b *builder) collectReferencedProjectTypes(t types.Type, depth int, seen map[types.Type]bool, out *[]Key, seenKeys map[Key]bool) {
	if t == nil || depth > 5 {
		return
	}
	if alias, ok := t.(*types.Alias); ok {
		if obj := alias.Obj(); obj != nil && obj.Pkg() != nil && b.isProjectPkgPath(obj.Pkg().Path()) {
			k := MakeKey(KindType, obj.Pkg().Path(), "", obj.Name())
			if !seenKeys[k] {
				seenKeys[k] = true
				*out = append(*out, k)
			}
		}
		t = types.Unalias(alias)
	}
	if seen[t] {
		return
	}
	switch u := t.(type) {
	case *types.Named:
		seen[t] = true
		obj := u.Obj()
		if obj != nil && obj.Pkg() != nil && b.isProjectPkgPath(obj.Pkg().Path()) {
			kind := KindType
			if _, isIface := u.Underlying().(*types.Interface); isIface {
				kind = KindInterface
			}
			k := MakeKey(kind, obj.Pkg().Path(), "", obj.Name())
			if !seenKeys[k] {
				seenKeys[k] = true
				*out = append(*out, k)
			}
		}
		for i := 0; i < u.TypeArgs().Len(); i++ {
			b.collectReferencedProjectTypes(u.TypeArgs().At(i), depth+1, seen, out, seenKeys)
		}
	case *types.Pointer:
		b.collectReferencedProjectTypes(u.Elem(), depth+1, seen, out, seenKeys)
	case *types.Slice:
		b.collectReferencedProjectTypes(u.Elem(), depth+1, seen, out, seenKeys)
	case *types.Array:
		b.collectReferencedProjectTypes(u.Elem(), depth+1, seen, out, seenKeys)
	case *types.Chan:
		b.collectReferencedProjectTypes(u.Elem(), depth+1, seen, out, seenKeys)
	case *types.Map:
		b.collectReferencedProjectTypes(u.Key(), depth+1, seen, out, seenKeys)
		b.collectReferencedProjectTypes(u.Elem(), depth+1, seen, out, seenKeys)
	case *types.Signature:
		seen[t] = true
		if p := u.Params(); p != nil {
			for i := 0; i < p.Len(); i++ {
				b.collectReferencedProjectTypes(p.At(i).Type(), depth+1, seen, out, seenKeys)
			}
		}
		if r := u.Results(); r != nil {
			for i := 0; i < r.Len(); i++ {
				b.collectReferencedProjectTypes(r.At(i).Type(), depth+1, seen, out, seenKeys)
			}
		}
	case *types.Struct:
		seen[t] = true
		for i := 0; i < u.NumFields(); i++ {
			fld := u.Field(i)
			if fld.Exported() || fld.Embedded() {
				b.collectReferencedProjectTypes(fld.Type(), depth+1, seen, out, seenKeys)
			}
		}
	case *types.Interface:
		seen[t] = true
		for i := 0; i < u.NumMethods(); i++ {
			b.collectReferencedProjectTypes(u.Method(i).Type(), depth+1, seen, out, seenKeys)
		}
	}
}
