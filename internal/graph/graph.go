// Package graph models package-level import relationships: reachability from
// entry packages (used for unused-file analysis) and import cycles (used by
// the architecture analysis).
package graph

import (
	"sort"
	"strings"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
)

// Graph is the project's package import graph.
type Graph struct {
	Pkg *facts.Project
	// Imports maps a package path to the project paths it imports.
	Imports map[string][]string
	// ImportedBy maps a package path to the project paths that import it.
	ImportedBy map[string][]string
	// NonTestImports is Imports without the edges that only _test.go files
	// add: the graph go build sees.
	NonTestImports map[string][]string
	// Packages lists every project package path.
	Packages []string
	// External lists import paths outside the module.
	External map[string]bool
}

// Build constructs the package import graph.
func Build(p *facts.Project) *Graph {
	g := &Graph{Pkg: p, Imports: map[string][]string{}, ImportedBy: map[string][]string{}, NonTestImports: map[string][]string{}, External: map[string]bool{}}
	present := map[string]bool{}
	for _, ff := range p.Files {
		if !present[ff.PkgPath] {
			present[ff.PkgPath] = true
			g.Packages = append(g.Packages, ff.PkgPath)
		}
	}
	sort.Strings(g.Packages)
	seenEdge := map[[2]string]bool{}
	seenNonTest := map[[2]string]bool{}
	for _, ff := range p.Files {
		for _, imp := range ff.Imports {
			if !present[imp.Path] {
				g.External[imp.Path] = true
				continue
			}
			if imp.Path == ff.PkgPath {
				continue
			}
			edge := [2]string{ff.PkgPath, imp.Path}
			if !ff.InTest && !seenNonTest[edge] {
				seenNonTest[edge] = true
				g.NonTestImports[ff.PkgPath] = append(g.NonTestImports[ff.PkgPath], imp.Path)
			}
			if seenEdge[edge] {
				continue
			}
			seenEdge[edge] = true
			g.Imports[ff.PkgPath] = append(g.Imports[ff.PkgPath], imp.Path)
			g.ImportedBy[imp.Path] = append(g.ImportedBy[imp.Path], ff.PkgPath)
		}
	}
	return g
}

// EntryPackages returns root packages: those with a main function, the public
// packages of library modules, plus any matching a config entry glob.
func (g *Graph) EntryPackages(cfg *config.Config) []string {
	roots := map[string]bool{}
	for pkg := range g.Pkg.EntryPkgs {
		roots[pkg] = true
	}
	for _, pkgs := range g.LibraryModules(cfg) {
		for _, pkg := range pkgs {
			roots[pkg] = true
		}
	}
	addPatterns := func(patterns []string) {
		var negs []string
		for _, pattern := range patterns {
			if strings.HasPrefix(pattern, "!") {
				negs = append(negs, strings.TrimPrefix(pattern, "!"))
				continue
			}
			for _, pkg := range g.Packages {
				if pattern == pkg || config.MatchPath(pattern, pkg) {
					roots[pkg] = true
				}
			}
			if g.Pkg != nil {
				for _, ff := range g.Pkg.Files {
					if !ff.InTest && config.MatchPath(pattern, ff.Rel) {
						roots[ff.PkgPath] = true
					}
				}
			}
		}
		for _, neg := range negs {
			for pkg := range roots {
				if g.Pkg != nil && g.Pkg.EntryPkgs[pkg] {
					continue
				}
				if neg == pkg || config.MatchPath(neg, pkg) {
					delete(roots, pkg)
				}
			}
			if g.Pkg != nil {
				for _, ff := range g.Pkg.Files {
					if !ff.InTest && !g.Pkg.EntryPkgs[ff.PkgPath] && config.MatchPath(neg, ff.Rel) {
						delete(roots, ff.PkgPath)
					}
				}
			}
		}
	}
	addPatterns(cfg.Entry)
	addPatterns(cfg.PublicPackages)
	var out []string
	for pkg := range roots {
		out = append(out, pkg)
	}
	sort.Strings(out)
	return out
}

// LibraryModules maps each module (go.mod or go.work member) that has no primary
// main package (or runs with polyrepo mode enabled) to its non-internal public
// packages. Auxiliary main packages under examples/, tools/, scripts/, or hack/
// do not disable library detection. Other modules import a library's API, so
// these packages are entry roots unless publicPackages is explicitly set.
func (g *Graph) LibraryModules(cfg *config.Config) map[string][]string {
	if cfg != nil && (len(cfg.PublicPackages) > 0 || len(cfg.Consumers) > 0) {
		return nil
	}
	mods := []string{g.Pkg.Module.Path}
	for _, m := range g.Pkg.Module.WorkspaceModules {
		mods = append(mods, m.Path)
	}
	// moduleOf returns the longest module path owning pkg, or "" when none
	// does; packages of no known module keep the old behavior.
	moduleOf := func(pkg string) string {
		best := ""
		for _, m := range mods {
			if len(m) > len(best) && (pkg == m || strings.HasPrefix(pkg, m+"/")) {
				best = m
			}
		}
		return best
	}
	hasMain := map[string]bool{}
	for pkg := range g.Pkg.EntryPkgs {
		mod := moduleOf(pkg)
		if mod != "" && isAuxiliaryMainPkg(mod, pkg) {
			continue
		}
		hasMain[mod] = true
	}
	polyrepo := cfg != nil && cfg.Polyrepo
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, ff := range g.Pkg.Files {
		pkg := ff.PkgPath
		if ff.InTest || seen[pkg] || strings.Contains("/"+pkg+"/", "/internal/") {
			continue
		}
		seen[pkg] = true
		mod := moduleOf(pkg)
		if mod == "" {
			continue
		}
		if !hasMain[mod] {
			if ff.PkgName != "main" {
				out[mod] = append(out[mod], pkg)
			}
		} else if polyrepo && ff.PkgName != "main" && !isCmdOrAuxiliaryPkg(mod, pkg) {
			out[mod] = append(out[mod], pkg)
		}
	}
	return out
}

func isAuxiliaryMainPkg(mod, pkg string) bool {
	rel := strings.TrimPrefix(pkg, mod+"/")
	if rel == pkg || rel == "" {
		return false
	}
	seg := rel
	if i := strings.IndexByte(seg, '/'); i >= 0 {
		seg = seg[:i]
	}
	switch seg {
	case "examples", "example", "_examples", "tools", "scripts", "hack":
		return true
	}
	return false
}

func isCmdOrAuxiliaryPkg(mod, pkg string) bool {
	if isAuxiliaryMainPkg(mod, pkg) {
		return true
	}
	rel := strings.TrimPrefix(pkg, mod+"/")
	if rel == pkg || rel == "" {
		return false
	}
	return rel == "cmd" || strings.HasPrefix(rel, "cmd/")
}

// ReachablePackages returns the transitive import closure from the roots and
// extra. With tests, every package that has a _test.go file is a root too: go
// test runs it.
func (g *Graph) ReachablePackages(cfg *config.Config, tests bool, extra ...string) map[string]bool {
	reached := map[string]bool{}
	var stack []string
	push := func(pkg string) {
		if !reached[pkg] {
			reached[pkg] = true
			stack = append(stack, pkg)
		}
	}
	for _, pkg := range append(g.EntryPackages(cfg), extra...) {
		push(pkg)
	}
	edges := g.NonTestImports
	if tests {
		edges = g.Imports
		for _, ff := range g.Pkg.Files {
			if ff.InTest {
				push(ff.PkgPath)
			}
		}
	}
	for len(stack) > 0 {
		pkg := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, dep := range edges[pkg] {
			if !reached[dep] {
				reached[dep] = true
				stack = append(stack, dep)
			}
		}
	}
	return reached
}

// IsTestPkg reports whether every file of a package is a test file.
func (g *Graph) IsTestPkg(pkg string) bool {
	sawFile := false
	for _, ff := range g.Pkg.Files {
		if ff.PkgPath != pkg {
			continue
		}
		sawFile = true
		if !ff.InTest {
			return false
		}
	}
	return sawFile
}

// Cycles returns every import cycle among project packages, each as a sorted
// list of package paths forming the loop. It follows NonTestImports only: a
// test binary adds one package's _test.go files, so test edges of different
// packages never meet in one build.
func (g *Graph) Cycles() [][]string {
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := map[string]int{}
	var stack []string
	index := map[string]int{}
	var found [][]string
	seenRoot := map[string]bool{}

	var visit func(pkg string)
	visit = func(pkg string) {
		color[pkg] = gray
		index[pkg] = len(stack)
		stack = append(stack, pkg)
		for _, dep := range g.NonTestImports[pkg] {
			switch color[dep] {
			case white:
				visit(dep)
			case gray:
				cycle := append([]string{}, stack[index[dep]:]...)
				key := cycleKey(cycle)
				if !seenRoot[key] {
					seenRoot[key] = true
					found = append(found, cycle)
				}
			}
		}
		stack = stack[:len(stack)-1]
		delete(index, pkg)
		color[pkg] = black
	}
	for _, pkg := range g.Packages {
		if color[pkg] == white {
			visit(pkg)
		}
	}
	sortCycles(found)
	return found
}

func cycleKey(cycle []string) string {
	c := append([]string{}, cycle...)
	sort.Strings(c)
	return strings.Join(c, "\x1f") + "\x1f"
}

func sortCycles(all [][]string) {
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if len(a) != len(b) {
			return len(a) < len(b)
		}
		for k := range a {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return false
	})
}
