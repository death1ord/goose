---
name: goose
description: Analyze and remediate Go codebase issues using goose (dead code, Go correctness/concurrency/leak/security checks, algorithmic & data-structure optimization rules, pprof hot-path weighting, architecture boundaries, complexity/CRAP health, and code duplication) via CLI or MCP.
---

# Goose — Go Codebase Intelligence & Remediation Skill

Use `goose` whenever inspecting, auditing, optimizing, cleaning up, or refactoring a Go repository. `goose` combines `go/packages` + `go/types` + AST static analysis across four engines:
1. **`dead-code`**: Unused files, exports, unexported symbols, types, fields, methods, interface methods, params/receivers, `go.mod` dependencies, Go correctness/concurrency/leak/struct-padding/security checks, plus **18 algorithmic & data-structure optimization rules** (with optional pprof hot-path weighting).
2. **`architecture`**: Import cycles, boundary zone violations, `deep-import`, and declarative rule-pack policy violations.
3. **`health`**: Cyclomatic/cognitive complexity, CRAP scores, git-churn hotspots, coverage gaps (`untested-file`, `untested-export`), and 0–100 health score.
4. **`dupes`**: Token-level code duplication (`clone-groups`) and `diverged-clone-sibling`.

---

## 1. How to Invoke Goose

### Via MCP (`goose mcp`)
Configure the MCP server in your agent settings:
```json
{
  "mcpServers": {
    "goose": {
      "command": "goose",
      "args": ["mcp"]
    }
  }
}
```
Available MCP tools:
- `goose_check_all` — Run all 4 engines (`dead-code`, `architecture`, `health`, `dupes`) in a single shared pass. Accepts optional `polyrepo` (hybrid library+cmd roots), `consumers` (comma-separated dirs/globs of external consumer checkouts, e.g. `'../*'`), and `pprof` (comma-separated CPU/heap `.pb.gz` profiles) to weight findings by runtime hotness.
- `goose_dead_code` — Run dead-code, Go correctness, and algorithmic/data-structure optimization checks (accepts `polyrepo`, `consumers`, and `pprof`).
- `goose_health` — Compute complexity, CRAP scores, hotspots, coverage gaps, and 0–100 score (accepts `polyrepo`, `consumers`, and `pprof`).
- `goose_architecture`, `goose_dupes`, `goose_audit` — Run individual engines (`goose_audit` accepts `polyrepo` and `consumers`).
- `goose_trace` — Trace symbol liveness (`path/to/file.go:Symbol`) before deleting (accepts `polyrepo` and `consumers`).
- `goose_fix` — Preview (`dry_run: true`) or apply (`dry_run: false`) safe auto-removals with `go build` + test-compile + nested-module rollback verification (requires clean git tree unless `force: true`; non-`internal` exports are protected unless `fix_exports: true`).
- `goose_explain` — Get detailed rule explanations and remediation steps.

### Via CLI
```bash
# Default invocation runs all 4 engines (dead-code, architecture, health, dupes) in one pass
goose --format json

# Hybrid polyrepo mode (repos exporting public packages alongside cmd/ binaries)
goose --polyrepo --format json

# Exact polyrepo public API derived from local consumer checkouts (replaces --polyrepo blanket)
goose --polyrepo --consumers '../*' --format json

# Weight findings with CPU / heap pprof profiles (escalates >=1% cumulative hot-path warns to error)
goose --pprof cpu.prof --mem-profile mem.prof --format json

# Filter engines on bare invocation
goose --skip dupes --format json
goose --only dead-code --format json

# Individual engines
goose dead-code --format json
goose architecture --format json
goose health --score --coverage-gaps --format json
goose dupes --format json

# PR / branch quality gate against base ref
goose audit --base origin/main --format json
```

---

## 2. Agent Remediation Workflow

Follow this exact order when fixing findings reported by `goose`:

### Step 1: Run `goose --format json` (or `goose_check_all`)
Inspect the JSON envelope:
- Top-level counts & metadata: `total_issues`, `summary`, `next_steps`.
- Findings are grouped into top-level hyphenated plural arrays by category (e.g., `unused-files`, `unused-exports`, `unused-unexporteds`, `unused-fields`, `unused-methods`, `context-leaks`, `unclosed-bodies`, `boundary-violations`, `complexity-findings`, `clone-groups`).
- Each finding object includes `path`, `line`, `col`, `finding_id`, `effective_severity`, category-specific fields (e.g. `symbol`, `package_name`, `specifier`), and optional `actions[]` (`type`, `description`, `auto_fixable`).

### Step 2: Trace Suspicious Symbols Before Deleting
If an exported or unexported symbol looks like it might be used via reflection, codegen, or build tags, trace it first:
```bash
goose dead-code --trace internal/pkg/file.go:SymbolName
```

### Step 3: Auto-Fix Mechanical Dead Code with `goose fix`
Do **not** manually delete dozens of unused declarations by hand when `auto_fixable: true`. Let `goose fix` remove them AST-safely and verify the build:
```bash
goose fix --dry-run
goose fix --yes                # requires clean git worktree; pass --force if dirty
goose fix --yes --fix-exports  # opt in to removing exported symbols/files outside internal/ and main
```
`goose fix --yes` automatically runs `go build ./...` and compiles the tests (`go list -test -export ./...`) after applying edits, then rolls back the edits to any file that breaks compilation and keeps the rest. By default, exported symbols and files outside `internal/` and `main` packages are marked `auto_fixable: false` to protect downstream polyrepo consumers; pass `--fix-exports` (or MCP `fix_exports: true`) only after confirming no external callers depend on them.

### Step 4: Fix Semantic Go Correctness, Concurrency, Leak, and Security Issues
These findings require targeted code edits (opt-in rules can be enabled in `.gooserc.json`):

| Rule / Kind | Default | What is wrong | How to correct it |
|---|---|---|---|
| `nil-error-interface` | `warn` | Returning a typed `nil` pointer (`var p *MyErr; if cond { p = &MyErr{} }; return p`) as an `error`/interface produces a non-nil interface (`err != nil` is `true`). | Guard with `if p == nil { return nil }` before returning, or return literal `nil`. |
| `context-leak` | `warn` | `context.WithCancel` / `WithTimeout` / `WithDeadline` called without invoking or returning `cancel`. | Add `defer cancel()` immediately after creating the derived context. |
| `unclosed-body` | `warn` | `*http.Response.Body` or `*sql.Rows` is never closed. | After checking `if err != nil`, add `defer resp.Body.Close()` (or `defer rows.Close()`). |
| `defer-in-loop` | `warn` | `defer` inside a `for`/`range` loop retains resources until function exit. | Extract the loop body into a helper function (or closure) so `defer` runs per iteration, or close explicitly. |
| `copylocks` | `warn` | Passing or receiving `sync.Mutex`, `sync.WaitGroup`, `sync.Once`, `sync.Map`, or `sync.Cond` by value. | Use a pointer receiver `(s *Struct)` or pass a pointer parameter (`*sync.Mutex`). |
| `indirect-dependencies` | `warn` | A module imported directly by the project is listed in `go.mod` only with `// indirect`. | Run `go mod tidy` to promote the require to direct. |
| `can-be-unexported` | `off` | Exported symbol is only used inside its own declaring package. | Rename `Foo` -> `foo` across its declaring package to shrink public API surface. |
| `unused-parameters` / `unused-receivers` | `off` | Function parameter or named method receiver is never read in the body. | Rename unused parameter/receiver to `_` or drop unused internal parameter. |
| `unused-interface-methods` | `off` | A method declared on a live interface has 0 call sites across the project. | Remove the method from the interface definition and any now-dead implementations. |
| `write-only-fields` / `write-only-variables` | `off` | Struct field or package variable is written/initialized but never read. | Wire up the missing read (if a bug) or remove the field/variable and its writes. |
| `struct-padding` | `off` | Struct field ordering wastes 64-bit alignment padding. | Reorder fields from largest alignment (8-byte pointers/slices/`int64`) down to smallest (`bool`/`uint8`). |
| `private-type-leaks` | `off` | Exported function/method signature exposes an unexported type. | Export the type or return an interface / exported DTO instead. |
| `deprecated-exports-in-use` | `off` | Live code calls an export marked `// Deprecated:`. | Migrate call sites to the replacement API noted in the deprecation comment. |
| `security-sink` | `off` | Dynamic string concatenation in SQL query or `os/exec.Command`, or `tls.Config{InsecureSkipVerify: true}`. | Parameterize SQL queries, pass discrete args to `exec.Command`, and enforce TLS verification. |
| `secrets-in-code` | `off` | Hardcoded API key, private key, or credential literal in source. | Move the secret to environment variables or a secret manager. |
| `feature-flags` / `stale-feature-flags` | `off` | Feature flag check matches configured SDK/env patterns or `flags.stale` entries. | Remove dead branches for retired flags listed in `flags.stale`. |
| `circular-dependencies` / `boundary-violation` / `deep-import` | `error`/`off` | Package import violates architecture zones, creates a cycle, or reaches below a package root. | Move shared interfaces/types to a lower layer or depend on consumer-side interfaces. |
| `complexity-cyclomatic` / `complexity-cognitive` / `complexity-crap` | `warn` | Function exceeds complexity or CRAP threshold (without `--coverage`, CRAP alone raises no finding). | Extract branches/loops into focused helpers and add tests (`--coverage coverage.out`). |
| `duplicated-code` / `diverged-clone-sibling` | `warn`/`off` | Duplicated logic blocks or a clone sibling modified without updating its sibling. | Extract shared logic into a parameterized helper function. |
| `weakened-tests` / `added-suppression` / `test-only-branch` / `added-dependency` | `warn`/`off` | Audit PR hygiene warnings: skipped/removed test assertions, newly added suppressions, `testing.Testing()` branches in prod code, or new direct `go.mod` requires. | Restore test coverage, fix instead of suppressing, remove test branches from prod code, or justify new dependencies. |

### Step 5: Fix Algorithmic & Data-Structure Optimization Findings
`goose` runs 18 AST + `go/types` optimization checks (11 high-signal rules default to `warn`, 7 micro-optimization rules default to `off` and can be enabled in `.gooserc.json`). When `--pprof` / `--cpu-profile` / `--mem-profile` (or MCP `pprof`) is supplied, findings carry `pprof_flat_pct`, `pprof_cum_pct`, and `hot_path: true`, and any `warn` on a >= 1% cumulative hot path is escalated to `error` — fix hot-path findings first!

| Rule / Kind | Default | What is wrong | How to correct it |
|---|---|---|---|
| `linear-search-in-loop` | `warn` | `slices.Contains`/`Index`, `sort.Search`-like scan, or nested equality scan inside an outer loop (O(N*M)). | Pre-index the inner slice into a `map[K]struct{}` or `map[K]V` before the loop. |
| `slice-prepend-in-loop` | `warn` | `s = append([]T{x}, s...)` or `slices.Insert(s, 0, x)` inside a loop (O(N^2) shifts). | `append` to the tail and call `slices.Reverse(s)` after the loop, or use a ring buffer / deque. |
| `slice-queue-shift` | `warn` | Queue pop via `q = q[1:]` in a loop without zeroing evicted element (retains pointers/memory) or `copy(q, q[1:])` O(N) shift per pop. | Zero evicted slot (`var zero T; q[0] = zero; q = q[1:]`), use a head index + periodic compaction, or a circular ring buffer. |
| `sort-in-loop` | `warn` | `sort.Slice`/`sort.Sort`/`slices.Sort` called on an outer-scope slice inside a loop (O(N^2 log N)). | Sort once after the loop, or maintain a `container/heap` priority queue if incremental top-K/min is needed. |
| `string-concat-in-loop` | `warn` | `s += ...` string concatenation inside a loop (O(N^2) allocations). | Accumulate into a `strings.Builder` (with `Grow` if size is known) or `strings.Join`. |
| `compile-in-loop` | `warn` | `regexp.Compile`/`MustCompile`/`MatchString` or `template.New`/`Parse` called inside a loop. | Hoist compiled `*regexp.Regexp` or `*template.Template` to package scope or before the loop. |
| `bad-sync-pool` | `warn` | `pool.Put(val)` boxes a non-pointer value (allocating on every Put) or returns an uncapped `*bytes.Buffer` (retaining huge backing arrays). | Store pointers (`*T`) in `sync.Pool`, and reject buffers above a size cap (e.g. `if buf.Cap() <= 64<<10 { pool.Put(buf) }`). |
| `lock-held-across-io` | `warn` | Blocking network/disk I/O or `time.Sleep` executed while holding a `sync.Mutex`/`RWMutex`. | Copy needed state under the lock, release `mu.Unlock()`, perform the I/O, then re-lock only to commit results. |
| `exponential-recursion` | `warn` | Function makes 2+ recursive self-calls in one expression without memoization (O(2^N)). | Add a memoization map/slice or convert to bottom-up dynamic programming / iteration. |
| `json-roundtrip-clone` | `warn` | Deep-cloning a value via `json.Marshal` + `json.Unmarshal` back into the same Go type. | Write an explicit `Clone()` method, use `slices.Clone`/`maps.Clone`, or copy fields directly. |
| `rwmutex-never-rlocked` | `warn` | A `sync.RWMutex` is locked exclusively (`Lock`) with zero `RLock` calls anywhere in the package. | Replace with `sync.Mutex` (smaller, faster) or switch read-only paths to `RLock`/`RUnlock`. |
| `sort-for-extremum` | `off` | Sorting a slice only to read `[0]` or `[len(s)-1]` (O(N log N) instead of O(N)). | Use `slices.Min`/`slices.Max`, `slices.MinFunc`/`MaxFunc`, or a single linear scan. |
| `unpreallocated-collection` | `off` | Slice/map populated unconditionally in a known-length `range` loop without initial capacity. | Allocate with `make([]T, 0, len(src))` or `make(map[K]V, len(src))`. |
| `bytes-string-conv-in-loop` | `off` | Repeated `strings.*(string(b))` or `bytes.*([]byte(s))` conversion inside a loop. | Use the matching `bytes.*` or `strings.*` function directly, or hoist the conversion outside the loop. |
| `range-val-copy` | `off` | Ranging by value (`for _, v := range items`) copies >= 128 bytes per element on every iteration. | Iterate by index (`for i := range items { v := &items[i] ... }`). |
| `reflect-equal-comparable` | `off` | `reflect.DeepEqual` used on comparable types, slices, or maps. | Use `==`, `slices.Equal`, or `maps.Equal`. |
| `unbounded-goroutine-loop` | `off` | Spawning `go ...` inside a `range` loop without a semaphore, worker pool, or `errgroup.SetLimit`. | Bound concurrency with `errgroup.SetLimit(n)`, a buffered semaphore channel, or fixed workers. |
| `map-bool-set` | `off` | Local `map[K]bool` set that only ever stores `true`. | Use `map[K]struct{}` to avoid storing a value byte per entry. |

### Step 6: Suppress Intentional Findings Cleanly
When a symbol or pattern is intentionally kept (e.g. plugin hook, external ABI, cgo callback), add a suppression comment with a rationale:
```go
// goose-ignore-next-line unused-export -- called by external plugin loader
func RegisterPlugin() {}
```
Do not leave unused suppressions behind (`goose` reports them as `stale-suppressions`).

### Step 7: Verify Clean State
Re-run `goose` and `go test ./...` to confirm zero unintended issues and passing tests.
