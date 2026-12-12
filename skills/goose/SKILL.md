---
name: goose
description: Analyze and remediate Go codebase issues using goose (dead code, Go correctness/concurrency/leak/security checks, architecture boundaries, complexity/CRAP health, and code duplication) via CLI or MCP.
---

# Goose — Go Codebase Intelligence & Remediation Skill

Use `goose` whenever inspecting, auditing, cleaning up, or refactoring a Go repository. `goose` combines `go/packages` + `go/types` + AST static analysis across four engines:
1. **`dead-code`**: Unused files, exports, unexported symbols, types, fields, methods, interface methods, params/receivers, `go.mod` dependencies, plus Go correctness, concurrency, resource-leak, struct-padding, feature-flag, and security checks.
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
- `goose_check_all` — Run all 4 engines (`dead-code`, `architecture`, `health`, `dupes`) in a single shared pass.
- `goose_dead_code`, `goose_architecture`, `goose_health`, `goose_dupes`, `goose_audit` — Run individual engines.
- `goose_trace` — Trace symbol liveness (`path/to/file.go:Symbol`) before deleting.
- `goose_fix` — Preview (`dry_run: true`) or apply (`dry_run: false`) safe auto-removals with `go build` rollback verification (requires clean git tree unless `force: true`).
- `goose_explain` — Get detailed rule explanations and remediation steps.

### Via CLI
```bash
# Default invocation runs all 4 engines (dead-code, architecture, health, dupes) in one pass
goose --format json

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
goose fix --yes          # requires clean git worktree; pass --force if dirty
```
`goose fix --yes` automatically runs `go build ./...` after applying edits and rolls back every edit if compilation fails.

### Step 4: Fix Semantic Go Correctness, Concurrency, Leak, and Security Issues
These findings require targeted code edits (opt-in rules can be enabled in `.gooserc.json`):

| Rule / Kind | Default | What is wrong | How to correct it |
|---|---|---|---|
| `nil-error-interface` | `warn` | Returning a typed `nil` pointer (`var p *MyErr; if cond { p = &MyErr{} }; return p`) as an `error`/interface produces a non-nil interface (`err != nil` is `true`). | Guard with `if p == nil { return nil }` before returning, or return literal `nil`. |
| `context-leak` | `warn` | `context.WithCancel` / `WithTimeout` / `WithDeadline` called without invoking or returning `cancel`. | Add `defer cancel()` immediately after creating the derived context. |
| `unclosed-body` | `warn` | `*http.Response.Body` or `*sql.Rows` is never closed. | After checking `if err != nil`, add `defer resp.Body.Close()` (or `defer rows.Close()`). |
| `defer-in-loop` | `warn` | `defer` inside a `for`/`range` loop retains resources until function exit. | Extract the loop body into a helper function (or closure) so `defer` runs per iteration, or close explicitly. |
| `copylocks` | `warn` | Passing or receiving `sync.Mutex`, `sync.WaitGroup`, `sync.Once`, `sync.Map`, or `sync.Cond` by value. | Use a pointer receiver `(s *Struct)` or pass a pointer parameter (`*sync.Mutex`). |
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
| `complexity-cyclomatic` / `complexity-cognitive` / `complexity-crap` | `error` | Function exceeds complexity or CRAP threshold. | Extract branches/loops into focused helpers and add tests (`--coverage coverage.out`). |
| `duplicated-code` / `diverged-clone-sibling` | `warn`/`off` | Duplicated logic blocks or a clone sibling modified without updating its sibling. | Extract shared logic into a parameterized helper function. |
| `weakened-tests` / `added-suppression` / `test-only-branch` / `added-dependency` | `warn`/`off` | Audit PR hygiene warnings: skipped/removed test assertions, newly added suppressions, `testing.Testing()` branches in prod code, or new direct `go.mod` requires. | Restore test coverage, fix instead of suppressing, remove test branches from prod code, or justify new dependencies. |

### Step 5: Suppress Intentional Findings Cleanly
When a symbol or pattern is intentionally kept (e.g. plugin hook, external ABI, cgo callback), add a suppression comment with a rationale:
```go
// goose-ignore-next-line unused-export -- called by external plugin loader
func RegisterPlugin() {}
```
Do not leave unused suppressions behind (`goose` reports them as `stale-suppressions`).

### Step 6: Verify Clean State
Re-run `goose` and `go test ./...` to confirm zero unintended issues and passing tests.
