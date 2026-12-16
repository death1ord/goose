<p align="center">
  <img src="docs/assets/banner.png" alt="goose — Codebase Intelligence for Go" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/death1ord/goose/actions/workflows/ci.yml">
    <img src="https://github.com/death1ord/goose/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" />
  </a>
  <a href="https://github.com/death1ord/goose/releases">
    <img src="https://img.shields.io/github/v/tag/death1ord/goose?label=release&sort=semver" alt="Release" />
  </a>
  <a href="go.mod">
    <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" />
  </a>
</p>

<p align="center">
  <strong>Compiler-accurate dead code, architecture, health, duplication, and performance analysis for Go — built for engineers, CI gates, and AI agents.</strong>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#for-ai-agents-mcp--skill">AI Agents &amp; MCP</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#workflows">Workflows</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#reference">Reference</a>
</p>

---

## Why `goose`?

- **Four engines in one pass:** Runs **dead-code & Go perf**, **architecture**, **health & complexity**, and **code duplication** together when you run bare `goose`.
- **Real Go semantics, polyrepo-safe:** Uses `go/ast`, `go/types`, and `go/packages` — understands `main` vs library modules (ignoring auxiliary `examples/`/`tools/`/`scripts/`/`hack/` mains), hybrid `--polyrepo` repos, `go.work` workspaces, nested modules that `replace` the root module with its checkout (`GOWORK=off` skips them), Go 1.24 `tool` directives, transitive MVS/CVE pins, build tags (`--tags`), embedded-method & data structs, reflection codecs & struct tags (`json`/`xml`/`yaml`/`toml`/`gorm`/`db`/`validate`/`mapstructure`/etc.), and generic/structural interface satisfaction across stdlib, third-party modules, and `_test.go` variants.
- **Fast & memory-bounded on large repos:** Streams package type-checking in bounded concurrent waves using export-data dependencies (keeping AST + `TypesInfo` memory bounded to `O(4 packages)` instead of the entire repository) with a commit-aware snapshot cache.
- **Built for automation & AI agents:** Stable line-free `finding_id`s, 14 output formats (JSON, SARIF, CodeClimate, GitHub/GitLab PR reviews), safe `goose fix` with test-compile verification and per-file rollback, and a native stdio MCP server (`goose mcp`).

---

## Install

```sh
go install github.com/death1ord/goose/cmd/goose@latest
```

Or build from a local clone:

```sh
go build -o goose ./cmd/goose
```

---

## Quick Start

```sh
goose                                  # Run all 4 engines (dead-code, architecture, health, dupes)
goose dead-code                        # Dead symbols, deps, Go correctness/leak checks, 18 perf rules
goose health --score                   # Cyclomatic/cognitive/CRAP complexity, hotspots, 0-100 score
goose dupes                            # Token-level clone groups (stays within declaration bounds)
goose architecture                     # Import cycles, boundary zones, declarative policy packs
goose audit --base origin/main         # Changed-file PR gate with pass/warn/fail verdict
goose fix --dry-run                    # Preview safe auto-removals (apply with --yes)
```

---

## For AI Agents (MCP & Skill)

`goose` ships with a built-in JSON-RPC 2.0 **Model Context Protocol (MCP)** server over stdio and a companion agent skill at [`skills/goose/SKILL.md`](skills/goose/SKILL.md).

### MCP Server Configuration

Add to your agent's MCP config (Antigravity, Claude Code, Cursor, etc.):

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

### MCP Tools

| Tool | Purpose | Key Arguments |
| :--- | :--- | :--- |
| `goose_check_all` | Run all 4 engines in one shared pass | `root`, `production`, `polyrepo`, `consumers`, `tags`, `pprof`, `changed_since`, `path`, `no_cache` |
| `goose_dead_code` | Dead code, Go hazards, and 18 perf rules | `root`, `production`, `polyrepo`, `consumers`, `tags`, `pprof`, `include_entry_exports`, `changed_since` |
| `goose_architecture` | Import cycles, zone boundaries, policy packs | `root`, `tags`, `cycles_only`, `boundaries_only`, `policy_only` |
| `goose_health` | Complexity, CRAP, hotspots, coverage gaps, score | `root`, `production`, `polyrepo`, `consumers`, `tags`, `coverage_profile`, `coverage_gaps`, `pprof`, `top` |
| `goose_dupes` | Token-level clone groups & clone families | `root`, `tags`, `mode`, `min_tokens`, `min_lines` |
| `goose_audit` | Changed-file PR quality gate (`pass`/`warn`/`fail`) | `root`, `polyrepo`, `consumers`, `tags`, `base`, `brief` |
| `goose_fix` | Preview (`dry_run: true`) or apply safe removals | `root`, `polyrepo`, `consumers`, `tags`, `dry_run`, `force`, `fix_exports` |
| `goose_trace` | Explain why `path/file.go:Symbol` is live or dead | `target` (required), `root`, `polyrepo`, `consumers`, `tags` |
| `goose_explain` | Rule explanation and remediation instructions | `topic` (omit to list all rules) |

### Recommended Agent Loop & Machine Contract

1. **Inspect:** Run `goose_check_all` (or `goose --format json`). Every finding carries a stable line-free `finding_id`, `effective_severity` (`error` | `warn`), `actions[]` (with `auto_fixable`), `summary`, and `next_steps`.
2. **Verify before deleting:** Run `goose_trace` on any surprising `unused-*` finding (e.g. reflection or build-tag edges).
3. **Auto-fix safely:** Run `goose_fix` with `dry_run: true`, then `dry_run: false`. `goose fix` compiles both packages and tests (`go build` + `go list -test -export`) and rolls back only failing files.
4. **Fix remaining findings:** Use `goose_explain` for remediation guidance on Go correctness, performance, complexity, architecture, and duplication findings. See [`skills/goose/SKILL.md`](skills/goose/SKILL.md) for the complete remediation playbook.

**Exit codes (CLI):**
- `0` — No enforced gate failed. *(Machine formats like `--format json`/`sarif` exit `0` by default on `dead-code`/`architecture`/`dupes` so pipelines can parse output; add `--fail-on-issues` or `--ci` to fail with `1`.)*
- `1` — Enforced gate failed (error-severity finding, threshold breach, or failed `audit` verdict).
- `2` — Invalid flag, unreadable config, or unresolvable git base ref.

---

## Commands

| Command | Alias | What it does |
| :--- | :--- | :--- |
| `goose` / `goose all` | `--all` | Runs `dead-code`, `architecture`, `health`, and `dupes` in a single shared snapshot. |
| `goose dead-code` | `check` | Unused files, exports, unexported symbols, types, fields, methods, constants, vars, `go.mod` deps, unresolved imports, stale suppressions, Go correctness/leak checks, and 18 perf rules. Use `--trace <file:Symbol>` to explain liveness. |
| `goose health` | — | Cyclomatic, cognitive, and CRAP complexity (`--coverage profile.out` for exact CRAP; estimated CRAP alone never raises a finding), large functions/files, churn hotspots, `--coverage-gaps`, refactoring targets, and 0–100 health score. |
| `goose dupes` | — | Suffix-array clone detection kept inside top-level declaration bounds, subsumed-group pruning, and per-instance `locations` in JSON. Modes: `strict`, `mild`, `weak`, `semantic`. |
| `goose architecture` | — | Non-test import cycles (`--cycles`), boundary zone violations (`--boundaries`), and declarative JSON rule-pack checks (`--policy`). |
| `goose audit` | — | Changed-file quality gate (`--base <ref>`) combining dead code, complexity, and duplication with introduced-vs-inherited attribution and `pass`/`warn`/`fail` verdict. |
| `goose review` | — | Advisory `audit --brief` (always exits `0`); pairs with `--format review-github` or `review-gitlab`. |
| `goose fix` | — | Auto-removes dead files, symbols, stale suppressions, and unreplaced unused `go.mod` requires; verifies module + test compilation and bisects/rolls back only failing files. |
| `goose list` | — | Read-only inventory of files, entry points, boundary zones, and suppression markers. |
| `goose mcp` | — | Starts the stdio MCP server for AI coding agents. |
| `goose explain` / `init` / `version` | — | Rule documentation, starter `.gooserc.json` generation, and version output. |

---

## Workflows

### Safe Auto-Fix (`goose fix`)

```sh
goose fix --dry-run                # Preview planned edits (no files modified)
goose fix --yes                    # Apply edits, compile packages + tests, roll back only failing files
goose fix --yes --force            # Allow running with uncommitted git changes
goose fix --yes --fix-exports      # Opt in to auto-removing exported symbols/files outside internal/ and main
```

By default, `goose fix` refuses to auto-delete exported symbols or files outside `internal/` and `main` packages so external polyrepo consumers aren't broken silently. Pass `--fix-exports` (or set `"fix": { "includeExports": true }` in config) to opt in.

### Polyrepo & Hybrid Library/CLI Repos (`--polyrepo`)

Pure library modules (including ones with auxiliary `examples/`, `tools/`, `scripts/`, or `hack/` `main` packages) are detected automatically. For hybrid repos that ship both `cmd/` binaries and importable public libraries consumed by other repositories, enable `--polyrepo` (or `"polyrepo": true` in `.gooserc.json`):

```sh
goose --polyrepo                   # Treat non-internal, non-cmd packages as public API roots
```

To keep only the API that other modules really use, point goose at their checkouts. It parses their Go files (syntax only) and counts a name as used when a file that imports one of your packages names it: `store.Open`, or a method or field in a selector or composite-literal key. Checkouts of your own module are skipped. `consumers` replaces the package-level guess of `--polyrepo` and of library detection:

```sh
goose --polyrepo --consumers '../*'   # or "consumers": ["../*"] in the config
```

For fine-grained control, `publicPackages` also supports `!` negation globs (e.g. `["**", "!cmd/**", "!**/internal/**"]`), and exported types/interfaces referenced in a public package's signatures or embedded types are preserved transitively across the repo.

### Profile-Guided Hot-Path Weighting (`--pprof`)

Feed CPU or heap `.pb.gz` profiles directly (zero external dependencies) to annotate findings with `pprof_flat_pct`, `pprof_cum_pct`, and `hot_path: true`, automatically escalating `warn` findings on `>= 1%` cumulative hot paths to `error`:

```sh
go test -cpuprofile=cpu.prof -memprofile=mem.prof -bench=. ./...
goose --pprof cpu.prof --mem-profile mem.prof --format json
```

### GitHub Actions CI Gate

```yaml
- name: Install goose
  run: go install github.com/death1ord/goose/cmd/goose@latest

- name: Run goose CI checks
  run: |
    goose dead-code --no-cache --fail-on-issues
    goose architecture --fail-on-issues
    # Or gate only files changed in the PR:
    # goose audit --base origin/${{ github.base_ref }} --format github-summary
```

### Baselines, Ratchets & Health Trends

```sh
# Baseline ratchet: accept existing findings, fail only on new ones or baseline growth
goose dead-code --save-baseline goose-baseline.json
goose dead-code --baseline goose-baseline.json --fail-on-issues
goose dead-code --baseline goose-baseline.json --fail-on-baseline-growth --baseline-base origin/main

# Health snapshots & trend deltas
goose health --score --save-snapshot           # Writes .goose/snapshots/<ts>.json
goose health --score --trend                   # Compares against newest snapshot
goose health --coverage coverage.out --score   # Exact CRAP scores from go test -coverprofile
```

### Build Tags, Diff Scoping & Team Grouping

```sh
# Build tags (also supported via config "buildTags" or GOFLAGS=-tags=...)
goose --tags integration,cgo

# Scope to changed files or paths
goose dead-code --changed-since origin/main
goose dead-code --diff-file pr.patch --format json
cat pr.patch | goose dupes --diff-stdin
goose dead-code internal/api/

# Partition reports by team or package
goose dead-code --group-by owner                          # Uses CODEOWNERS
goose health --group-by directory --score                 # Per-directory health scores
goose health --group-by owner --group '@team/*,!@team/b'  # Filter groups
```

---

## Configuration

`goose` walks upward for `.gooserc.json`, `.gooserc.jsonc`, `goose.json`, `goose.toml`, or `.goose.toml` (generate a starter file with `goose init`). Configs support `extends` chains, per-rule severities (`error` | `warn` | `off`), path `overrides`, `polyrepo`, `buildTags`, `publicPackages` (including `!` negation globs), `fix.includeExports`, `boundaries`, `rulePacks`, and `health` thresholds:

```jsonc
{
  "polyrepo": true,
  "buildTags": ["integration"],
  "publicPackages": ["github.com/acme/repo/pkg/**", "!github.com/acme/repo/pkg/experimental/**"],
  "fix": {
    "includeExports": false
  },
  "rules": {
    "unused-fields": "warn",
    "duplicate-exports": "off",
    "unpreallocated-collection": "warn"
  },
  "overrides": [
    { "files": ["internal/generated/**"], "rules": { "*": "off" } }
  ],
  "boundaries": {
    "preset": "layered",
    "rules": [{ "from": "domain", "allow": ["domain"] }]
  },
  "rulePacks": ["policies/team.json"],
  "health": {
    "maxCyclomatic": 20,
    "coverage": "coverage.out"
  }
}
```

Declarative `rulePacks` JSON files support `banned-call` (e.g. `os.Exit`, `fmt.*`), `banned-import` (module specifiers with optional `allowNames`), and `banned-export`, optionally scoped to boundary `zones`. Packs are pure data and never execute project code.

### Suppressing Findings

```go
// goose-ignore-next-line unused-export -- invoked via plugin lookup
func KeepEvenThoughUnused() {}

// goose-ignore-file unused-file
// goose-ignore-start unused-field
// ...
// goose-ignore-end
```

Stale or unmatched suppression comments are automatically flagged under `stale-suppressions` (and auto-cleaned by `goose fix`).

---

## Reference

<details>
<summary><strong>Rule Catalog</strong> (canonical rule names &amp; default severities)</summary>

#### Dead Code &amp; Dependencies
| Rule | Default | Description |
| :--- | :---: | :--- |
| `unused-files` | `error` | Files in packages unreachable from entry points (`main`, library API, tests outside `--production`). |
| `unused-exports` / `unused-unexported` | `error` | Exported or unexported functions/symbols with no live uses. |
| `unused-types` / `unused-fields` / `unused-methods` | `error` | Unused types, struct fields, or methods not implied by any loaded interface. |
| `unused-constants` / `unused-variables` | `error` | Unused package-level constants or variables. |
| `unused-dependencies` / `unlisted-dependencies` / `unresolved-imports` | `error` | Direct `go.mod` requires never imported (respecting build tags, Go 1.24 `tool` directives, and transitive MVS/CVE pins), unlisted imports, or unresolvable imports. |
| `unused-test-dependencies` | `off` | Opt-in (`--production`): `go.mod` requires used only by `_test.go` files (disabled by default since Go `go.mod` has no `devDependencies`). |
| `indirect-dependencies` | `warn` | Imports of a module that `go.mod` requires only as `// indirect`; `go mod tidy` fixes them. |
| `stale-suppressions` | `warn` | `goose-ignore-*` comments that no longer match any finding. |
| `duplicate-exports`, `private-type-leaks`, `deprecated-exports-in-use`, `write-only-fields`, `write-only-variables`, `can-be-unexported`, `unused-interface-methods`, `unused-parameters`, `unused-receivers`, `struct-padding` | `off` | Opt-in dead-code, API hygiene, and struct layout checks. |

#### Go Correctness &amp; Concurrency Hazards
| Rule | Default | Description |
| :--- | :---: | :--- |
| `nil-error-interface` | `warn` | Returning a typed `nil` pointer through an `error`/interface return. |
| `context-leak` | `warn` | `context.WithCancel`/`WithTimeout`/`WithDeadline` cancel func never called or escaped. |
| `unclosed-body` | `warn` | `*http.Response.Body` or `*sql.Rows` never closed or escaped (understands `Response.Write`, bare returns, and `httptest.ResponseRecorder`). |
| `defer-in-loop` | `warn` | `defer` statement inside a `for`/`range` loop. |
| `copylocks` | `warn` | Copying a value containing `sync.Mutex` / `sync.RWMutex` / `sync.WaitGroup`. |

#### Algorithmic &amp; Data-Structure Optimization Rules (18 rules; `_test.go` skipped)
| Rule | Default | Description |
| :--- | :---: | :--- |
| `linear-search-in-loop` | `warn` | `slices.Contains`/`Index` or linear scan inside a loop (`O(N*M)`). |
| `slice-prepend-in-loop` | `warn` | `append([]T{x}, s...)` or `slices.Insert(s, 0, x)` inside a loop (`O(N^2)`). |
| `slice-queue-shift` | `warn` | `q = q[1:]` queue shift causing `O(N^2)` work or backing-array retention. |
| `sort-in-loop` | `warn` | Sorting an outer slice repeatedly inside a loop (`O(N^2 log N)`). |
| `string-concat-in-loop` | `warn` | `s += ...` string concatenation inside a loop (`O(N^2)`). |
| `compile-in-loop` | `warn` | `regexp.Compile` / `template.Parse*` inside a loop. |
| `bad-sync-pool` | `warn` | Non-pointer `Put` boxing or uncapped buffer returned to `sync.Pool`. |
| `lock-held-across-io` | `warn` | Blocking I/O or `time.Sleep` executed while holding a mutex. |
| `exponential-recursion` | `warn` | 2+ unmemoized recursive self-calls in one expression. |
| `json-roundtrip-clone` | `warn` | `json.Marshal` + `json.Unmarshal` deep clone between identical types. |
| `rwmutex-never-rlocked` | `warn` | `sync.RWMutex` used exclusively with `Lock` and zero `RLock` calls. |
| `sort-for-extremum`, `unpreallocated-collection`, `bytes-string-conv-in-loop`, `range-val-copy`, `reflect-equal-comparable`, `unbounded-goroutine-loop`, `map-bool-set` | `off` | Opt-in performance &amp; allocation rules (enable in `.gooserc.json`). |

#### Architecture, Health, Duplication, Security &amp; Audit
| Category | Rules &amp; Defaults |
| :--- | :--- |
| **Architecture** | `circular-dependencies` (`error`), `package-cycle` (`error`), `boundary-violation` (`error`), `policy-violation` (`warn`), `deep-import` (`off`). |
| **Health** | `complexity-cyclomatic` (`warn`), `complexity-cognitive` (`warn`), `complexity-crap` (`warn`), `large-function` (`warn`), `large-file` (`warn`), `coverage-gaps` (`warn`), `complexity-file-lines` (`error`, triggers only when `maxFileLines` is set). |
| **Duplication** | `duplicated-code` (`warn`), `diverged-clone-sibling` (`off`). |
| **Audit PR Hygiene** | `weakened-tests` (`warn`), `added-suppression` (`warn`), `test-only-branch` (`warn`), `added-dependency` (`off`). |
| **Opt-in Catalogs** | `feature-flags`, `stale-feature-flags`, `security-sink`, `secrets-in-code`, `require-suppression-reason` (all `off`). |

Run `goose explain <rule>` for detailed examples and remediation steps for any rule.

</details>

<details>
<summary><strong>Output Formats</strong> (14 built-in renderers)</summary>

| Format | Use Case |
| :--- | :--- |
| `human` | Colorized terminal output (default). |
| `json` | Typed machine-readable envelope (`finding_id`, `effective_severity`, `actions`, `summary`, `next_steps`). |
| `compact` | One-line-per-finding terminal summary. |
| `markdown` | Markdown report for PR bodies or docs. |
| `sarif` | SARIF 2.1.0 for GitHub Code Scanning (`--sarif-file`). |
| `codeclimate` / `gitlab-codequality` | CodeClimate &amp; GitLab Code Quality reports. |
| `github-annotations` / `github-summary` | GitHub Actions inline annotations and `$GITHUB_STEP_SUMMARY`. |
| `pr-comment-github` / `pr-comment-gitlab` | Formatted PR comment payloads. |
| `review-github` / `review-gitlab` | Structured review envelopes for `goose review` / `audit`. |
| `badge` | Shields.io-compatible JSON badge endpoint. |

</details>

<details>
<summary><strong>CLI Flags Reference</strong></summary>

| Group | Flags |
| :--- | :--- |
| **Scope &amp; Loading** | `-r, --root`, `-c, --config`, `--tags`, `--production`, `--polyrepo`, `--consumers`, `--include-entry-exports`, `--fix-exports` (`fix`), `--max-file-size`, `--threads`, `--no-cache` |
| **Diff &amp; Grouping** | `--changed-since` (`--base`), `--diff-file`, `--diff-stdin`, `--group-by <owner\|directory\|package\|section>`, `--group <glob>` |
| **Output &amp; Gating** | `-f, --format`, `--pretty`, `--quiet`, `--lean`, `--full-tables`, `--output-file`, `--sarif-file`, `--ci`, `--fail-on-issues`, `--min-severity`, `--min-score`, `--only`, `--skip` |
| **Baselines** | `--baseline`, `--save-baseline`, `--fail-on-stale-baseline`, `--fail-on-baseline-growth`, `--baseline-base`, `--dead-code-baseline`, `--health-baseline`, `--dupes-baseline` |
| **Health &amp; Profiling** | `--score`, `--coverage`, `--coverage-gaps`, `--since <90d\|6m\|1y\|2w>`, `--save-snapshot`, `--trend`, `--trend-from`, `--pprof`, `--cpu-profile`, `--mem-profile`, `--top` |
| **Dupes &amp; Architecture** | `--mode <strict\|mild\|weak\|semantic>`, `--min-tokens`, `--min-lines`, `--threshold`, `--skip-local`, `--cycles`, `--boundaries`, `--policy` |

</details>

<details>
<summary><strong>How <code>goose</code> Works (Architecture &amp; Memory Model)</strong></summary>

1. **Metadata Load (`loader.LoadMeta`)** — Runs `go list` for package graphs, file lists, build tags, and compiled dependency export files (`.a`) without loading dependency source ASTs.
2. **Bounded-Wave Streaming (`facts.BuildStreaming`)** — Orders project packages into topological dependency waves and checks at most 4 packages concurrently per wave (`go/parser` + `go/types` with shared export-data dependency scopes), extracting entities, uses, reflection codecs, interface implementations, Go hazard checks, and 18 perf rules—then immediately releasing each package's AST and `TypesInfo`.
3. **Commit-Aware Caching** — Snapshots compact `facts.Project` data keyed by git HEAD/dirty state, file hashes, toolchain env, and normalized build tags so warm runs finish in milliseconds.
4. **Graph &amp; Analyses** — Builds non-test and full package import graphs for reachability, library-module roots, and cycle detection, then executes `dead-code`, `architecture`, `health`, and `dupes` (using an `int32` suffix-array token stream bounded at top-level declarations) through one unified report model.

</details>

---

## Development

```sh
go build ./...                   # Compile
go test -race -count=1 ./...     # Full race-enabled test suite
go vet ./...                     # Static checks
gofmt -l cmd internal            # Verify formatting
```

## License

[MIT](LICENSE)
