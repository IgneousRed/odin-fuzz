# odin-fuzz

First-party automated integration and invariant testing for Odin applications on macOS. Point it at an Odin project directory (with optional boundary configuration in `odin-fuzz.json`); it compiles each application with `-debug -sanitize:address`, explores single-step and ordered multi-step inputs across real application interfaces in disposable workspaces, and reports only failures that repeat identically across two fresh-state replays.

Ongoing maintenance and compatibility are not promised.

## Scope and finding model

`odin-fuzz` drives whole-application inputs through real interfaces: CLI arguments, standard input, environment variables, files (including state persisted across invocations), and—when declared in `odin-fuzz.json`—frame/UI event streams (`ui_events`), disposable local loopback connections (`local_network`), disposable local Unix-socket IPC (`local_ipc`), and deterministic seed/clock inputs. Standalone library API testing is outside scope.

Only failures that reproduce with the exact same diagnostic identity and failing step across two fresh-state replays are reported as confirmed findings. Normal rejection of invalid input (ordinary nonzero exit codes), timeouts, and non-repeating failures are excluded and recorded in `diagnostics.json`. Unsupported or nondeterministic interfaces remain visible as coverage gaps; zero findings does not establish correctness or exhaustive coverage.

## Requirements and setup

One-time system prerequisites (no third-party Python packages, credentials, sibling checkouts, or pre-existing caches required):

1. **Apple Silicon macOS (`aarch64-darwin`)** with Xcode Command Line Tools (`xcode-select --install`, providing `/usr/bin/sandbox-exec` and `xcrun --show-sdk-path`).
2. **Python 3.9+** (standard library only; e.g. macOS or Homebrew `python3`).
3. **Homebrew `llvm` and `lld`** (`brew install llvm lld`; runtime minimum LLVM 22.1.8+ or 23.1.7+ on macOS 27+ for AddressSanitizer startup; `./tool/odin-path` and `toolchain.lock.json` pin exact Homebrew `llvm` and `lld` `23.1.8` revision `0`) and a **matching Odin compiler** whose `odin report` LLVM backend matches the installed non-Apple LLVM major version:
   - Run `./tool/dev`, which uses `./tool/odin-path` to reuse or build the verified Odin source release locked in `toolchain.lock.json` (`dev-2026-12` at `709b1cf510c95f4890976aae2f57e06e2efde230`, built against `/opt/homebrew/opt/llvm/bin/llvm-config` and Apple CLT `CXX=/usr/bin/clang++`) in the durable shared pool `${XDG_DATA_HOME:-$HOME/.local/share}/dev-pool/odin`, with `/opt/homebrew/opt/lld/bin` and `/opt/homebrew/opt/llvm/bin` first on `PATH`.
   - Or supply your own compatible `odin` + matching LLVM `bin/` via `--odin` / `ODIN` and `ODIN_FUZZ_LLVM_BIN` / `ODIN_FUZZ_LLD_BIN` / `PATH`.

```sh
./tool/dev python3 odin-fuzz doctor
```

Direct execution (`python3 odin-fuzz <args>`) resolves `odin` from `--odin` / `ODIN` / `PATH`, resolves matching non-Apple LLVM tools from `ODIN_FUZZ_LLVM_BIN` / `PATH` / Homebrew (`/opt/homebrew/opt/llvm@<major>/bin`, `/opt/homebrew/opt/llvm/bin`), resolves matching `ld64.lld` from `ODIN_FUZZ_LLD_BIN` / Homebrew (`/opt/homebrew/opt/lld/bin`) / `PATH`, and compiles and caches the Odin AST scanner (`src/`) automatically into `.local/cache/scanner/` (or `ODIN_FUZZ_SCANNER_CACHE`, or a prebuilt executable via `ODIN_FUZZ_SCANNER`).

## Usage

```sh
python3 odin-fuzz doctor
python3 odin-fuzz scan /path/to/project
python3 odin-fuzz explore /path/to/project --budget 30
python3 odin-fuzz reproduce /path/to/finding-directory
```

- `doctor` prints the resolved `odin`, `odin_report`, `llvm_major`, `symbolizer`, `clang`, `dsymutil`, `nm`, `lld` (when present), and `sdk` paths.
- `scan` inspects macOS-active Odin sources, inventories application packages and interfaces, and writes `discovery.json`.
- `explore` snapshots the project, builds each supported application with `-debug -sanitize:address`, evolves single-step and multi-step inputs using SanitizerCoverage (`edge,trace-pc-guard,trace-cmp`), runtime `runtime::string_eq` feedback, and Odin AST branch/schema extraction, confirms and shrinks failures across fresh-state replays, and writes:
  - `summary.json`: high-level QA metrics and run/finding paths (`status`, `finding_count`, `finding_dirs`, and per-app counts) for automated verification.
  - `report.md` and `report.json`: confirmed findings, interface inventory, coverage gaps, and remaining untaken frontier branches.
  - `findings/<id>/`: self-contained finding bundles with `REPLAY.md`, `case.json`, `finding.json`, captured snapshot, and step logs.
- `reproduce` verifies a finding bundle's manifest and replays its recorded step sequence in a fresh disposable workspace.

Common options:

- `--odin /path/to/odin` (or `ODIN` env var): select the Odin compiler.
- `ODIN_FUZZ_LLVM_BIN` / `ODIN_FUZZ_LLD_BIN` env vars: explicitly select matching non-Apple LLVM and LLD `bin/` directories.
- `ODIN_FUZZ_SCANNER` / `ODIN_FUZZ_SCANNER_CACHE` env vars: point to a prebuilt scanner binary or custom scanner build cache directory.
- `SDKROOT` env var: override the macOS SDK path (defaults to `xcrun --show-sdk-path`).
- `--work-dir /path/to/output`: override output root (defaults to `<project>/.work/odin-fuzz/`).
- `--corpus-dir /path/to/corpus`: persistent directory on `explore` to load prior coverage-winning cases and save newly discovered cases.
- `--exclude <relpath>` (repeatable on `scan`/`explore`): exclude a project-relative file or directory without editing the target project.
- `--budget SECONDS` (default `30`), `--seed N` (default `1`), `--max-cases N` (`0` uses `--budget`), `--timeout SECONDS` (default `2.0` per step), `--thread-count N` (default `2`, positive integer on `scan` and `explore` to pass `-thread-count:N` to Odin builds).

| Exit code | Meaning |
| --- | --- |
| `0` | Completed with all discovered applications explored, no parse errors, and no confirmed findings within the budget. |
| `1` | `explore` confirmed one or more interface-reachable failures; `reproduce` reproduced the recorded failure at the recorded step. |
| `2` | Configuration, toolchain, discovery/parse, build, unsupported-application, or replay verification problem. |

## Project adoption and documentation

- See [GUIDE.md](GUIDE.md) for the self-contained target adoption checklist, standalone consumer/scanner contract, minimal `odin-fuzz.json` reference, and two-stage verification/triage workflow.
- See [doc/behavior.md](doc/behavior.md) for architecture details, sandbox containment boundaries, replay verification, finding-bundle sharing notes, and known limitations. Only run `odin-fuzz` on trusted projects.

## Development verification

Run verification commands through `./tool/dev` (reuses the verified shared Odin build via `./tool/odin-path` + Homebrew `llvm`/`lld`; pass `--offline` to verify zero-network rebuilds):

```sh
./tool/dev odin check src -vet -vet-tabs -vet-using-param -vet-nil-deref -vet-uninitialized -vet-atomic-access -strict-style -warnings-as-errors -vet-unused-procedures -vet-packages:src,effects,functions,state -strict-style-packages:src,effects,functions,state
./tool/dev python3 -B test/test_odin_fuzz.py -v
```

Activate `.githooks/pre-commit` with `git config core.hooksPath .githooks` to audit the staged tree automatically. If it is inactive, run `python3 -I tool/check-publication --staged` and `python3 -I tool/check-deps --offline --staged` before committing.

Run `./tool/check-deps` only for dependency changes, requested maintenance or required release preparation. Use `--offline` (or `--offline --staged`) for local pin validation without network access.

## License

Licensed under the [Zero-Clause BSD License](LICENSE).
