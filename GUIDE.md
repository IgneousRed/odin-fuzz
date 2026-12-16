# Adopting `odin-fuzz` in Odin projects

Prepare target projects so `odin-fuzz` discovers entrypoints, keeps `llvm_sancov` coverage active, synthesizes valid inputs, and confirms failures identically across two fresh-state replays.

## Standalone consumer, toolchain, and scanner contract

Downstream projects consume `odin-fuzz` directly from a tagged public GitHub source archive or checkout (no external package manager wrapper required):

- **Entry point:** `python3 <odin-fuzz-root>/odin-fuzz <doctor|scan|explore|reproduce>` (pure standard-library Python 3.9+ on Apple Silicon macOS).
- **Compiler & LLVM selection:**
  - `odin` is resolved from `--odin` → `ODIN` → `PATH` (or via `./tool/odin-path` / `./tool/dev` from the durable shared pool `${XDG_DATA_HOME:-$HOME/.local/share}/dev-pool/odin`).
  - `odin-fuzz` reads `Backend: LLVM <major>` from `odin report` and requires matching non-Apple LLVM `<major>` binaries (`clang`, `llvm-symbolizer`, `dsymutil`, and `llvm-nm`/`nm`) so `llvm_sancov` IR instrumentation and ASan symbolization match the compiler's LLVM bitcode ABI. On macOS 27+ (Golden Gate), **LLVM 22.1.8+ / 23.1.7+** (with upstream Darwin `_dyld_get_dyld_header` fix `#182943`) is required for AddressSanitizer startup; official Odin prebuilt binaries linked against LLVM 20.1.8 deadlock during ASan initialization on macOS 27+.
  - Set `ODIN_FUZZ_LLVM_BIN=/opt/homebrew/opt/llvm/bin` and `ODIN_FUZZ_LLD_BIN=/opt/homebrew/opt/lld/bin` (or put them first on `PATH`) to pin the matching Homebrew `llvm` + `lld` directories strictly; when unset, `odin-fuzz` searches `PATH` and Homebrew (`/opt/homebrew/opt/llvm@<major>/bin`, `/opt/homebrew/opt/llvm/bin`, `/opt/homebrew/opt/lld/bin`). During `explore`, `odin-fuzz` automatically prepends the resolved LLD and LLVM `bin/` directories to `PATH` for both `llvm_sancov` and fallback ASan builds.
  - macOS SDK is resolved from `SDKROOT` or `xcrun --show-sdk-path` and passed via `-isysroot` to `clang` for C shim compilation and ASan linking.
- **Scanner build & caching:**
  - By default, `odin-fuzz` compiles `<odin-fuzz-root>/src` on demand with the resolved `odin` compiler and caches `odin-fuzz-scan` by content + compiler digest under `ODIN_FUZZ_SCANNER_CACHE` (if set), `<odin-fuzz-root>/.local/cache/scanner/`, or a per-user temp directory when the checkout is read-only.
  - Consumers may alternatively prebuild `src/` themselves and pass `ODIN_FUZZ_SCANNER=/path/to/odin-fuzz-scan`.
- **Per-invocation compiler thread control:** pass `--thread-count N` (e.g. `--thread-count 1`) on `scan` and `explore` to forward `-thread-count:N` to both automatic scanner builds and target application builds without baking it into scripts or config.
- **Sandbox LLVM & `@rpath` dylib runtime allowance:**
  - When `LIBRARY_PATH` is set during `explore` (for example `LIBRARY_PATH="$ODIN_ROOT/vendor/raylib/macos"` for dynamic `@rpath/libraylib.620.dylib` interposition), `odin-fuzz` automatically appends `-Wl,-rpath,<dir>` for each existing `LIBRARY_PATH` directory during both `llvm_sancov` and fallback ASan linking so `odin-fuzz.json` stays free of machine-specific paths.
  - Target executions and `reproduce` replays run under `/usr/bin/sandbox-exec` and automatically grant read-only access to the resolved LLVM prefix (for `libclang_rt.asan_osx_dynamic.dylib` and `llvm-symbolizer`) and narrow file-only `(literal ...)` read access to exact `@rpath` dylibs resolved from the built binary's `LC_LOAD_DYLIB` / `LC_RPATH` entries (sibling files in the dylib's directory remain denied).

## Commands and two-stage workflow

- Check toolchain resolution first: `odin-fuzz doctor` (or `python3 odin-fuzz doctor` from a checkout).
- Inspect discovered macOS entrypoints, interfaces, and `core:odin/parser` syntax errors: `odin-fuzz scan <project> [--work-dir <dir>] [--exclude <relpath>] [--thread-count N]`.
- Run automated exploration: `odin-fuzz explore <project> --budget 30 [--corpus-dir <dir>] [--work-dir <dir>] [--exclude <relpath>] [--seed N] [--max-cases N] [--timeout 2.0] [--thread-count N]` (exit `0` ok, `1` confirmed findings, `2` config/build/parse/unsupported error; pass `--thread-count 1` per invocation to compile target apps with `-thread-count:1`).
- Stage 1 (setup and verification): inspect `<run-dir>/summary.json` (`status`, `finding_count`, `finding_dirs`, `run_directory`, `report_md`, `report_json`, and `applications[]` entries with `name`, `path`, `status`, `finding_count`, `executions`, `coverage_mode`, `first_party_edges_hit`, `corpus_loaded`, `corpus_saved`, `frontier_branches_remaining`, `ordinary_or_unclassified_exits`, `timeouts`, `workspace_errors`, `unconfirmed_withheld`), and confirm `coverage_mode == "llvm_sancov"`.
- Stage 2 (failure triage or gap review): when `finding_count > 0` or investigating gaps, inspect `<run-dir>/report.md` (confirmed failures, coverage gaps, untaken frontier branches) and `findings/<id>/` (`REPLAY.md`, `case.json`, `finding.json`, `observation-*.stderr`), and replay with `odin-fuzz reproduce <finding-dir>`.
- Reuse `--corpus-dir` across runs so sessions build on prior coverage.

## Optional `odin-fuzz.json` (project root)

- `collections`: `{name: relpath}` (merged with `ols.json`; `odin-fuzz.json` takes precedence) so first-party packages are tracked for coverage.
- `odin_flags`: accepts only `-define:`, `-microarch:`, and `-target-features:`.
- `linker_flags`: add required C libraries/frameworks so `clang` IR linking (`llvm_sancov`) succeeds instead of falling back to uninstrumented ASan.
- `exclude`: exact project-relative paths (no globs) to skip heavy/generated/non-active directories and stay under the 64 MiB / 4096-file snapshot cap (4 MiB per `.odin` file).
- `applications[]`: `{path, name?, args?, files?, env?, seed_env?, clock_env?, ui_events?, local_network?, local_ipc?}` focuses `--budget` (split evenly across explorable apps); omit `args` unless a fixed template (`{file}`, `{file2}`, `{text}`, `{events}`, `{port}`, `{socket}`, `{seed}`, `{time}`) is needed because setting `args` disables freeform `argv` mutation.
- Unknown keys, `..`/symlink escapes, orphan adapter placeholders, and `ASAN_*`/`UBSAN_*`/`DYLD_*`/`LLVM_*` env overrides are rejected.

## Target preparation

- Assert state invariants with `assert(...)` at state transitions; `odin-fuzz` builds with `-debug -sanitize:address` and ignores ordinary nonzero exits as normal input rejection.
- Reserve `assert`, `panic`, `unreachable`, and `unimplemented` for broken invariants, and do not catch or silence fatal runtime crashes or Odin's `file.odin(line:col)` stderr diagnostic.
- Always exit normally on completion, EOF, or `close: true` within `--timeout` (default `2.0s`); timeouts and abnormal exits skipping C destructors drop coverage and corpus feedback.
- For Raylib/SDL/GLFW apps, expose an opt-in headless mode reading `ui_events` JSON/JSONL (`frame`, `dt`, `keys_down`, `keys_pressed`, `mouse`, `viewport`, `close`) and declare `ui_events` (`mode`: `"file"`|`"stdin"`|`"env"`, `path`, `env`, `format`: `"json"`|`"jsonl"`, `keys`, `max_frames`: `1..256`); otherwise GUI apps are skipped as `ui=unsupported`.
- Alternatively, expose a separate headless `main` package outside `test/`/`script/`/`tool/` to test core logic without a GUI adapter.
- Wire `seed_env` / `clock_env` (or `{seed}` / `{time}` in `args`) for any RNG or time dependency so failures repeat identically across two fresh-state replays instead of being withheld.
- For network or IPC apps, support loopback `127.0.0.1:<port>` (`local_network`: `role`, `port_env`/`host_env`) or a configurable Unix socket path (`local_ipc`: `role`, `socket_env`), set `role` to `"server"` when `odin-fuzz` listens or `"client"` when your app listens, and exit cleanly on peer `SHUT_WR` EOF.
- Model JSON/command protocols with typed Odin `enum` and `struct` definitions (within 16 fields and nesting depth 2) and name files `*.json` for schema-guided synthesis and JSON-array shrinking.
- Favor `enum` fields, discriminator names (`kind`, `type`, `action`, `command`, `op`), or command/event/request-like struct names for schema weighting, and put `json:"..."` tags on single-name field declarations (multi-name declarations fall back to Odin field names).
- Use standard Odin string `==` (tracked up to 64 bytes by `runtime::string_eq` I2S) and literal strings, ints, or `ui_events.keys` identifiers in `if`/`else`/`case` conditions so runtime I2S and AST frontier targeting flip untaken branches.
- Write CLI flags (`--flag`, `-f`) and `core:os` env/file names as string literals for automatic discovery, or list wrapped/aliased names in `applications[].env` and `applications[].files`.
- Keep minimal valid inputs and headers well under `4 KiB` (generated files/stdin/messages cap at 4096 bytes, `argv` items at 256, env values at 128) and commit at least one small (`<= 4 KiB`) valid seed file (`.json`, `.txt`, `.csv`, `.cbor`, `.odin`, `.ini`, `.toml`) per format.
- Avoid symlinks; keep runtime I/O inside relative paths, `$HOME`, or `$TMPDIR` (`LC_ALL=C`, `TZ=UTC`), avoid unconditional startup sleeps, keep file writes under 1 MiB, and write persisted state to non-hidden workspace files so multi-step runs (1–4 steps) mutate and reload it.
