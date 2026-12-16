# Maintenance

Public source: `IgneousRed/odin-fuzz`. Private planning, when present, lives in the separately configured approved private companion repository under `.private/` (never a build or verification input).

## Dependencies & verification

- Target platform: Apple Silicon macOS (`aarch64-darwin`) with Xcode Command Line Tools (`xcrun --show-sdk-path`, `/usr/bin/sandbox-exec`), Python 3.9+, and Homebrew `llvm` + `lld` (matching Odin's LLVM major version; LLVM 22.1.8+ / 23.1.7+ required on macOS 27+ for AddressSanitizer startup).
- `./tool/dev` resolves the verified source-built Odin compiler (`toolchain.lock.json`) via `./tool/odin-path` alongside matching Homebrew `llvm` and `lld` (`/opt/homebrew/opt/lld/bin` and `/opt/homebrew/opt/llvm/bin` first on `PATH`). Pass `--offline` to verify rebuilds without network access.
- Run `python3 -I tool/check-publication --staged` before every commit; run `./tool/check-deps` only for dependency changes, requested maintenance, or required release preparation.
- Verify Odin changes with maximal compiler vetting on `src` and focused tests from `test/test_odin_fuzz.py`.

## Releases

`push` includes `release`: bump root `VERSION` (and matching `VERSION` constant in `tool/odin_fuzz.py`), commit on `main`, push the public repository (and the approved private companion when configured), create an annotated `vVERSION` tag, and publish its GitHub Release.

## Project exceptions

- **Model restriction:** **Gemini 4 Neon** (`antigravity` / `gemini-4-neon`) is the sole model working in `odin-fuzz`. Explicit user model instructions override this default; if unavailable, report the blocker rather than silently switching models.
- **Safe reporting boundary:** Return only high-level results, verification counts, and safe `summary.json` metrics in cross-thread messages; omit raw crash traces, mutated payloads, and low-level security details.
