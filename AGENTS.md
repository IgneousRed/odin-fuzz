# Maintenance

Public source: `IgneousRed/odin-fuzz`. Private planning: the independent `.private/` repository at `IgneousRed/odin-fuzz-private` (never a build input).

## Dependencies & verification

- Nix (with flakes) via pinned `IgneousRed/nix-deps` is the required dependency boundary on Apple Silicon macOS 26+. Use `./tool/dev` for development commands and the pinned Nix package (`nix run . -- <args>`) for `odin-fuzz` execution; ambient/Homebrew fallbacks and env substitutions fail closed.
- `tool/dev` and `tool/environment-exec.py` are tracked first-party bootstrap copies pinned in `nix-project-dev.lock.json` via `nix-deps`'s `tool/sync` (narrow bootstrap exception). Shared `check-publication` and `check-deps` come from the `nix-deps` flake.
- Run `./tool/dev check-publication --staged` and `./tool/dev check-deps` before every commit.

## Releases

`push` includes `release`: bump root `VERSION` (and matching package/CLI constants), commit on `main`, push both approved repositories, create an annotated `vVERSION` tag, and publish its GitHub Release.

## Project exceptions

- **Model restriction:** **Gemini 4 Neon** (`antigravity` / `gemini-4-neon`) is the sole model working in `odin-fuzz`. Explicit user model instructions override this default; if unavailable, report the blocker rather than silently switching models.
- **Safe reporting boundary:** Return only high-level results, verification counts, and safe `summary.json` metrics in cross-thread messages; omit raw crash traces, mutated payloads, and low-level security details.
