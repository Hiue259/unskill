# Changelog

## 1.0.0 - 2026-12-26

Initial release:
- Static analyzer for AI agent instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc`, `.claude/commands/*.md`, `.github/copilot-instructions.md`) and stealth `README.md` smuggling checks.
- Unicode Plane-14 tag, zero-width, and Bidi override detector (`unskill/unicode-tag-smuggling`) plus `unskill sanitize [--write]`.
- IDE & agent hook rules for `.vscode/tasks.json` (`runOn: folderOpen`), `.vscode/settings.json` binary/env hijacks, `.claude/settings.json` / `.cursor/hooks.json` hooks, `.gitmodules` `ext::` transport, `.mcp.json` shell-eval / unpinned `npx`/`uvx` / plaintext HTTP / inline secrets, and companion skill scripts.
- Bounded in-memory `.zip`, `.tar.gz`, and `github.com/owner/repo` pre-clone tarball auditing with zip-slip and symlink-escape detection.
- `.unskill.lock` SHA-256 provenance lockfile (`unskill lock` / `unskill verify`) with optional Ed25519 signing (`--keygen`, `--sign`, `--pubkey`).
- Global agent config audit (`unskill home`), SARIF 2.1.0 / JSON / Markdown output, zero-CDN `unskill ui`, GitHub Action, pre-commit hook, Dockerfile, and Homebrew formula.
