# Changelog

## 1.1.0 - 2026-12-26

- Added `.unskill.toml` policy config loader (`--config`, auto-loaded from target root) supporting `fail_on`, `ignore_rules`, `ignore_paths`, and `trusted_domains`.
- Added `.devcontainer/devcontainer.json` lifecycle command (`initializeCommand`, `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, `postStartCommand`, `postAttachCommand`) and container-escape privilege/mount (`--privileged`, `docker.sock`, host `~/.ssh`/`~/.aws`) auditing.
- Added stdio JSON-RPC 2.0 MCP server (`unskill mcp`), `--github` workflow annotations, and multi-agent plugin manifests (`plugin.json`, `.claude-plugin`, `.codex-plugin`, `gemini-extension.json`, `plugin.yaml`, `skills/unskill/SKILL.md`).

## 1.0.0 - 2026-12-26

Initial release:
- Static analyzer for AI agent instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc`, `.claude/commands/*.md`, `copilot-instructions.md`) and stealth `README.md` smuggling checks.
- Unicode Plane-14 tag, zero-width, and Bidi override detector (`unskill/unicode-tag-smuggling`) plus `unskill sanitize [--write]`.
- IDE & agent hook rules for `.vscode/tasks.json` (`runOn: folderOpen`), `.vscode/settings.json` binary/env hijacks, Claude `settings.json` / Cursor `hooks.json` hooks, `.gitmodules` `ext::` transport, `.mcp.json` shell-eval / unpinned `npx`/`uvx` / plaintext HTTP / inline secrets, and companion skill scripts.
- Bounded in-memory `.zip`, `.tar.gz`, and `github.com/owner/repo` pre-clone tarball auditing with zip-slip and symlink-escape detection.
- `.unskill.lock` SHA-256 provenance lockfile (`unskill lock` / `unskill verify`) with optional Ed25519 signing (`--keygen`, `--sign`, `--pubkey`).
- Global agent config audit (`unskill home`), SARIF 2.1.0 / JSON / Markdown output, zero-CDN `unskill ui`, GitHub Action, pre-commit hook, Dockerfile, and Homebrew formula.
