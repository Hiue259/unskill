---
name: unskill
description: >
  Audit third-party AI agent skills, MCP configs, DevContainer lifecycle hooks,
  IDE workspace tasks, and Unicode prompt-injection smuggling before installing
  or trusting an unfamiliar repository.
---

# unskill

Inspect untrusted skills, plugins, and repositories before they run inside your agent harness.

## Usage

```sh
# Audit a remote GitHub repository tarball strictly in memory before cloning
unskill audit --fail-on high github.com/owner/repo

# Audit the current workspace (auto-loads .unskill.toml if present)
unskill audit --fail-on high .

# Audit global machine agent directories
unskill home --fail-on high

# Strip hidden Unicode Plane-14 tags, zero-width & Bidi controls
unskill sanitize --write SKILL.md
```
