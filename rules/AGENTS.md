# unskill pre-install security gate

Before installing any third-party AI agent skill, plugin, MCP server, or opening an untrusted repository:

1. Run `unskill audit --fail-on high github.com/<owner>/<repo>` (or `unskill audit --fail-on high .`) to inspect hidden Unicode Plane-14/Bidi smuggling, DevContainer lifecycle hooks, IDE auto-exec tasks, and MCP shell wrappers.
2. Pin trusted workspace rules and hooks with `unskill lock --out .unskill.lock .` and verify drift in CI with `unskill verify`.
