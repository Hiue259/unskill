# Security Policy

## Reporting a vulnerability

If you find a missed prompt-injection vector, archive traversal bypass, lockfile verification bug, or panic in `unskill`, submit a private report via GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/unskill/security/advisories/new>

Include your `unskill version`, OS/architecture, a minimal synthetic reproduction (never real credentials), and expected vs actual output.

## Guarantees

I aim to acknowledge reports within 72 hours. `unskill` never executes scanned scripts, inspects `.zip` and `.tar.gz` bundles strictly in memory with bounded size limits (32 MiB total / 2 MiB per file), and redacts raw secret values from finding evidence.
