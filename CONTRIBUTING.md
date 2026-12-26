# Contributing

`unskill` is strictly zero-dependency (`go.mod` uses the Go standard library only).

## Layout

- `internal/scan/` — Unicode Plane-14/Bidi/ZW detector & sanitizer, Markdown/rule analyzer, IDE/hook/MCP/submodule parsers, skill script rules
- `internal/archive/` — Bounded in-memory `.zip`, `.tar.gz`, and `codeload.github.com` tarball auditor with zip-slip/symlink-escape checks
- `internal/lockfile/` — `.unskill.lock` SHA-256 content-tree builder, drift verifier, and optional Ed25519 signing
- `internal/sarif/` — SARIF 2.1.0 and Markdown output formatters
- `internal/ui/` — Zero-CDN embedded localhost audit dashboard (`/api/report`)

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzUnicodeAndMarkdown -fuzztime=5s ./internal/scan
go build -o unskill ./cmd/unskill && ./unskill test
```

Every new rule should include both positive detections and clean false-positive boundary tests.
