package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/archive"
	"github.com/Uhudsavasindankacanokcu2/unskill/internal/lockfile"
	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve runs a stdio JSON-RPC 2.0 MCP server exposing unskill audit tools.
func Serve(defaultDir, version string, in io.Reader, out io.Writer) error {
	br := bufio.NewReader(in)
	bw := bufio.NewWriter(out)
	for {
		payload, framed, err := readMessage(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(payload))) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := handle(defaultDir, version, req)
		if err := writeMessage(bw, resp, framed); err != nil {
			return err
		}
	}
}

func handle(defaultDir, version string, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "unskill", "version": version},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{
			"tools": []map[string]any{
				{
					"name":        "unskill_audit",
					"description": "Audit a local directory or github.com/owner/repo for hidden Unicode prompt injection, IDE/DevContainer hooks, MCP shell risks, and malicious skill scripts.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"target": map[string]any{"type": "string", "description": "Directory path or github.com/owner/repo"},
						},
					},
				},
				{
					"name":        "unskill_verify_lock",
					"description": "Verify workspace agent files against .unskill.lock (with optional Ed25519 pubkey).",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"dir":      map[string]any{"type": "string"},
							"lockfile": map[string]any{"type": "string"},
							"pubkey":   map[string]any{"type": "string"},
						},
					},
				},
				{
					"name":        "unskill_sanitize_preview",
					"description": "Preview hidden Unicode Plane-14 tags, zero-width, and Bidi control runes stripped from a file.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"file": map[string]any{"type": "string"},
						},
						"required": []string{"file"},
					},
				},
			},
		}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			return resp
		}
		text, err := callTool(defaultDir, p.Name, p.Arguments)
		if err != nil {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			return resp
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

func callTool(defaultDir, name string, args map[string]any) (string, error) {
	switch name {
	case "unskill_audit":
		target, _ := args["target"].(string)
		if strings.TrimSpace(target) == "" {
			target = defaultDir
		}
		var rep scan.Report
		var err error
		if owner, repo, ref, ok := archive.ParseGitHubSpec(target); ok {
			rep, err = archive.AuditGitHubRepo(owner, repo, ref, "")
		} else {
			rep, err = scan.AuditDir(target)
		}
		if err != nil {
			return "", err
		}
		raw, _ := json.MarshalIndent(rep, "", "  ")
		return string(raw), nil

	case "unskill_verify_lock":
		dir, _ := args["dir"].(string)
		if strings.TrimSpace(dir) == "" {
			dir = defaultDir
		}
		lf, _ := args["lockfile"].(string)
		if strings.TrimSpace(lf) == "" {
			lf = ".unskill.lock"
		}
		pub, _ := args["pubkey"].(string)
		drifts, err := lockfile.Verify(dir, lf, pub)
		if err != nil {
			return "", err
		}
		raw, _ := json.MarshalIndent(map[string]any{"drifts": drifts, "ok": len(drifts) == 0}, "", "  ")
		return string(raw), nil

	case "unskill_sanitize_preview":
		file, _ := args["file"].(string)
		if strings.TrimSpace(file) == "" {
			return "", fmt.Errorf("file is required")
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		_, removed, lines := scan.SanitizeText(string(data))
		raw, _ := json.MarshalIndent(map[string]any{"file": file, "removed_runes": removed, "affected_lines": lines}, "", "  ")
		return string(raw), nil

	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func readMessage(r *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, false, err
		}
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "{") {
			return []byte(trim), false, nil
		}
		if strings.HasPrefix(strings.ToLower(trim), "content-length:") {
			val := strings.TrimSpace(trim[len("content-length:"):])
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 16<<20 {
				return nil, true, fmt.Errorf("invalid Content-Length: %q", val)
			}
			for {
				hdr, err := r.ReadString('\n')
				if err != nil {
					return nil, true, err
				}
				if strings.TrimSpace(hdr) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, true, err
			}
			return buf, true, nil
		}
	}
}

func writeMessage(w *bufio.Writer, resp rpcResponse, framed bool) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if framed {
		if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", len(data)); err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	} else {
		if _, err := w.Write(data); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}
