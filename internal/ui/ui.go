package ui

import (
	"encoding/json"
	"net/http"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

// NewHandler serves a zero-CDN localhost audit dashboard and /api/report JSON endpoint.
func NewHandler(collect func() (scan.Report, error)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		rep, err := collect()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(indexHTML))
	})
	return mux
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>unskill — agent skill & workspace audit</title>
<style>
  :root { color-scheme: dark; --bg:#0d0c0a; --panel:#171511; --border:#332b1e; --text:#f5f5f4; --muted:#a8a29e; --amber:#f59e0b; --red:#ef4444; --orange:#f97316; --green:#10b981; }
  body { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; background:var(--bg); color:var(--text); padding:24px; }
  header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; }
  h1 { margin:0; font-size:18px; color:var(--amber); }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
  .card .k { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .card .v { font-size:22px; font-weight:700; margin-top:4px; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); font-size:12px; }
  th { color:var(--muted); font-weight:600; }
  .sev-critical { color:var(--red); font-weight:700; }
  .sev-high { color:var(--orange); font-weight:700; }
  .sev-medium { color:var(--amber); font-weight:700; }
  .sev-low { color:var(--muted); }
  button { background:var(--panel); color:var(--amber); border:1px solid var(--border); padding:6px 12px; border-radius:6px; cursor:pointer; font-family:inherit; }
</style>
</head>
<body>
<header>
  <h1>unskill · agent skill, hook &amp; MCP security audit</h1>
  <button onclick="load()">Rescan</button>
</header>
<div class="cards" id="cards"></div>
<table>
  <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Title</th><th>Evidence</th></tr></thead>
  <tbody id="rows"><tr><td colspan="5">Loading...</td></tr></tbody>
</table>
<script>
function esc(s){return String(s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
async function load(){
  const r = await fetch('/api/report');
  const d = await r.json();
  document.getElementById('cards').innerHTML = [
    ['Files Scanned', d.files_scanned],
    ['Skills', d.skills_found],
    ['MCP Servers', d.mcp_servers],
    ['Hooks', d.hooks_found],
    ['Critical', (d.summary&&d.summary.critical)||0],
    ['High', (d.summary&&d.summary.high)||0]
  ].map(([k,v])=>'<div class="card"><div class="k">'+esc(k)+'</div><div class="v">'+esc(v)+'</div></div>').join('');
  const tb = document.getElementById('rows');
  if(!d.findings || !d.findings.length){
    tb.innerHTML = '<tr><td colspan="5" style="color:var(--green)">No findings detected.</td></tr>';
    return;
  }
  tb.innerHTML = d.findings.map(f=>'<tr>'+
    '<td class="sev-'+esc(f.severity)+'">'+esc(f.severity.toUpperCase())+'</td>'+
    '<td>'+esc(f.rule_id)+'</td>'+
    '<td>'+esc(f.file)+(f.line?':'+f.line:'')+'</td>'+
    '<td>'+esc(f.title)+'</td>'+
    '<td>'+esc(f.evidence)+'</td></tr>').join('');
}
load();
</script>
</body>
</html>`
