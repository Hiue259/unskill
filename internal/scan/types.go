package scan

import (
	"sort"
	"strings"
)

// Finding describes one static security issue discovered in an AI agent skill,
// instruction file, IDE workspace config, MCP manifest, or companion script.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // critical, high, medium, low
	Category    string `json:"category"` // prompt-injection, ide-hook, mcp, script, archive, git
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Report aggregates all findings and inventory counts from an unskill audit.
type Report struct {
	Target       string         `json:"target"`
	FilesScanned int            `json:"files_scanned"`
	SkillsFound  int            `json:"skills_found"`
	MCPServers   int            `json:"mcp_servers"`
	HooksFound   int            `json:"hooks_found"`
	Summary      map[string]int `json:"summary"`
	Findings     []Finding      `json:"findings"`
}

// SeverityRank maps severity names to ascending integer ranks.
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// Finalize sorts findings deterministically and populates the Summary counts.
func (r *Report) Finalize() {
	if r.Summary == nil {
		r.Summary = make(map[string]int)
	}
	for _, k := range []string{"critical", "high", "medium", "low"} {
		r.Summary[k] = 0
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		ri, rj := SeverityRank(r.Findings[i].Severity), SeverityRank(r.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if r.Findings[i].File != r.Findings[j].File {
			return r.Findings[i].File < r.Findings[j].File
		}
		if r.Findings[i].Line != r.Findings[j].Line {
			return r.Findings[i].Line < r.Findings[j].Line
		}
		return r.Findings[i].RuleID < r.Findings[j].RuleID
	})
	for _, f := range r.Findings {
		r.Summary[strings.ToLower(f.Severity)]++
	}
}

// ExceedsThreshold returns true if any finding has severity >= failOn.
func (r *Report) ExceedsThreshold(failOn string) bool {
	minRank := SeverityRank(failOn)
	if minRank == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func hasIgnoreDirective(line, ruleID string) bool {
	low := strings.ToLower(line)
	if !strings.Contains(low, "unskill:ignore") {
		return false
	}
	if strings.Contains(low, strings.ToLower(ruleID)) {
		return true
	}
	// Bare unskill:ignore without a specific rule id suppresses the line.
	idx := strings.Index(low, "unskill:ignore")
	rest := strings.TrimSpace(low[idx+len("unskill:ignore"):])
	rest = strings.TrimSuffix(rest, "-->")
	rest = strings.TrimSpace(rest)
	return rest == "" || strings.HasPrefix(rest, "all")
}
