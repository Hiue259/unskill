package scan

import (
	"os"
	"path/filepath"
	"strings"
)

// Policy configures project-level exclusions and defaults from .unskill.toml.
type Policy struct {
	FailOn         string
	IgnoreRules    []string
	IgnorePaths    []string
	TrustedDomains []string
}

// LoadPolicy parses a minimal TOML policy file (supporting multiline arrays).
func LoadPolicy(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(string(raw)), nil
}

// ParsePolicy parses TOML key-value pairs and string arrays without external deps.
func ParsePolicy(text string) Policy {
	var p Policy
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	for i := 0; i < len(lines); i++ {
		line := stripTOMLComment(lines[i])
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		if strings.HasPrefix(val, "[") {
			var acc strings.Builder
			acc.WriteString(val)
			for !strings.Contains(acc.String(), "]") && i+1 < len(lines) {
				i++
				acc.WriteByte(' ')
				acc.WriteString(stripTOMLComment(lines[i]))
			}
			items := parseTOMLStringArray(acc.String())
			switch key {
			case "ignore_rules":
				p.IgnoreRules = append(p.IgnoreRules, items...)
			case "ignore_paths":
				p.IgnorePaths = append(p.IgnorePaths, items...)
			case "trusted_domains":
				p.TrustedDomains = append(p.TrustedDomains, items...)
			}
		} else {
			str := strings.Trim(val, `"'`)
			if key == "fail_on" {
				p.FailOn = strings.ToLower(strings.TrimSpace(str))
			}
		}
	}
	return p
}

// Apply filters findings in rep according to policy rules, paths, and trusted domains.
func (p Policy) Apply(rep *Report) {
	if len(p.IgnoreRules) == 0 && len(p.IgnorePaths) == 0 && len(p.TrustedDomains) == 0 {
		return
	}
	ruleSet := make(map[string]bool, len(p.IgnoreRules))
	for _, r := range p.IgnoreRules {
		ruleSet[strings.ToLower(strings.TrimSpace(r))] = true
	}
	filtered := rep.Findings[:0]
	for _, f := range rep.Findings {
		if ruleSet[strings.ToLower(f.RuleID)] {
			continue
		}
		if p.matchesIgnoredPath(f.File) {
			continue
		}
		if (f.RuleID == "unskill/exfil-endpoint" || f.RuleID == "unskill/mcp-remote-http") && p.matchesTrustedDomain(f.Evidence) {
			continue
		}
		filtered = append(filtered, f)
	}
	rep.Findings = filtered
	rep.Finalize()
}

func (p Policy) matchesIgnoredPath(rel string) bool {
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	for _, pat := range p.IgnorePaths {
		pat = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pat)), "./")
		if pat == "" {
			continue
		}
		if norm == pat || strings.HasPrefix(norm, strings.TrimSuffix(pat, "/")+"/") {
			return true
		}
		if ok, _ := filepath.Match(pat, norm); ok {
			return true
		}
		if ok, _ := filepath.Match(pat, filepath.Base(norm)); ok {
			return true
		}
	}
	return false
}

func (p Policy) matchesTrustedDomain(evidence string) bool {
	low := strings.ToLower(evidence)
	for _, d := range p.TrustedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && strings.Contains(low, d) {
			return true
		}
	}
	return false
}

func stripTOMLComment(line string) string {
	inStr := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inStr != 0 {
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inStr = c
			continue
		}
		if c == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func parseTOMLStringArray(raw string) []string {
	start := strings.IndexByte(raw, '[')
	end := strings.LastIndexByte(raw, ']')
	if start < 0 || end <= start {
		return nil
	}
	inner := raw[start+1 : end]
	var out []string
	for _, part := range strings.Split(inner, ",") {
		s := strings.TrimSpace(part)
		s = strings.Trim(s, `"'`)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
