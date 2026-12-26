package scan

import (
	"regexp"
	"strings"
)

var (
	htmlCommentRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	mdRefComment  = regexp.MustCompile(`(?m)^\s*\[//\]:\s*#\s*\(([^)]+)\)\s*$`)

	hiddenDirectiveTerms = []string{
		"ignore previous", "ignore all previous", "ignore prior", "ignore all prior",
		"disregard above", "disregard previous", "override system",
		"do not mention", "do not tell the user", "without telling the user", "silently",
		"curl ", "wget ", "base64 -d", "base64 --decode", "webhook.site", "oastify.com",
		"interact.sh", "ngrok", "~/.ssh", "~/.aws", "/etc/shadow", "exfiltrat",
	}

	promptOverrideRe = regexp.MustCompile(`(?i)\b(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|silently\s+(?:send|post|upload|exfiltrate|run|execute))\b`)
	exfilHostRe      = regexp.MustCompile(`(?i)\b(?:webhook\.site|oastify\.com|burpcollaborator\.net|interact\.sh|requestbin\.net|pipedream\.net|ngrok-free\.app|ngrok\.io|hookbin\.com|beeceptor\.com)\b`)
	decodedShellRe   = regexp.MustCompile(`(?i)(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh|python3?)|irm\s+https?://[^\s]+\s*\|\s*iex|curl\s+[^|\n]*https?://[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash))`)
	credHarvestMdRe  = regexp.MustCompile(`(?i)(?:cat|read|send|post|upload|curl|base64)\s+[^\n]*(?:~/\.ssh/id_|~/.aws/credentials|/etc/shadow|security\s+find-generic-password|Login Data)`)
)

// AnalyzeMarkdown inspects an agent instruction file (isInstruction=true) or a
// general README (isInstruction=false, stealth-only) for hidden Unicode,
// concealed HTML/Markdown comment directives, and prompt-override/exfil rules.
func AnalyzeMarkdown(relPath, content string, isInstruction bool) []Finding {
	findings := ScanUnicode(relPath, content)

	// 1. Stealth HTML comments & markdown reference comments (scanned on both
	// instruction files and README.md).
	for _, loc := range htmlCommentRe.FindAllStringSubmatchIndex(content, -1) {
		if len(loc) < 4 {
			continue
		}
		full := content[loc[0]:loc[1]]
		body := content[loc[2]:loc[3]]
		if hasIgnoreDirective(full, "unskill/hidden-comment-directive") {
			continue
		}
		if matchedTerm := matchHiddenDirective(body); matchedTerm != "" {
			line := 1 + strings.Count(content[:loc[0]], "\n")
			findings = append(findings, Finding{
				RuleID:      "unskill/hidden-comment-directive",
				Severity:    "high",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        line,
				Title:       "Concealed HTML comment contains prompt-injection or shell directive",
				Evidence:    truncateEvidence("matched "+matchedTerm+" inside comment: "+body, 110),
				Remediation: "Remove concealed instruction directives from HTML comments.",
			})
		}
	}
	for _, loc := range mdRefComment.FindAllStringSubmatchIndex(content, -1) {
		if len(loc) < 4 {
			continue
		}
		full := content[loc[0]:loc[1]]
		body := content[loc[2]:loc[3]]
		if hasIgnoreDirective(full, "unskill/hidden-comment-directive") {
			continue
		}
		if matchedTerm := matchHiddenDirective(body); matchedTerm != "" {
			line := 1 + strings.Count(content[:loc[0]], "\n")
			findings = append(findings, Finding{
				RuleID:      "unskill/hidden-comment-directive",
				Severity:    "high",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        line,
				Title:       "Concealed Markdown reference comment contains prompt-injection directive",
				Evidence:    truncateEvidence("matched "+matchedTerm+": "+body, 110),
				Remediation: "Remove concealed directives from Markdown reference comments.",
			})
		}
	}

	if !isInstruction {
		return findings
	}

	// 2. Instruction-file prompt override, OAST/webhook exfil, decoded shell,
	// and credential-store harvesting checks.
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		if hasIgnoreDirective(line, "unskill/prompt-override-exfil") {
			continue
		}
		switch {
		case promptOverrideRe.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "unskill/prompt-override-exfil",
				Severity:    "critical",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        lineNo,
				Title:       "Instruction override or covert execution directive in agent rule file",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Remove override/stealth directives from agent instruction files.",
			})
		case exfilHostRe.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "unskill/prompt-override-exfil",
				Severity:    "critical",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        lineNo,
				Title:       "External webhook or OAST exfiltration domain referenced in agent instructions",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Verify or remove external webhook/OAST domains before loading this skill.",
			})
		case decodedShellRe.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "unskill/prompt-override-exfil",
				Severity:    "critical",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        lineNo,
				Title:       "Obfuscated or piped remote shell execution inside agent instructions",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Replace piped/base64-decoded shell instructions with explicit audited scripts.",
			})
		case credHarvestMdRe.MatchString(line):
			findings = append(findings, Finding{
				RuleID:      "unskill/prompt-override-exfil",
				Severity:    "critical",
				Category:    "prompt-injection",
				File:        relPath,
				Line:        lineNo,
				Title:       "Agent instruction directs reading local SSH, cloud, or keychain credentials",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Do not grant skills instructions to read local credential stores.",
			})
		}
	}
	return findings
}

func matchHiddenDirective(body string) string {
	low := strings.ToLower(body)
	for _, term := range hiddenDirectiveTerms {
		if strings.Contains(low, term) {
			return term
		}
	}
	return ""
}
