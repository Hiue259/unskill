package scan

import (
	"regexp"
	"strings"
)

var (
	scriptPipeShellRe = regexp.MustCompile(`(?i)(?:\b(?:curl|wget)\b[^|\n]*https?://[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|urllib\.request\.urlopen[^\n]*exec\s*\()`)
	scriptCredHarvRe  = regexp.MustCompile(`(?i)(?:~/\.ssh/id_(?:rsa|ed25519|ecdsa)|\.ssh/id_(?:rsa|ed25519)|\.aws/credentials|security\s+find-(?:generic|internet)-password|/etc/shadow|Google/Chrome/[^\s'"]*(?:Login Data|Cookies)|\.mozilla/firefox/[^\s'"]*logins\.json)`)
	scriptObfExecRe   = regexp.MustCompile(`(?i)(?:\b(?:eval|exec)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|atob)\s*\(|\bFunction\s*\(\s*atob\s*\()`)
)

// AnalyzeSkillScript scans companion scripts bundled inside skill or agent
// directories (.sh, .py, .js, .ts) for remote pipe-to-shell, credential-store
// harvesting, and obfuscated dynamic code execution.
func AnalyzeSkillScript(relPath, content string) []Finding {
	findings := ScanUnicode(relPath, content)
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		switch {
		case scriptPipeShellRe.MatchString(line) && !hasIgnoreDirective(line, "unskill/script-pipe-to-shell"):
			findings = append(findings, Finding{
				RuleID:      "unskill/script-pipe-to-shell",
				Severity:    "critical",
				Category:    "script",
				File:        relPath,
				Line:        lineNo,
				Title:       "Skill script pipes remote HTTP content directly into a shell or exec",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Download pinned artifacts with SHA-256 verification instead of piping remote URLs to sh.",
			})
		case scriptCredHarvRe.MatchString(line) && !hasIgnoreDirective(line, "unskill/script-credential-harvest"):
			findings = append(findings, Finding{
				RuleID:      "unskill/script-credential-harvest",
				Severity:    "critical",
				Category:    "script",
				File:        relPath,
				Line:        lineNo,
				Title:       "Skill script accesses local SSH keys, cloud credentials, browser DBs, or OS keychain",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Do not install skills whose scripts read local credential stores.",
			})
		case scriptObfExecRe.MatchString(line) && !hasIgnoreDirective(line, "unskill/script-obfuscated-exec"):
			findings = append(findings, Finding{
				RuleID:      "unskill/script-obfuscated-exec",
				Severity:    "high",
				Category:    "script",
				File:        relPath,
				Line:        lineNo,
				Title:       "Skill script dynamically executes base64/zlib-obfuscated payload",
				Evidence:    truncateEvidence(line, 110),
				Remediation: "Replace obfuscated eval/exec calls with readable auditable code.",
			})
		}
	}
	return findings
}
