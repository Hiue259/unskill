package sarif

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

// Keep sticky comments compact even when a repository produces many findings.
const maxCommentFindings = 20
const maxCommentFieldRunes = 100

// RenderCommentBody returns Markdown suitable for a sticky GitHub PR comment.
// The stable marker lets a caller find and update its own previous comment.
// Evidence is deliberately omitted because findings can include untrusted
// instructions. The full report remains available via --md, --json or --sarif.
func RenderCommentBody(rep scan.Report) string {
	var b strings.Builder
	b.WriteString("<!-- unskill-audit -->\n### unskill audit\n\n")
	fmt.Fprintf(&b, "**%d findings:** %d critical, %d high, %d medium, %d low\n\n",
		len(rep.Findings), rep.Summary["critical"], rep.Summary["high"], rep.Summary["medium"], rep.Summary["low"])
	fmt.Fprintf(&b, "Scanned %d files (%d skills, %d MCP servers, %d hooks).\n",
		rep.FilesScanned, rep.SkillsFound, rep.MCPServers, rep.HooksFound)
	if len(rep.Findings) == 0 {
		b.WriteString("\nNo findings detected.\n")
		return b.String()
	}

	shown := min(maxCommentFindings, len(rep.Findings))
	fmt.Fprintf(&b, "\n<details>\n<summary>Show findings (%d of %d)</summary>\n\n", shown, len(rep.Findings))
	b.WriteString("| Severity | Rule | Location | Title |\n| --- | --- | --- | --- |\n")
	for _, f := range rep.Findings[:shown] {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		fmt.Fprintf(&b, "| %s | <code>%s</code> | <code>%s</code> | <code>%s</code> |\n",
			commentField(strings.ToUpper(f.Severity)), commentField(f.RuleID), commentField(loc), commentField(f.Title))
	}
	if omitted := len(rep.Findings) - shown; omitted > 0 {
		fmt.Fprintf(&b, "\n%d more findings not shown. See the full audit report.\n", omitted)
	}
	b.WriteString("\n</details>\n")
	return b.String()
}

// commentField emits only a bounded, single-line text cell. Target-controlled
// filenames and titles must not inject HTML, mentions or Markdown table markup.
func commentField(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxCommentFieldRunes {
			b.WriteString("…")
			break
		}
		n++
		if !unicode.IsGraphic(r) {
			// Show invisible control/bidi runes rather than passing them on.
			fmt.Fprintf(&b, "U+%04X", r)
			continue
		}
		switch r {
		case '&', '<', '>', '|', '`', '[', ']', '*', '_', '@', '#', '\\', '~', '!', '(', ')':
			fmt.Fprintf(&b, "&#%d;", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
