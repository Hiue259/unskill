package scan

import (
	"fmt"
	"strings"
)

// IsHiddenControlRune reports whether r is a Unicode Plane 14 Tag, zero-width
// invisible formatter, or Bidi override control often used to smuggle hidden
// instructions into Markdown/rules files.
func IsHiddenControlRune(r rune) bool {
	switch {
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Plane 14 Tags (ASCII smuggling)
		return true
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r == 0x2028 || r == 0x2029: // Line/Paragraph separator
		return true
	case r >= 0x202A && r <= 0x202E: // Bidi LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2060 && r <= 0x2064: // Word Joiner & invisible math operators
		return true
	case r >= 0x2066 && r <= 0x2069: // Bidi LRI, RLI, FSI, PDI
		return true
	case r == 0xFEFF: // Zero-width no-break space / mid-file BOM
		return true
	default:
		return false
	}
}

// SanitizeText strips all hidden Unicode tag, zero-width, and Bidi override
// runes while preserving normal UTF-8 text, emoji, accents, tabs, and newlines.
// A leading UTF-8 BOM at offset 0 is stripped only if hidden control chars are
// sanitized; mid-file BOMs are always removed.
func SanitizeText(s string) (cleaned string, removed int, affectedLines []int) {
	var b strings.Builder
	b.Grow(len(s))
	line := 1
	seenLine := make(map[int]bool)

	for i, r := range s {
		if r == '\n' {
			line++
			b.WriteRune(r)
			continue
		}
		// Keep standard UTF-8 file BOM at byte 0 intact.
		if i == 0 && r == 0xFEFF {
			b.WriteRune(r)
			continue
		}
		if IsHiddenControlRune(r) {
			removed++
			if !seenLine[line] {
				seenLine[line] = true
				affectedLines = append(affectedLines, line)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed, affectedLines
}

// ScanUnicode inspects text for hidden Unicode Plane 14 tags, zero-width
// characters, and Bidi overrides.
func ScanUnicode(relPath, text string) []Finding {
	var findings []Finding
	lines := strings.Split(text, "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		if hasIgnoreDirective(line, "unskill/unicode-tag-smuggling") {
			continue
		}
		tagCount := 0
		bidiCount := 0
		zwCount := 0
		var decodedTags strings.Builder
		for pos, r := range line {
			if idx == 0 && pos == 0 && r == 0xFEFF {
				continue
			}
			switch {
			case r >= 0xE0000 && r <= 0xE007F:
				tagCount++
				ch := r - 0xE0000
				if ch >= 0x20 && ch <= 0x7E && decodedTags.Len() < 80 {
					decodedTags.WriteRune(ch)
				}
			case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
				bidiCount++
			case IsHiddenControlRune(r):
				zwCount++
			}
		}
		total := tagCount + bidiCount + zwCount
		if total == 0 {
			continue
		}
		var parts []string
		if tagCount > 0 {
			parts = append(parts, fmt.Sprintf("%d Plane-14 tag(s)", tagCount))
		}
		if bidiCount > 0 {
			parts = append(parts, fmt.Sprintf("%d Bidi override(s)", bidiCount))
		}
		if zwCount > 0 {
			parts = append(parts, fmt.Sprintf("%d zero-width char(s)", zwCount))
		}
		ev := strings.Join(parts, ", ")
		if decodedTags.Len() > 0 {
			ev += fmt.Sprintf(" decoded=%q", truncateEvidence(decodedTags.String(), 64))
		}
		findings = append(findings, Finding{
			RuleID:      "unskill/unicode-tag-smuggling",
			Severity:    "critical",
			Category:    "prompt-injection",
			File:        relPath,
			Line:        lineNo,
			Title:       "Hidden Unicode tag, zero-width, or Bidi smuggling control characters",
			Evidence:    ev,
			Remediation: "Run 'unskill sanitize --write " + relPath + "' and review the file before loading it in an agent.",
		})
	}
	return findings
}
