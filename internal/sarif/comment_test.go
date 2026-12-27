package sarif

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

func TestRenderCommentBodyClean(t *testing.T) {
	rep := scan.Report{FilesScanned: 3}
	rep.Finalize()
	out := RenderCommentBody(rep)
	for _, want := range []string{"<!-- unskill-audit -->", "0 findings", "Scanned 3 files", "No findings detected."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "<details>") {
		t.Errorf("empty report should not include a details table: %s", out)
	}
}

func TestRenderCommentBodyBoundsAndEscapes(t *testing.T) {
	rep := scan.Report{FilesScanned: 23, Findings: []scan.Finding{{
		Severity: "critical",
		RuleID:   "unskill/rule",
		File:     "bad|name`.md\n\u202e",
		Line:     4,
		Title:    "</details><img src=x> @someone",
		Evidence: "sensitive evidence marker",
	}}}
	for i := 0; i < maxCommentFindings; i++ {
		rep.Findings = append(rep.Findings, scan.Finding{
			Severity: "low", RuleID: "unskill/other", File: fmt.Sprintf("file%02d.md", i),
			Title: strings.Repeat("x", maxCommentFieldRunes+50),
		})
	}
	rep.Finalize()
	out := RenderCommentBody(rep)
	for _, want := range []string{
		"1 critical, 0 high, 0 medium, 20 low",
		"Show findings (20 of 21)",
		"1 more findings not shown",
		"bad&#124;name&#96;.mdU+000AU+202E:4",
		"&#60;/details&#62;",
		"&#64;someone",
		strings.Repeat("x", maxCommentFieldRunes) + "…",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	for _, unwanted := range []string{"<img src=x>", "@someone", "\u202e", "sensitive evidence marker", "file19.md"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in output", unwanted)
		}
	}
	if strings.Count(out, "</details>") != 1 {
		t.Errorf("expected exactly one real details closer, got %s", out)
	}
}
