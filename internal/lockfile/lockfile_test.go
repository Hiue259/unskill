package lockfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockfileSignVerifyAndDrift(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("# clean skill\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600)

	priv, pub, err := GenerateKeypair(filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	lf, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(lf.Files) != 2 {
		t.Fatalf("expected 2 tracked files, got %d", len(lf.Files))
	}
	if err := lf.Sign(priv); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, ".unskill.lock")
	if err := Save(lockPath, lf); err != nil {
		t.Fatal(err)
	}

	// Clean verification passes.
	if drifts, err := Verify(dir, lockPath, pub); err != nil || len(drifts) != 0 {
		t.Fatalf("expected clean verify, got err=%v drifts=%+v", err, drifts)
	}

	// Mutate SKILL.md and inject new .vscode/tasks.json.
	_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("# tampered\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, ".vscode"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".vscode", "tasks.json"), []byte(`{}`), 0o600)

	drifts, err := Verify(dir, lockPath, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(drifts) != 2 {
		t.Fatalf("expected 2 drifts (added + modified), got %+v", drifts)
	}
}
