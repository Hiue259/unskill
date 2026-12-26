package lockfile

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

// Entry records the exact SHA-256 digest and byte size of one tracked agent file.
type Entry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Lockfile pins all discovered agent instruction files, hooks, IDE tasks,
// MCP configs, and skill scripts in a repository against post-audit rug-pulls.
type Lockfile struct {
	Version    int       `json:"version"`
	Generated  time.Time `json:"generated_at"`
	RootSHA256 string    `json:"root_sha256"`
	Signature  string    `json:"ed25519_sig,omitempty"`
	Files      []Entry   `json:"files"`
}

// Drift describes one discrepancy between disk and .unskill.lock.
type Drift struct {
	Kind   string `json:"kind"` // modified, added, removed, bad_signature
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

// Build scans root and builds a deterministic Lockfile over all tracked agent files.
func Build(root string) (Lockfile, error) {
	var entries []Entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "target", "dist", "build", ".next", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 2<<20 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)
		if !scan.IsLockTracked(rel) {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		entries = append(entries, Entry{
			Path:   rel,
			Size:   int64(len(raw)),
			SHA256: hex.EncodeToString(sum[:]),
		})
		return nil
	})
	if err != nil {
		return Lockfile{}, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	lf := Lockfile{
		Version:    1,
		Generated:  time.Now().UTC(),
		RootSHA256: computeRootHash(entries),
		Files:      entries,
	}
	return lf, nil
}

func computeRootHash(entries []Entry) string {
	h := sha256.New()
	for _, e := range entries {
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%s\n", e.Path, e.Size, e.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GenerateKeypair creates an Ed25519 private key (<prefix>.key, 0600) and
// public key (<prefix>.pub, 0644) encoded as hex.
func GenerateKeypair(prefix string) (privPath, pubPath string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privPath = prefix + ".key"
	pubPath = prefix + ".pub"
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return "", "", err
	}
	return privPath, pubPath, nil
}

// Sign attaches an Ed25519 signature over lf.RootSHA256 using the hex private key file.
func (lf *Lockfile) Sign(privKeyPath string) error {
	raw, err := os.ReadFile(privKeyPath)
	if err != nil {
		return err
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(keyBytes) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key file")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(keyBytes), []byte(lf.RootSHA256))
	lf.Signature = hex.EncodeToString(sig)
	return nil
}

// Save writes lf to path with deterministic indentation.
func Save(path string, lf Lockfile) error {
	buf, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(buf, '\n'), 0o644)
}

// Load reads a Lockfile JSON from path.
func Load(path string) (Lockfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Lockfile{}, err
	}
	var lf Lockfile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return Lockfile{}, err
	}
	return lf, nil
}

// Verify compares the current tracked files in root against lockPath and
// optionally validates lf.Signature against pubKeyPath.
func Verify(root, lockPath, pubKeyPath string) ([]Drift, error) {
	expected, err := Load(lockPath)
	if err != nil {
		return nil, err
	}
	var drifts []Drift

	if expected.RootSHA256 != computeRootHash(expected.Files) {
		drifts = append(drifts, Drift{
			Kind:   "bad_signature",
			Path:   lockPath,
			Detail: "lockfile root_sha256 does not match its own file entries",
		})
	}
	if pubKeyPath != "" {
		rawPub, err := os.ReadFile(pubKeyPath)
		if err != nil {
			return nil, err
		}
		pubBytes, err := hex.DecodeString(strings.TrimSpace(string(rawPub)))
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key file")
		}
		sigBytes, err := hex.DecodeString(strings.TrimSpace(expected.Signature))
		if err != nil || len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(expected.RootSHA256), sigBytes) {
			drifts = append(drifts, Drift{
				Kind:   "bad_signature",
				Path:   lockPath,
				Detail: "Ed25519 lockfile signature verification failed",
			})
		}
	}

	current, err := Build(root)
	if err != nil {
		return nil, err
	}
	expMap := make(map[string]Entry, len(expected.Files))
	for _, e := range expected.Files {
		expMap[e.Path] = e
	}
	curMap := make(map[string]Entry, len(current.Files))
	for _, e := range current.Files {
		curMap[e.Path] = e
	}

	for _, e := range expected.Files {
		cur, ok := curMap[e.Path]
		if !ok {
			drifts = append(drifts, Drift{Kind: "removed", Path: e.Path, Detail: "tracked file was removed"})
			continue
		}
		if cur.SHA256 != e.SHA256 {
			drifts = append(drifts, Drift{
				Kind:   "modified",
				Path:   e.Path,
				Detail: fmt.Sprintf("sha256 changed %s -> %s", e.SHA256[:12], cur.SHA256[:12]),
			})
		}
	}
	for _, e := range current.Files {
		if _, ok := expMap[e.Path]; !ok {
			drifts = append(drifts, Drift{
				Kind:   "added",
				Path:   e.Path,
				Detail: "new untracked agent rule, hook, task, or MCP config appeared",
			})
		}
	}
	sort.Slice(drifts, func(i, j int) bool {
		if drifts[i].Path != drifts[j].Path {
			return drifts[i].Path < drifts[j].Path
		}
		return drifts[i].Kind < drifts[j].Kind
	})
	return drifts, nil
}
