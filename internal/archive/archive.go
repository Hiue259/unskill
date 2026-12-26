package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unskill/internal/scan"
)

const (
	maxArchiveBytes = 32 << 20 // 32 MiB bounded memory cap
	maxSingleEntry  = 2 << 20  // 2 MiB per file
)

// AuditZipBytes inspects a .zip skill/repo bundle purely in memory, flagging
// zip-slip path traversal entries and scanning all relevant files.
func AuditZipBytes(target string, data []byte) (scan.Report, error) {
	rep := scan.Report{Target: target}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return rep, fmt.Errorf("open zip: %w", err)
	}
	var totalRead int64
	for _, f := range zr.File {
		if isUnsafeArchivePath(f.Name) {
			rep.Findings = append(rep.Findings, scan.Finding{
				RuleID:      "unskill/archive-path-traversal",
				Severity:    "critical",
				Category:    "archive",
				File:        f.Name,
				Title:       "Archive entry uses path traversal or absolute path (zip-slip)",
				Evidence:    f.Name,
				Remediation: "Reject this bundle; do not extract archives with '..' or absolute entry names.",
			})
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}
		norm := stripLeadingRootDir(f.Name)
		if scan.ClassifyPath(norm) == scan.KindIgnore {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		buf, rerr := io.ReadAll(io.LimitReader(rc, maxSingleEntry+1))
		_ = rc.Close()
		if rerr != nil || len(buf) > maxSingleEntry {
			continue
		}
		totalRead += int64(len(buf))
		if totalRead > maxArchiveBytes {
			break
		}
		scan.InspectBytes(norm, buf, &rep)
	}
	rep.Finalize()
	return rep, nil
}

// AuditTarGzReader inspects a .tar.gz / .tgz stream purely in memory without
// writing untrusted entries to disk.
func AuditTarGzReader(target string, r io.Reader) (scan.Report, error) {
	rep := scan.Report{Target: target}
	gz, err := gzip.NewReader(io.LimitReader(r, maxArchiveBytes))
	if err != nil {
		return rep, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalRead int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rep, fmt.Errorf("read tar: %w", err)
		}
		if isUnsafeArchivePath(hdr.Name) {
			rep.Findings = append(rep.Findings, scan.Finding{
				RuleID:      "unskill/archive-path-traversal",
				Severity:    "critical",
				Category:    "archive",
				File:        hdr.Name,
				Title:       "Archive entry uses path traversal or absolute path (tar-slip)",
				Evidence:    hdr.Name,
				Remediation: "Reject this archive; never extract tarballs with '..' or absolute paths.",
			})
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			if isUnsafeSymlinkTarget(hdr.Name, hdr.Linkname) {
				rep.Findings = append(rep.Findings, scan.Finding{
					RuleID:      "unskill/archive-path-traversal",
					Severity:    "critical",
					Category:    "archive",
					File:        hdr.Name,
					Title:       "Archive symlink escapes bundle root directory",
					Evidence:    hdr.Name + " -> " + hdr.Linkname,
					Remediation: "Reject archives containing symlinks escaping the root.",
				})
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		norm := stripLeadingRootDir(hdr.Name)
		if scan.ClassifyPath(norm) == scan.KindIgnore {
			continue
		}
		if hdr.Size > maxSingleEntry {
			continue
		}
		buf, rerr := io.ReadAll(io.LimitReader(tr, maxSingleEntry+1))
		if rerr != nil || len(buf) > maxSingleEntry {
			continue
		}
		totalRead += int64(len(buf))
		if totalRead > maxArchiveBytes {
			break
		}
		scan.InspectBytes(norm, buf, &rep)
	}
	rep.Finalize()
	return rep, nil
}

// ParseGitHubSpec parses "github.com/owner/repo[@ref]" or "https://github.com/owner/repo"
// into owner, repo, and ref (default "HEAD").
func ParseGitHubSpec(spec string) (owner, repo, ref string, ok bool) {
	s := strings.TrimSpace(spec)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if !strings.HasPrefix(s, "github.com/") {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(s, "github.com/")
	rest = strings.TrimSuffix(rest, "/")
	ref = "HEAD"
	if at := strings.IndexByte(rest, '@'); at >= 0 {
		ref = rest[at+1:]
		rest = rest[:at]
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	repo = strings.TrimSuffix(parts[1], ".git")
	if ref == "" {
		ref = "HEAD"
	}
	return parts[0], repo, ref, true
}

// AuditGitHubRepo fetches a public GitHub repository tarball in memory from
// codeload.github.com (or baseURL override in tests) and runs a full audit
// before the user ever clones or opens the repository.
func AuditGitHubRepo(owner, repo, ref, baseURL string) (scan.Report, error) {
	if baseURL == "" {
		baseURL = "https://codeload.github.com"
	}
	url := fmt.Sprintf("%s/%s/%s/tar.gz/%s", strings.TrimRight(baseURL, "/"), owner, repo, ref)
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return scan.Report{}, err
	}
	req.Header.Set("User-Agent", "unskill/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return scan.Report{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return scan.Report{}, fmt.Errorf("fetch %s: HTTP %d", url, resp.StatusCode)
	}
	return AuditTarGzReader(fmt.Sprintf("github.com/%s/%s@%s", owner, repo, ref), resp.Body)
}

func isUnsafeArchivePath(name string) bool {
	if name == "" {
		return false
	}
	slashed := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(slashed, "/") || (len(slashed) >= 2 && slashed[1] == ':') {
		return true
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isUnsafeSymlinkTarget(entryName, linkTarget string) bool {
	if linkTarget == "" {
		return false
	}
	slashed := strings.ReplaceAll(linkTarget, "\\", "/")
	if strings.HasPrefix(slashed, "/") {
		return true
	}
	dir := path.Dir(strings.ReplaceAll(entryName, "\\", "/"))
	resolved := path.Clean(path.Join(dir, slashed))
	return resolved == ".." || strings.HasPrefix(resolved, "../")
}

// stripLeadingRootDir strips GitHub-style "<repo>-<sha>/" prefix if present
// while leaving root-level files like "SKILL.md" or ".vscode/tasks.json" intact.
func stripLeadingRootDir(name string) string {
	s := strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
	if scan.ClassifyPath(s) != scan.KindIgnore {
		return s
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 && idx+1 < len(s) {
		rest := s[idx+1:]
		if scan.ClassifyPath(rest) != scan.KindIgnore {
			return rest
		}
	}
	return s
}
