// Package code walks a source tree and hands claimed files to detectors,
// recording everything it does not examine as a coverage skip.
package code

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"rsascan/internal/finding"
)

// DefaultMaxFileSize is the largest file read into File.Data.
const DefaultMaxFileSize = 2 << 20

const (
	binarySniffLen = 8 << 10
	pemSniffLen    = 4 << 10
)

// Options tune a walk.
type Options struct {
	IncludeVendored bool  // descend into node_modules, vendor, build output, etc. (.git and rsa-scan-output are never scanned)
	MaxFileSize     int64 // 0 means DefaultMaxFileSize
}

// FileKind classifies a claimed file: "source:<lang>", "config:<name>",
// "manifest:<eco>", "keymaterial" or "text".
type FileKind string

// File is one claimed file with its contents.
type File struct {
	Rel  string // slash-separated, relative to the walk root
	Abs  string
	Data []byte
	Kind FileKind
}

var excludedDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	"target": true, ".venv": true, "venv": true, "__pycache__": true,
	".terraform": true, "Pods": true, "rsa-scan-output": true,
}

var sourceLang = map[string]string{
	".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go",
	".java": "java", ".kt": "kotlin", ".cs": "csharp", ".rs": "rust", ".c": "c",
	".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".php": "php",
	".rb": "ruby", ".swift": "swift",
}

var keyExts = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true,
	".pub": true, ".p7b": true, ".p12": true, ".pfx": true,
}

var namedConfigs = map[string]bool{
	"nginx.conf": true, "httpd.conf": true, "apache2.conf": true,
	"haproxy.cfg": true, "sshd_config": true, "ssh_config": true,
}

var configExts = map[string]bool{
	".conf": true, ".tf": true, ".yaml": true, ".yml": true, ".json": true, ".toml": true,
}

var manifestNames = map[string]string{
	"go.mod": "go", "package.json": "npm", "pyproject.toml": "python", "Pipfile": "python",
	"pom.xml": "maven", "packages.config": "nuget", "Cargo.toml": "cargo",
	"Gemfile": "ruby", "composer.json": "composer", "Package.swift": "swift",
}

// classify returns the claimed kind for a base filename, or "" if unclaimed.
// Manifest names beat config extensions; key-material extensions beat source.
func classify(name string) FileKind {
	if eco, ok := manifestNames[name]; ok {
		return FileKind("manifest:" + eco)
	}
	switch {
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		return "manifest:python"
	case strings.HasPrefix(name, "build.gradle"):
		return "manifest:gradle"
	case strings.HasSuffix(name, ".csproj"):
		return "manifest:nuget"
	}
	ext := strings.ToLower(filepath.Ext(name))
	if keyExts[ext] {
		return "keymaterial"
	}
	if lang, ok := sourceLang[ext]; ok {
		return FileKind("source:" + lang)
	}
	if namedConfigs[name] {
		return FileKind("config:" + name)
	}
	if strings.HasSuffix(name, ".env.example") {
		return "config:env"
	}
	if configExts[ext] {
		return FileKind("config:" + ext[1:])
	}
	return ""
}

// Walk visits every claimed, readable file under root (a directory or a single
// file) and returns coverage. Symlinks are never followed.
func Walk(root string, opt Options, visit func(File)) finding.Coverage {
	if opt.MaxFileSize <= 0 {
		opt.MaxFileSize = DefaultMaxFileSize
	}
	cov := finding.Coverage{Skipped: []finding.Skip{}, TargetsOK: []string{}}
	skip := func(rel string, r finding.SkipReason, detail string) {
		cov.Skipped = append(cov.Skipped, finding.Skip{Path: rel, Reason: r, Detail: detail})
	}

	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	// An explicitly named root may itself be a symlink: walk its target but
	// report Abs paths under the root as given.
	walkRoot := root
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		walkRoot = resolved
	}

	handleFile := func(rel, abs string, size int64) {
		kind := classify(filepath.Base(abs))
		if kind == "" {
			// R13: an unclaimed text file that starts like PEM is key material.
			if size > opt.MaxFileSize {
				skip(rel, "type-not-claimed", "")
				return
			}
			pemLike, err := looksLikePEM(abs)
			if err != nil {
				// It could be a key: unreadable, not merely unclaimed.
				skip(rel, "unreadable", err.Error())
				return
			}
			if !pemLike {
				skip(rel, "type-not-claimed", "")
				return
			}
			kind = "keymaterial"
		}
		if size > opt.MaxFileSize {
			skip(rel, "too-large", "")
			return
		}
		data, err := readFile(abs, opt.MaxFileSize)
		if err == errTooLarge {
			skip(rel, "too-large", "grew while reading")
			return
		}
		if err != nil {
			skip(rel, "unreadable", err.Error())
			return
		}
		if kind != "keymaterial" {
			if bytes.IndexByte(data[:min(len(data), binarySniffLen)], 0) >= 0 {
				skip(rel, "binary", "")
				return
			}
		}
		cov.FilesRead++
		visit(File{Rel: rel, Abs: abs, Data: data, Kind: kind})
	}

	info, err := os.Stat(walkRoot)
	if err != nil {
		skip(filepath.Base(root), "unreadable", err.Error())
		return cov
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			skip(filepath.Base(root), "type-not-claimed", "not a regular file")
			return cov
		}
		handleFile(filepath.Base(root), root, info.Size())
		return cov
	}

	_ = filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, err error) error {
		rel, rerr := filepath.Rel(walkRoot, path)
		if rerr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			skip(rel, "unreadable", err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == walkRoot {
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			skip(rel, "symlink", "not followed")
		case d.IsDir():
			if excludedDirs[d.Name()] && (!opt.IncludeVendored || d.Name() == ".git" || d.Name() == "rsa-scan-output") {
				skip(rel, "excluded-dir", "")
				return fs.SkipDir
			}
		case !d.Type().IsRegular():
			skip(rel, "type-not-claimed", "not a regular file")
		default:
			fi, ierr := d.Info()
			if ierr != nil {
				skip(rel, "unreadable", ierr.Error())
				return nil
			}
			handleFile(rel, filepath.Join(root, filepath.FromSlash(rel)), fi.Size())
		}
		return nil
	})
	return cov
}

var errTooLarge = errors.New("file exceeds size limit")

// readFile reads the whole file, or returns errTooLarge if it exceeds max
// bytes (for example because it grew after stat).
func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errTooLarge
	}
	return data, nil
}

// looksLikePEM reports whether the file is non-binary (no NUL in the first
// 8 KB) and its first 4 KB contains a PEM armor line. An error means the file
// could not be read.
func looksLikePEM(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, binarySniffLen))
	if err != nil {
		return false, err
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return false, nil
	}
	return bytes.Contains(head[:min(len(head), pemSniffLen)], []byte("-----BEGIN ")), nil
}
