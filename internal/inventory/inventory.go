// Package inventory finds cryptographic assets in a source tree: algorithm
// use in source code, crypto library dependencies, and certificate and key
// files. It reports file and line for every occurrence and never outputs key
// material.
package inventory

import (
	"bufio"
	"bytes"
	"cmp"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// Kind is where an occurrence was found.
type Kind string

const (
	KindSource      Kind = "source"
	KindDependency  Kind = "dependency"
	KindCertificate Kind = "certificate"
	KindPublicKey   Kind = "public-key"
	KindPrivateKey  Kind = "private-key"
)

// Occurrence is one place a cryptographic asset appears.
type Occurrence struct {
	File       string    `json:"file"` // slash-separated, relative to the scanned root
	Line       int       `json:"line"`
	Kind       Kind      `json:"kind"`
	Language   string    `json:"language,omitempty"`
	Algorithm  string    `json:"algorithm"`           // RSA, ECDSA, ML-KEM, ...; "unknown" if not determinable
	Primitive  Primitive `json:"primitive,omitempty"` // CycloneDX primitive
	Detail     string    `json:"detail,omitempty"`    // key size, curve, parameter set, library name
	Package    string    `json:"package,omitempty"`   // dependencies: name as declared (Maven: groupId:artifactId)
	Version    string    `json:"version,omitempty"`   // dependencies: exact version (pin or lockfile), never a range
	Class      pqc.Class `json:"class"`
	Rule       string    `json:"rule"`
	Confidence string    `json:"confidence"` // high: parsed; medium: API call; low: import or dependency only
	Test       bool      `json:"test,omitempty"`
	Snippet    string    `json:"snippet,omitempty"` // source line (never for key files)
	Subject    string    `json:"subject,omitempty"` // certificates
	NotAfter   string    `json:"not_after,omitempty"`
	SigAlg     string    `json:"signature_algorithm,omitempty"`
}

// Result is a complete inventory.
type Result struct {
	Root         string       `json:"root"`
	FilesScanned int          `json:"files_scanned"`
	Occurrences  []Occurrence `json:"occurrences"`
}

// Counts summarises occurrences by class.
func (r *Result) Counts() map[pqc.Class]int {
	m := map[pqc.Class]int{}
	for _, o := range r.Occurrences {
		m[o.Class]++
	}
	return m
}

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, "third_party": true,
	".venv": true, "venv": true, "__pycache__": true, "dist": true, "build": true, "target": true, ".idea": true, ".gradle": true,
}

var langByExt = map[string]string{
	".go": "go", ".py": "python", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript",
	".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
}

const maxFileSize = 2 << 20 // 2 MiB: larger files are almost always generated or binary

// Scan walks root. Vendored and generated directories (node_modules, vendor, ...) are skipped.
// All access goes through os.Root, so a malicious repository cannot use symlinks
// to make the scanner read files outside root.
func Scan(root string) (*Result, error) {
	res := &Result{Root: filepath.ToSlash(root), Occurrences: []Occurrence{}}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	fsys := r.FS()
	locks := lockVersions{}
	err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks and devices are not followed
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 {
			return nil
		}
		if eco, ok := lockFiles[strings.ToLower(d.Name())]; ok && info.Size() <= maxLockSize {
			data, err := fs.ReadFile(fsys, path)
			if err != nil {
				return err
			}
			locks.add(path, eco, data)
		}
		if info.Size() > maxFileSize {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		res.FilesScanned++
		res.Occurrences = append(res.Occurrences, scanFile(path, data)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	locks.resolve(res.Occurrences)
	slices.SortFunc(res.Occurrences, func(a, b Occurrence) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Algorithm, b.Algorithm))
	})
	return res, nil
}

func scanFile(rel string, data []byte) []Occurrence {
	var out []Occurrence
	test := isTest(rel)
	out = append(out, scanKeyMaterial(rel, data)...) // PEM blocks, DER certs, SSH keys anywhere
	if dep := scanManifest(rel, data); dep != nil {
		out = append(out, dep...)
	}
	lang := langByExt[strings.ToLower(filepath.Ext(rel))]
	if lang != "" && !bytes.Contains(data[:min(len(data), 8000)], []byte{0}) {
		out = append(out, scanSource(rel, lang, data)...)
	}
	for i := range out {
		out[i].Test = test
	}
	return out
}

func isTest(rel string) bool {
	l := "/" + strings.ToLower(rel)
	return strings.HasSuffix(l, "_test.go") || strings.Contains(l, "/test/") || strings.Contains(l, "/tests/") ||
		strings.Contains(l, "/testdata/") || strings.Contains(l, "/__tests__/") || strings.Contains(l, ".test.") ||
		strings.Contains(l, ".spec.") || strings.HasPrefix(filepath.Base(l), "test_")
}

// commentPrefix reports whether a trimmed line is a whole-line comment.
func commentPrefix(lang, line string) bool {
	if lang == "python" {
		return strings.HasPrefix(line, "#")
	}
	return strings.HasPrefix(line, "//") || strings.HasPrefix(line, "/*") || strings.HasPrefix(line, "*")
}

func scanSource(rel, lang string, data []byte) []Occurrence {
	var calls, imports []Occurrence
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxFileSize)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || commentPrefix(lang, trimmed) {
			continue
		}
		for _, r := range rules {
			if len(r.Langs) > 0 && !slices.Contains(r.Langs, lang) {
				continue
			}
			for _, m := range r.Re.FindAllStringSubmatch(line, -1) {
				for _, a := range resolve(r, m) {
					o := Occurrence{File: rel, Line: n, Kind: KindSource, Language: lang, Algorithm: a.Name, Primitive: a.Primitive,
						Class: a.Class, Rule: r.ID, Confidence: "medium", Snippet: snippet(trimmed)}
					if r.Detail != nil {
						o.Detail = r.Detail(m)
					}
					if r.IsImport {
						o.Confidence = "low"
						imports = append(imports, o)
					} else {
						calls = append(calls, o)
					}
				}
			}
		}
	}
	// An import is weaker evidence than a call: report it only when nothing in the
	// file shows how that algorithm family is used (e.g. only types are referenced).
	for _, im := range imports {
		if !slices.ContainsFunc(calls, func(c Occurrence) bool { return c.Algorithm == im.Algorithm }) {
			calls = append(calls, im)
		}
	}
	return calls
}

func resolve(r rule, m []string) []algo {
	if r.Resolve == nil {
		return []algo{r.Alg}
	}
	capture := m[0]
	if len(m) > 1 {
		capture = m[1]
	}
	var out []algo
	parts := []string{capture}
	if r.IsImport {
		parts = strings.Split(capture, ",") // "from x import padding, rsa, ec"
	}
	for _, p := range parts {
		if a, ok := r.Resolve(strings.TrimSpace(p)); ok && a.Name != "" {
			out = append(out, a)
		}
	}
	return out
}

// keyMaterialRe matches long base64 runs: inline keys, certificates or secrets.
var keyMaterialRe = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

// snippet shortens a source line for the report and withholds it when it may
// carry key material, so the inventory never republishes secrets.
func snippet(line string) string {
	if strings.Contains(line, "-----BEGIN") || keyMaterialRe.MatchString(line) {
		return "[redacted: possible key material]"
	}
	return truncate(line, 160)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
