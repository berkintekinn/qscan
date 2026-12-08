package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// lockFiles maps a lockfile name to its ecosystem. Lockfiles record the exact
// version that was resolved, which manifests (ranges like ^1.2) do not.
var lockFiles = map[string]string{
	"package-lock.json": "npm",
	"cargo.lock":        "cargo",
	"poetry.lock":       "pypi",
	"uv.lock":           "pypi",
}

const maxLockSize = 32 << 20 // lockfiles of large monorepos exceed maxFileSize

// lockVersions holds resolved versions per "dir|eco", keyed by normalised package name.
type lockVersions map[string]map[string]string

func (lv lockVersions) add(rel, eco string, data []byte) {
	var v map[string]string
	if eco == "npm" {
		v = parsePackageLock(data)
	} else {
		v = parseTOMLPackages(data)
	}
	if eco == "pypi" {
		norm := make(map[string]string, len(v))
		for k, ver := range v {
			norm[pypiName(k)] = ver
		}
		v = norm
	}
	lv[path.Dir(rel)+"|"+eco] = v
}

// resolve fills missing versions of dependency occurrences from a lockfile in
// the same directory as their manifest.
func (lv lockVersions) resolve(occ []Occurrence) {
	for i, o := range occ {
		if o.Kind != KindDependency || o.Version != "" || o.Package == "" {
			continue
		}
		eco, _, _ := strings.Cut(o.Detail, ":")
		name := o.Package
		if eco == "pypi" {
			name = pypiName(name)
		}
		if v, ok := lv[path.Dir(o.File)+"|"+eco][name]; ok {
			occ[i].Version = v
		}
	}
}

// pypiName normalises a Python distribution name (PEP 503).
func pypiName(s string) string {
	return strings.ToLower(pypiSepRe.ReplaceAllString(s, "-"))
}

// parsePackageLock reads top-level packages from npm lockfile v1, v2 or v3.
func parsePackageLock(data []byte) map[string]string {
	var lock struct {
		Packages     map[string]struct{ Version string } `json:"packages"`
		Dependencies map[string]struct{ Version string } `json:"dependencies"`
	}
	out := map[string]string{}
	if json.Unmarshal(data, &lock) != nil {
		return out
	}
	for k, p := range lock.Dependencies { // v1
		out[k] = p.Version
	}
	for k, p := range lock.Packages { // v2/v3: only direct node_modules entries, not nested copies
		if name, ok := strings.CutPrefix(k, "node_modules/"); ok && !strings.Contains(name, "/node_modules/") && p.Version != "" {
			out[name] = p.Version
		}
	}
	return out
}

var pypiSepRe = regexp.MustCompile(`[-_.]+`)

var tomlStrRe = regexp.MustCompile(`^(name|version)\s*=\s*"([^"]*)"`)

// parseTOMLPackages reads [[package]] name/version pairs (Cargo.lock, poetry.lock,
// uv.lock). A name locked at several versions is ambiguous and left out.
func parseTOMLPackages(data []byte) map[string]string {
	out := map[string]string{}
	ambiguous := map[string]bool{}
	var name, version string
	flush := func() {
		if name == "" || version == "" {
			return
		}
		if old, ok := out[name]; ok && old != version {
			ambiguous[name] = true
		}
		out[name] = version
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxLockSize)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			flush()
			name, version = "", ""
			if l != "[[package]]" {
				name = "\x00" // inside another table: ignore its name/version keys
			}
			continue
		}
		if m := tomlStrRe.FindStringSubmatch(l); m != nil && name != "\x00" {
			if m[1] == "name" {
				name = m[2]
			} else {
				version = m[2]
			}
		}
	}
	flush()
	for n := range ambiguous {
		delete(out, n)
	}
	delete(out, "\x00")
	return out
}
