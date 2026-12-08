package inventory

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"strings"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// lib is a known cryptography library. A dependency proves availability, not
// use, so general-purpose libraries are Unknown: check the source findings.
type lib struct {
	Provides string    // algorithm families it implements (public-key only)
	Class    pqc.Class // Classical: only quantum-vulnerable public-key crypto; PostQuantum: PQ-focused; Unknown: mixed
}

var libs = map[string]map[string]lib{
	"go": {
		"golang.org/x/crypto":                    {"SSH, Curve25519, Ed25519, OpenPGP (legacy)", pqc.Unknown},
		"github.com/cloudflare/circl":            {"ML-KEM, ML-DSA, SLH-DSA, X25519, Ed25519", pqc.Unknown},
		"github.com/golang-jwt/jwt":              {"JWT RS*/PS*/ES*/EdDSA/HS*", pqc.Unknown},
		"github.com/go-jose/go-jose":             {"JOSE RSA/ECDSA/EdDSA/ECDH-ES", pqc.Unknown},
		"github.com/open-quantum-safe/liboqs-go": {"ML-KEM, ML-DSA, SLH-DSA and other PQ schemes", pqc.PostQuantum},
		"filippo.io/mlkem768":                    {"ML-KEM-768", pqc.PostQuantum},
	},
	"pypi": {
		"cryptography":  {"RSA, ECDSA, ECDH, DH, DSA, Ed25519, X25519", pqc.Unknown},
		"pycryptodome":  {"RSA, ECC, DSA", pqc.Classical},
		"pycryptodomex": {"RSA, ECC, DSA", pqc.Classical},
		"pyopenssl":     {"OpenSSL bindings (RSA, ECDSA, DH)", pqc.Unknown},
		"paramiko":      {"SSH RSA, ECDSA, Ed25519, DSA, DH/ECDH key exchange", pqc.Classical},
		"rsa":           {"RSA", pqc.Classical},
		"ecdsa":         {"ECDSA, ECDH", pqc.Classical},
		"pynacl":        {"Curve25519, Ed25519", pqc.Classical},
		"pyjwt":         {"JWT RS*/PS*/ES*/EdDSA/HS*", pqc.Unknown},
		"python-jose":   {"JOSE RSA/ECDSA/HMAC", pqc.Unknown},
		"liboqs-python": {"ML-KEM, ML-DSA, SLH-DSA and other PQ schemes", pqc.PostQuantum},
		"oqs":           {"ML-KEM, ML-DSA, SLH-DSA and other PQ schemes", pqc.PostQuantum},
		"kyber-py":      {"ML-KEM", pqc.PostQuantum},
		"dilithium-py":  {"ML-DSA", pqc.PostQuantum},
	},
	"npm": {
		"node-forge":          {"RSA, Ed25519, X.509", pqc.Classical},
		"node-rsa":            {"RSA", pqc.Classical},
		"elliptic":            {"ECDSA, ECDH, EdDSA", pqc.Classical},
		"tweetnacl":           {"Curve25519, Ed25519", pqc.Classical},
		"@noble/curves":       {"ECDSA, ECDH, EdDSA", pqc.Classical},
		"@noble/post-quantum": {"ML-KEM, ML-DSA, SLH-DSA", pqc.PostQuantum},
		"jsonwebtoken":        {"JWT RS*/PS*/ES*/HS*", pqc.Unknown},
		"jose":                {"JOSE RSA/ECDSA/EdDSA/ECDH-ES", pqc.Unknown},
		"openpgp":             {"OpenPGP RSA/ECC", pqc.Unknown},
		"crystals-kyber":      {"Kyber/ML-KEM", pqc.PostQuantum},
	},
	"maven": {
		"bcprov":          {"BouncyCastle: RSA, EC, DH, DSA, ML-KEM, ML-DSA, SLH-DSA", pqc.Unknown},
		"bcpkix":          {"BouncyCastle PKIX/CMS", pqc.Unknown},
		"bcpg":            {"BouncyCastle OpenPGP", pqc.Unknown},
		"nimbus-jose-jwt": {"JOSE RSA/ECDSA/EdDSA/ECDH-ES", pqc.Unknown},
		"jjwt-api":        {"JWT RS*/PS*/ES*/HS*", pqc.Unknown},
	},
	"cargo": {
		"rsa":           {"RSA", pqc.Classical},
		"p256":          {"ECDSA/ECDH P-256", pqc.Classical},
		"p384":          {"ECDSA/ECDH P-384", pqc.Classical},
		"k256":          {"ECDSA secp256k1", pqc.Classical},
		"ed25519-dalek": {"Ed25519", pqc.Classical},
		"x25519-dalek":  {"X25519", pqc.Classical},
		"ring":          {"RSA, ECDSA, Ed25519, X25519", pqc.Unknown},
		"ml-kem":        {"ML-KEM", pqc.PostQuantum},
		"ml-dsa":        {"ML-DSA", pqc.PostQuantum},
		"pqcrypto":      {"PQ schemes", pqc.PostQuantum},
		"oqs":           {"ML-KEM, ML-DSA, SLH-DSA and other PQ schemes", pqc.PostQuantum},
	},
}

// dep is one declared dependency: Name as the ecosystem spells it (Maven:
// "groupId:artifactId") and Version only when it is exact, never a range.
type dep struct {
	name, version string
	line          int
}

var (
	goModRe    = regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]+/[\w.\-/]+)\s+(v\d[\w.\-+]*)`)
	pyReqRe    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*((?:[<>=!~;@].*)?)$`)
	pyQuotedRe = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*((?:[<>=!~;][^"']*)?)["']`)
	pyPinRe    = regexp.MustCompile(`^==\s*([A-Za-z0-9.+!\-]+)\s*(?:;.*)?$`) // PEP 440 exact pin only
	tomlKeyRe  = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*=`)
	npmRe      = regexp.MustCompile(`"(@?[a-z0-9][\w.\-]*(?:/[\w.\-]+)?)"\s*:\s*"([^"]*)"`)
	semverRe   = regexp.MustCompile(`^=?v?(\d+\.\d+\.\d+(?:[-+][\w.\-+]*)?)$`) // exact npm version, not a range
	gradleRe   = regexp.MustCompile(`["']([\w.\-]+):([\w.\-]+)(?::([\w.\-+]+))?(?:@\w+)?["']`)
	pomDepRe   = regexp.MustCompile(`(?s)<dependency>.*?</dependency>`)
	pomPropRe  = regexp.MustCompile(`(?s)<properties>(.*?)</properties>`)
	xmlElemRe  = regexp.MustCompile(`<([\w.\-]+)>\s*([^<]*?)\s*</([\w.\-]+)>`)
	mavenVarRe = regexp.MustCompile(`^\$\{([\w.\-]+)\}$`)
)

// manifestDeps extracts dependencies from a known manifest, with eco set; eco is "" otherwise.
func manifestDeps(base string, data []byte) (eco string, deps []dep) {
	perLine := func(f func(string) []dep) []dep {
		var out []dep
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), maxFileSize)
		for n := 1; sc.Scan(); n++ {
			for _, d := range f(sc.Text()) {
				d.line = n
				out = append(out, d)
			}
		}
		return out
	}
	py := func(re *regexp.Regexp) func(string) []dep {
		return func(l string) []dep {
			var out []dep
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				d := dep{name: m[1]}
				if p := pyPinRe.FindStringSubmatch(strings.TrimSpace(m[2])); p != nil {
					d.version = p[1]
				}
				out = append(out, d)
			}
			return out
		}
	}
	switch {
	case base == "go.mod":
		return "go", perLine(func(l string) []dep {
			if m := goModRe.FindStringSubmatch(l); m != nil {
				return []dep{{name: m[1], version: m[2]}}
			}
			return nil
		})
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return "pypi", perLine(py(pyReqRe))
	case base == "pyproject.toml" || base == "setup.py" || base == "setup.cfg" || base == "pipfile":
		return "pypi", perLine(func(l string) []dep {
			out := py(pyQuotedRe)(l)
			if m := tomlKeyRe.FindStringSubmatch(l); m != nil {
				out = append(out, dep{name: m[1]})
			}
			return out
		})
	case base == "package.json":
		return "npm", perLine(func(l string) []dep {
			var out []dep
			for _, m := range npmRe.FindAllStringSubmatch(l, -1) {
				d := dep{name: m[1]}
				if v := semverRe.FindStringSubmatch(m[2]); v != nil {
					d.version = v[1]
				}
				out = append(out, d)
			}
			return out
		})
	case base == "pom.xml":
		return "maven", pomDeps(data)
	case base == "build.gradle" || base == "build.gradle.kts":
		return "maven", perLine(func(l string) []dep {
			var out []dep
			for _, m := range gradleRe.FindAllStringSubmatch(l, -1) {
				out = append(out, dep{name: m[1] + ":" + m[2], version: m[3]})
			}
			return out
		})
	case base == "cargo.toml":
		// Cargo.toml holds requirements ("1.2" means ^1.2), so versions come from Cargo.lock.
		return "cargo", perLine(func(l string) []dep {
			if m := tomlKeyRe.FindStringSubmatch(l); m != nil {
				return []dep{{name: m[1]}}
			}
			return nil
		})
	}
	return "", nil
}

// pomDeps reads <dependency> blocks, resolving ${property} versions from <properties>.
func pomDeps(data []byte) []dep {
	props := map[string]string{}
	if m := pomPropRe.FindSubmatch(data); m != nil {
		for _, e := range xmlElemRe.FindAllSubmatch(m[1], -1) {
			if string(e[1]) == string(e[3]) {
				props[string(e[1])] = string(e[2])
			}
		}
	}
	lc := lineCounter{data: data, line: 1}
	var out []dep
	for _, loc := range pomDepRe.FindAllIndex(data, -1) {
		f := map[string]string{}
		for _, e := range xmlElemRe.FindAllSubmatch(data[loc[0]:loc[1]], -1) {
			f[string(e[1])] = string(e[2])
		}
		if f["artifactId"] == "" {
			continue
		}
		v := f["version"]
		if m := mavenVarRe.FindStringSubmatch(v); m != nil {
			v = props[m[1]] // unresolved (parent POM, BOM import) stays empty
		}
		if strings.ContainsAny(v, "[]()$,") {
			v = "" // a range or an unresolved expression is not a version
		}
		at := loc[0] + bytes.Index(data[loc[0]:loc[1]], []byte("<artifactId>"))
		out = append(out, dep{name: f["groupId"] + ":" + f["artifactId"], version: v, line: lc.at(at)})
	}
	return out
}

// scanManifest returns dependency occurrences for a known manifest file, else nil.
func scanManifest(rel string, data []byte) []Occurrence {
	eco, deps := manifestDeps(strings.ToLower(path.Base(rel)), data)
	if eco == "" {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	var out []Occurrence
	seen := map[string]bool{}
	for _, d := range deps {
		lookup := d.name
		if eco == "maven" {
			_, lookup, _ = strings.Cut(d.name, ":")
		}
		key, l, ok := lookupLib(eco, lookup)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Occurrence{File: rel, Line: d.line, Kind: KindDependency, Algorithm: l.Provides, Class: l.Class,
			Detail: eco + ":" + key, Package: d.name, Version: d.version, Rule: "dependency-" + eco, Confidence: "low",
			Snippet: snippet(strings.TrimSpace(lines[d.line-1]))})
	}
	return out
}

func lookupLib(eco, name string) (string, lib, bool) {
	n := strings.ToLower(name)
	if eco == "pypi" {
		n = strings.ReplaceAll(n, "_", "-")
	}
	if l, ok := libs[eco][n]; ok {
		return n, l, true
	}
	// Prefix match for module paths with major-version suffixes (github.com/golang-jwt/jwt/v5)
	// and Maven artifacts with JDK suffixes (bcprov-jdk18on).
	for k, l := range libs[eco] {
		if (eco == "go" || eco == "maven") && strings.HasPrefix(n, k) {
			return k, l, true
		}
	}
	return "", lib{}, false
}
