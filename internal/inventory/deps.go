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

var (
	goModRe    = regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]+/[\w.\-/]+?)(?:/v\d+)?\s+v\d`)
	pyReqRe    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@].*)?$`)
	pyQuotedRe = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;][^"']*)?["']`)
	tomlKeyRe  = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*=`)
	npmRe      = regexp.MustCompile(`"(@?[a-z0-9][\w.\-]*(?:/[\w.\-]+)?)"\s*:\s*"`)
	mavenRe    = regexp.MustCompile(`<artifactId>\s*([\w.\-]+)\s*</artifactId>`)
	gradleRe   = regexp.MustCompile(`["'][\w.\-]+:([\w.\-]+)(?::[^"']*)?["']`)
)

// scanManifest returns dependency occurrences for a known manifest file, else nil.
func scanManifest(rel string, data []byte) []Occurrence {
	base := strings.ToLower(path.Base(rel))
	var eco string
	var extract func(line string) []string
	one := func(re *regexp.Regexp) func(string) []string {
		return func(l string) []string {
			var out []string
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				out = append(out, m[1])
			}
			return out
		}
	}
	switch {
	case base == "go.mod":
		eco, extract = "go", one(goModRe)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		eco, extract = "pypi", one(pyReqRe)
	case base == "pyproject.toml" || base == "setup.py" || base == "setup.cfg" || base == "pipfile":
		eco, extract = "pypi", func(l string) []string { return append(one(pyQuotedRe)(l), one(tomlKeyRe)(l)...) }
	case base == "package.json":
		eco, extract = "npm", one(npmRe)
	case base == "pom.xml":
		eco, extract = "maven", one(mavenRe)
	case base == "build.gradle" || base == "build.gradle.kts":
		eco, extract = "maven", one(gradleRe)
	case base == "cargo.toml":
		eco, extract = "cargo", one(tomlKeyRe)
	default:
		return nil
	}
	var out []Occurrence
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxFileSize)
	for n := 1; sc.Scan(); n++ {
		for _, name := range extract(sc.Text()) {
			key, l, ok := lookupLib(eco, name)
			if !ok || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Occurrence{File: rel, Line: n, Kind: KindDependency, Algorithm: l.Provides, Class: l.Class,
				Detail: eco + ":" + key, Rule: "dependency-" + eco, Confidence: "low", Snippet: truncate(strings.TrimSpace(sc.Text()), 160)})
		}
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
