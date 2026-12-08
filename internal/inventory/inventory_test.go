package inventory

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xeipuuv/gojsonschema"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// copyDir copies the fixture repo so generated key material never lands in the source tree.
func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func sshStr(s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...)
}

// addKeyMaterial writes certificates and keys generated at test time.
func addKeyMaterial(t *testing.T, root string) {
	t.Helper()
	write := func(name string, b []byte) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.example"},
		NotBefore: time.Now(), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	// A bundle: line 1 note, certificate starts on line 2.
	write("certs/server.pem", append([]byte("# server cert\n"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...))
	write("certs/server.der", der)

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	write("keys/legacy.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))
	write("keys/enc.key", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0x30, 0x00}}))

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	edBlob := append(sshStr([]byte("ssh-ed25519")), sshStr(pub)...)
	rsaBlob := append(sshStr([]byte("ssh-rsa")), sshStr(big.NewInt(int64(rk.E)).Bytes())...)
	rsaBlob = append(rsaBlob, sshStr(append([]byte{0}, rk.N.Bytes()...))...)
	write("deploy/authorized_keys", []byte(fmt.Sprintf("ssh-ed25519 %s ops\nssh-rsa %s ci\n",
		base64.StdEncoding.EncodeToString(edBlob), base64.StdEncoding.EncodeToString(rsaBlob))))

	// openssh-key-v1 with an unencrypted header; the private section is irrelevant to the scanner.
	var k bytes.Buffer
	k.WriteString("openssh-key-v1\x00")
	k.Write(sshStr([]byte("none")))
	k.Write(sshStr([]byte("none")))
	k.Write(sshStr(nil))
	k.Write(binary.BigEndian.AppendUint32(nil, 1))
	k.Write(sshStr(edBlob))
	write("deploy/id_ed25519", pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: k.Bytes()}))
}

type want struct {
	file      string
	line      int
	algorithm string
	kind      Kind
	detail    string
}

func find(occ []Occurrence, w want) bool {
	for _, o := range occ {
		if o.File == w.file && o.Line == w.line && o.Algorithm == w.algorithm && o.Kind == w.kind && (w.detail == "" || o.Detail == w.detail) {
			return true
		}
	}
	return false
}

func scanFixture(t *testing.T) *Result {
	t.Helper()
	root := copyDir(t, "testdata/repo")
	addKeyMaterial(t, root)
	res, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestScanFindsAssets(t *testing.T) {
	res := scanFixture(t)
	wants := []want{
		// Go: calls, plus an import only used for types.
		{"svc/keys.go", 5, "Ed25519", KindSource, ""},
		{"svc/keys.go", 14, "RSA", KindSource, ""},
		{"svc/keys.go", 15, "ECDSA", KindSource, ""},
		{"svc/keys.go", 15, "EC", KindSource, ""},
		{"svc/keys.go", 16, "ML-KEM", KindSource, "ML-KEM-768"},
		// Python
		{"py/sign.py", 5, "RSA", KindSource, ""},
		{"py/sign.py", 6, "ECDH", KindSource, ""},
		{"py/sign.py", 7, "RSA", KindSource, ""},
		{"py/sign.py", 8, "ML-KEM", KindSource, "ML-KEM-768"},
		// Java
		{"java/Crypto.java", 6, "ECDSA", KindSource, ""},
		{"java/Crypto.java", 7, "RSA", KindSource, ""},
		{"java/Crypto.java", 9, "X25519", KindSource, ""},
		// TypeScript, including a JWT algorithm
		{"web/token.ts", 4, "EC", KindSource, ""},
		{"web/token.ts", 5, "ECDSA", KindSource, ""},
		{"web/token.ts", 6, "ECDH", KindSource, ""},
		// C / OpenSSL
		{"native/tls.c", 6, "RSA", KindSource, ""},
		{"native/tls.c", 7, "X25519", KindSource, ""},
		// Dependencies
		{"go.mod", 6, "JWT RS*/PS*/ES*/EdDSA/HS*", KindDependency, "go:github.com/golang-jwt/jwt"},
		{"go.mod", 7, "SSH, Curve25519, Ed25519, OpenPGP (legacy)", KindDependency, "go:golang.org/x/crypto"},
		{"requirements.txt", 1, "RSA, ECDSA, ECDH, DH, DSA, Ed25519, X25519", KindDependency, "pypi:cryptography"},
		{"requirements.txt", 2, "SSH RSA, ECDSA, Ed25519, DSA, DH/ECDH key exchange", KindDependency, "pypi:paramiko"},
		{"package.json", 5, "ML-KEM, ML-DSA, SLH-DSA", KindDependency, "npm:@noble/post-quantum"},
		{"pom.xml", 8, "BouncyCastle: RSA, EC, DH, DSA, ML-KEM, ML-DSA, SLH-DSA", KindDependency, "maven:bcprov"},
		// Certificates and keys (metadata only)
		{"certs/server.pem", 2, "ECDSA", KindCertificate, "P-256"},
		{"certs/server.der", 1, "ECDSA", KindCertificate, "P-256"},
		{"keys/legacy.key", 1, "RSA", KindPrivateKey, "2048 bits"},
		{"keys/enc.key", 1, "unknown", KindPrivateKey, "encrypted PKCS#8"},
		{"deploy/authorized_keys", 1, "Ed25519", KindPublicKey, ""},
		{"deploy/authorized_keys", 2, "RSA", KindPublicKey, "2048 bits"},
		{"deploy/id_ed25519", 1, "Ed25519", KindPrivateKey, ""},
	}
	for _, w := range wants {
		if !find(res.Occurrences, w) {
			t.Errorf("missing %+v", w)
		}
	}
	for _, o := range res.Occurrences {
		switch {
		case strings.HasPrefix(o.File, "node_modules/"):
			t.Errorf("vendored directory must be skipped: %+v", o)
		case o.File == "svc/keys.go" && o.Line == 12, o.File == "py/sign.py" && o.Line == 4:
			t.Errorf("comment must not be reported: %+v", o)
		case o.File == "java/Crypto.java" && o.Line == 8:
			t.Errorf("symmetric AES must not be reported: %+v", o)
		case o.Detail == "go:github.com/stretchr/testify" || o.Detail == "pypi:requests" || o.Detail == "npm:react":
			t.Errorf("non-crypto dependency reported: %+v", o)
		case o.File == "svc/keys.go" && o.Line >= 4 && o.Line <= 9 && o.Algorithm != "Ed25519":
			t.Errorf("import must be suppressed when the file calls that algorithm: %+v", o)
		}
	}
	// No key material may leak into the output.
	b, _ := json.Marshal(res)
	if bytes.Contains(b, []byte("BEGIN")) || bytes.Contains(b, []byte("AAAA")) {
		t.Error("output contains key material")
	}
	if c := res.Counts(); c[pqc.Classical] == 0 || c[pqc.PostQuantum] == 0 {
		t.Errorf("expected both classical and PQ assets, got %v", c)
	}
}

func TestCBOMValidatesAgainstCycloneDX16(t *testing.T) {
	res := scanFixture(t)
	var buf bytes.Buffer
	if err := res.WriteCBOM(&buf, "test"); err != nil {
		t.Fatal(err)
	}
	schemaDir := cyclonedxSchemaDir(t)
	loader := gojsonschema.NewReferenceLoader("file:///" + filepath.ToSlash(filepath.Join(schemaDir, "bom-1.6.schema.json")))
	out, err := gojsonschema.Validate(loader, gojsonschema.NewBytesLoader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !out.Valid() {
		for _, e := range out.Errors() {
			t.Errorf("schema: %s", e)
		}
	}

	var bom struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			BOMRef           string `json:"bom-ref"`
			Name             string `json:"name"`
			CryptoProperties *struct {
				AssetType           string `json:"assetType"`
				AlgorithmProperties *struct {
					NistQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Evidence *struct {
				Occurrences []struct {
					Location string `json:"location"`
					Line     int    `json:"line"`
				} `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != "1.6" {
		t.Errorf("specVersion %s", bom.SpecVersion)
	}
	refs := map[string]bool{}
	var rsa bool
	for _, c := range bom.Components {
		if refs[c.BOMRef] {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
		if c.Name == "RSA" && c.CryptoProperties != nil && c.CryptoProperties.AssetType == "algorithm" {
			rsa = true
			if l := c.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel; l == nil || *l != 0 {
				t.Error("RSA must have nistQuantumSecurityLevel 0")
			}
			if c.Evidence == nil || len(c.Evidence.Occurrences) < 3 {
				t.Errorf("RSA should carry all source occurrences as evidence, got %+v", c.Evidence)
			}
		}
	}
	if !rsa {
		t.Error("no RSA algorithm component")
	}
}

// cyclonedxSchemaDir locates the official schemas shipped with the cyclonedx-go module.
func cyclonedxSchemaDir(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/CycloneDX/cyclonedx-go").Output()
	if err != nil {
		t.Skipf("cannot locate cyclonedx-go module: %v", err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), "schema")
}

func TestScanDoesNotFollowSymlinksOutsideRoot(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package x\nvar _ = rsa.GenerateKey\nfunc f() { rsa.GenerateKey(nil, 1) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(root, "file.go")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	res, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Occurrences) != 0 {
		t.Errorf("scanner followed a symlink out of the root: %+v", res.Occurrences)
	}
}

func TestSnippetRedactsKeyMaterial(t *testing.T) {
	for _, line := range []string{
		`key := "-----BEGIN RSA PRIVATE KEY-----"`,
		`priv = rsa.import_key("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt")`,
	} {
		if got := snippet(line); !strings.HasPrefix(got, "[redacted") {
			t.Errorf("snippet(%q) = %q, want redacted", line, got)
		}
	}
	if got := snippet("k, _ := rsa.GenerateKey(rand.Reader, 2048)"); got != "k, _ := rsa.GenerateKey(rand.Reader, 2048)" {
		t.Errorf("ordinary line changed: %q", got)
	}
}

func TestSSHRSAEmptyModulusIsUnknown(t *testing.T) {
	blob := append(sshStr([]byte("ssh-rsa")), sshStr([]byte{1, 0, 1})...)
	blob = append(blob, sshStr(nil)...)
	if a, detail := sshPublicKey(blob); a.Class != pqc.Unknown || detail != "unparsed ssh key" {
		t.Errorf("got %v %q, want unknown / unparsed ssh key", a, detail)
	}
}

func TestScanPEMLineNumbersAndCap(t *testing.T) {
	data := []byte("x\n-----BEGIN JUNK\ny\n-----BEGIN JUNK\n")
	_ = scanPEM("f", data) // malformed blocks: must terminate without output
	lc := lineCounter{data: data, line: 1}
	if got := lc.at(2); got != 2 {
		t.Errorf("line at 2 = %d, want 2", got)
	}
	if got := lc.at(len(data) - 1); got != 4 {
		t.Errorf("line at end = %d, want 4", got)
	}
	// Far more candidates than the cap: bounded work, no hang.
	many := bytes.Repeat([]byte("-----BEGIN \n"), maxPEMBlocks*4)
	if out := scanPEM("f", many); len(out) != 0 {
		t.Errorf("got %d occurrences from junk", len(out))
	}
}

func TestDependencyVersions(t *testing.T) {
	res := scanFixture(t)
	want := map[string][2]string{ // detail -> package, version
		"go:github.com/golang-jwt/jwt": {"github.com/golang-jwt/jwt/v5", "v5.2.1"},
		"pypi:cryptography":            {"cryptography", "43.0.1"},
		"pypi:paramiko":                {"paramiko", ""},                            // ">=3.4" is a range, not a version
		"npm:@noble/post-quantum":      {"@noble/post-quantum", "0.2.1"},            // from package-lock.json, not "^0.2.0"
		"maven:bcprov":                 {"org.bouncycastle:bcprov-jdk18on", "1.80"}, // ${bc.version} resolved
	}
	for _, o := range res.Occurrences {
		if w, ok := want[o.Detail]; ok {
			if o.Package != w[0] || o.Version != w[1] {
				t.Errorf("%s: got %q@%q, want %q@%q", o.Detail, o.Package, o.Version, w[0], w[1])
			}
			delete(want, o.Detail)
		}
	}
	for d := range want {
		t.Errorf("dependency %s not found", d)
	}
}

func TestPurl(t *testing.T) {
	for _, tc := range []struct{ eco, name, version, want string }{
		{"maven", "org.bouncycastle:bcprov-jdk18on", "1.80", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"},
		{"maven", ":bcprov-jdk18on", "", ""},
		{"npm", "@noble/post-quantum", "0.2.1", "pkg:npm/%40noble/post-quantum@0.2.1"},
		{"pypi", "Py_YAML", "", "pkg:pypi/py-yaml"},
		{"go", "github.com/golang-jwt/jwt/v5", "v5.2.1", "pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1"},
	} {
		if got := purl(tc.eco, tc.name, tc.version); got != tc.want {
			t.Errorf("purl(%s, %s, %s) = %q, want %q", tc.eco, tc.name, tc.version, got, tc.want)
		}
	}
}

func TestParseTOMLPackages(t *testing.T) {
	lock := []byte(`version = 4

[[package]]
name = "ring"
version = "0.17.8"

[[package]]
name = "rand"
version = "0.8.5"

[[package]]
name = "rand"
version = "0.9.0"

[metadata]
name = "not-a-package"
version = "1"
`)
	got := parseTOMLPackages(lock)
	if got["ring"] != "0.17.8" {
		t.Errorf("ring = %q", got["ring"])
	}
	if _, ok := got["rand"]; ok {
		t.Error("rand is locked at two versions and must be left out")
	}
	if _, ok := got["not-a-package"]; ok {
		t.Error("non-package tables must be ignored")
	}
}
