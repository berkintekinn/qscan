package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/berkintekinn/qscan/internal/tlstest"
)

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanEndToEnd(t *testing.T) {
	cert, _ := tlstest.Cert(t, tlstest.ECDSA256)
	pq := tlstest.Serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	classical := tlstest.Serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}})

	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# local test servers\n"+pq+"\n"+classical+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	code, stdout, stderr := cli(t, "scan", "-q", "-rate", "100", "-i", list, "-o", out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, f := range []string{"report.html", "report.json", "report.csv"} {
		if st, err := os.Stat(filepath.Join(out, f)); err != nil || st.Size() == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	if !strings.Contains(stdout, "1 preferred") || !strings.Contains(stdout, "1 classical-only") {
		t.Errorf("summary wrong:\n%s", stdout)
	}

	// Self-signed test certs fail verification, so scores are the same as with a real CA:
	// pq: 100*60+70*25+100*15 = 92.5; classical: 32.5; mean 62.5.
	code, _, stderr = cli(t, "scan", "-q", "-rate", "100", "-o", filepath.Join(dir, "gate"), "-format", "json", "-fail-under", "70", pq, classical)
	if code != 3 || !strings.Contains(stderr, "below --fail-under") {
		t.Errorf("fail-under: exit %d, stderr %q; want 3", code, stderr)
	}

	code, stdout, _ = cli(t, "diff", filepath.Join(out, "report.json"), filepath.Join(dir, "gate", "report.json"))
	if code != 0 || !strings.Contains(stdout, "No target changed") {
		t.Errorf("diff of identical scans: exit %d\n%s", code, stdout)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"scan"}, {"scan", "-format", "pdf", "x"}, {"diff", "a"}} {
		if code, _, _ := cli(t, args...); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
	}
	if code, _, _ := cli(t); code != 2 {
		t.Errorf("no args: exit %d, want 2", code)
	}
}

func TestRepo(t *testing.T) {
	dir := t.TempDir()
	src := `package x

import (
	"crypto/rand"
	"crypto/rsa"
)

func K() { rsa.GenerateKey(rand.Reader, 2048) }
`
	if err := os.WriteFile(filepath.Join(dir, "k.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := cli(t, "repo", dir)
	if code != 0 || !strings.Contains(stdout, "k.go:8") || !strings.Contains(stdout, "1 quantum-vulnerable") {
		t.Errorf("text output: exit %d\n%s", code, stdout)
	}
	cbom := filepath.Join(dir, "cbom.json")
	if code, _, stderr := cli(t, "repo", "-format", "cbom", "-o", cbom, dir); code != 0 {
		t.Fatalf("cbom: exit %d %s", code, stderr)
	}
	if b, _ := os.ReadFile(cbom); !strings.Contains(string(b), `"specVersion": "1.6"`) {
		t.Error("cbom output is not CycloneDX 1.6")
	}
	if code, _, _ := cli(t, "repo", "-fail-on-classical", dir); code != 3 {
		t.Errorf("--fail-on-classical: exit %d, want 3", code)
	}
}
