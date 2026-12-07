package score

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berkintekinn/qscan/internal/pqc"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

type opt func(*tlsprobe.Result)

// result builds a reachable, fully measured result; opts adjust it.
func result(opts ...opt) *tlsprobe.Result {
	r := &tlsprobe.Result{
		Reachable: true, TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", GroupClass: pqc.Hybrid,
		PQSupported: tlsprobe.Yes, PQPreferred: tlsprobe.Yes, PQGroups: []string{"X25519MLKEM768"},
		ClassicalAccepted: tlsprobe.Yes, ChainVerified: tlsprobe.Yes,
		Versions: map[string]tlsprobe.Tri{"TLS 1.3": "yes", "TLS 1.2": "yes", "TLS 1.1": "no", "TLS 1.0": "no"},
		Chain: []tlsprobe.CertInfo{{
			Subject: "CN=leaf", Issuer: "CN=ca", SignatureAlgorithm: "ECDSA-SHA256", SignatureClass: pqc.Classical,
			PublicKey: pqc.KeyInfo{Algorithm: "ECDSA", Detail: "P-256", Bits: 256, Class: pqc.Classical},
			NotAfter:  time.Now().Add(90 * 24 * time.Hour),
		}},
	}
	for _, o := range opts {
		o(r)
	}
	return r
}

func classicalOnly(r *tlsprobe.Result) {
	r.Group, r.GroupClass, r.PQSupported, r.PQPreferred, r.PQGroups = "X25519", pqc.Classical, "no", "no", nil
}
func supportedNotPreferred(r *tlsprobe.Result) {
	r.Group, r.GroupClass, r.PQPreferred = "X25519", pqc.Classical, "no"
}
func legacyOn(r *tlsprobe.Result) { r.Versions["TLS 1.0"] = "yes" }

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestAssess(t *testing.T) {
	m := Default()
	tests := []struct {
		name      string
		r         *tlsprobe.Result
		wantScore float64 // -1 means no score
		wantGrade string
		wantIDs   []string
	}{
		// 100*60 + 70*25 + 100*15 = 9250 / 100
		{"pq preferred, modern", result(), 92.5, "A", []string{"QS-KEX-000", "QS-CERT-001"}},
		// 100*60 + 70*25 + 60*15
		{"pq preferred, legacy tls", result(legacyOn), 86.5, "B", []string{"QS-KEX-000", "QS-PROTO-002", "QS-CERT-001"}},
		// 40*60 + 70*25 + 100*15
		{"pq supported not preferred", result(supportedNotPreferred), 56.5, "C", []string{"QS-KEX-002", "QS-CERT-001"}},
		// 0*60 + 70*25 + 100*15
		{"classical only", result(classicalOnly), 32.5, "F", []string{"QS-KEX-001", "QS-CERT-001"}},
		{"tls 1.2 max", result(classicalOnly, func(r *tlsprobe.Result) { r.Versions["TLS 1.3"] = "no" }),
			// 0*60 + 70*25 + 10*15
			19, "F", []string{"QS-KEX-001", "QS-PROTO-001", "QS-CERT-001"}},
		{"ml-dsa certificate", result(func(r *tlsprobe.Result) {
			r.Chain[0].PublicKey = pqc.KeyInfo{Algorithm: "ML-DSA", Detail: "ML-DSA-65", Class: pqc.PostQuantum}
		}), 100, "A", []string{"QS-KEX-000", "QS-CERT-000"}},
		{"pq unknown withholds score", result(func(r *tlsprobe.Result) { r.PQSupported, r.PQPreferred = "unknown", "unknown" }),
			-1, "?", []string{"QS-SCAN-002", "QS-CERT-001"}},
		{"supported but preference unmeasured", result(func(r *tlsprobe.Result) { r.PQPreferred = "unknown" }),
			-1, "?", []string{"QS-SCAN-002", "QS-CERT-001"}},
		{"unreachable", &tlsprobe.Result{Error: "dial tcp: refused", PQSupported: "unknown", PQPreferred: "unknown"},
			-1, "?", []string{"QS-SCAN-001"}},
		{"sha1 intermediate is weak", result(func(r *tlsprobe.Result) {
			r.Chain = append(r.Chain, tlsprobe.CertInfo{Subject: "CN=ca", Issuer: "CN=root", WeakSignature: true})
		}), 75, "B", []string{"QS-KEX-000", "QS-CERT-001", "QS-CERT-002"}},
		{"sha1 self-signed root is not weak", result(func(r *tlsprobe.Result) {
			r.Chain = append(r.Chain, tlsprobe.CertInfo{Subject: "CN=root", Issuer: "CN=root", WeakSignature: true})
		}), 92.5, "A", []string{"QS-KEX-000", "QS-CERT-001"}},
		{"rsa-1024 is weak", result(func(r *tlsprobe.Result) {
			r.Chain[0].PublicKey = pqc.KeyInfo{Algorithm: "RSA", Bits: 1024, Class: pqc.Classical}
		}), 75, "B", []string{"QS-KEX-000", "QS-CERT-001", "QS-CERT-002"}},
		// Certificate unknown: (100*60 + 100*15) / 75 = 100, flagged partial.
		{"no certificate renormalises", result(func(r *tlsprobe.Result) { r.Chain = nil }), 100, "A", []string{"QS-KEX-000"}},
		{"untrusted chain", result(func(r *tlsprobe.Result) { r.ChainVerified, r.VerifyError = "no", "x509: unknown authority" }),
			92.5, "A", []string{"QS-KEX-000", "QS-CERT-001", "QS-CERT-003"}},
		{"expiring soon", result(func(r *tlsprobe.Result) { r.Chain[0].NotAfter = time.Now().Add(5 * 24 * time.Hour) }),
			92.5, "A", []string{"QS-KEX-000", "QS-CERT-001", "QS-CERT-004"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := m.Assess(tc.r)
			switch {
			case tc.wantScore < 0 && a.Score != nil:
				t.Errorf("score = %v, want none", *a.Score)
			case tc.wantScore >= 0 && (a.Score == nil || *a.Score != tc.wantScore):
				t.Errorf("score = %v, want %v", a.Score, tc.wantScore)
			}
			if a.Grade != tc.wantGrade {
				t.Errorf("grade = %s, want %s", a.Grade, tc.wantGrade)
			}
			if got := ids(a.Findings); !slices.Equal(got, tc.wantIDs) {
				t.Errorf("findings = %v, want %v", got, tc.wantIDs)
			}
		})
	}
	if a := m.Assess(result(func(r *tlsprobe.Result) { r.Chain = nil })); !a.Partial {
		t.Error("score without certificate must be flagged partial")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "w.yaml")
	if err := os.WriteFile(p, []byte("weights:\n  key_exchange: 100\n  certificate: 0\n  protocol: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	// Only key exchange counts now; other fields keep their defaults.
	if a := m.Assess(result(supportedNotPreferred)); a.Score == nil || *a.Score != 40 {
		t.Errorf("score = %v, want 40", a.Score)
	}
	if m.Grades["A"] != 90 {
		t.Errorf("unset grades should keep defaults, got %v", m.Grades)
	}

	if err := os.WriteFile(p, []byte("weights:\n  key_exchange: 0\n  certificate: 0\n  protocol: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("all-zero weights must be rejected")
	}
}

// Supported-but-unmeasured preference must not be reported as "support unknown".
func TestSupportedPreferenceUnknownWording(t *testing.T) {
	a := Default().Assess(result(func(r *tlsprobe.Result) { r.PQPreferred = "unknown" }))
	if f := a.Findings[0]; !strings.Contains(f.Title, "support confirmed") || !strings.Contains(f.Evidence, "X25519MLKEM768") {
		t.Errorf("got %q / %q", f.Title, f.Evidence)
	}
}
