package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berkintekinn/qscan/internal/pqc"
	"github.com/berkintekinn/qscan/internal/tlstest"
)

func probe(t *testing.T, cfg *tls.Config, kt tlstest.KeyType) *Result {
	t.Helper()
	cert, pool := tlstest.Cert(t, kt)
	if cfg.GetConfigForClient == nil {
		cfg.Certificates = []tls.Certificate{cert}
	} else {
		cfg = tlstest.PrefersClassical(cert)
	}
	addr := tlstest.Serve(t, cfg)
	return Probe(context.Background(), addr, Options{Timeout: 3 * time.Second, RootCAs: pool})
}

func TestProbe(t *testing.T) {
	prefers := tlstest.PrefersClassical(tls.Certificate{}) // placeholder; probe() rebuilds it with a real cert
	tests := []struct {
		name          string
		cfg           *tls.Config
		key           tlstest.KeyType
		wantGroup     string
		wantSupported Tri
		wantPreferred Tri
		wantPQGroups  []string
		wantClassical Tri
		wantVersions  map[string]Tri
		wantKey       string
		wantSigClass  pqc.Class
	}{
		{
			name: "pq-only server", key: tlstest.ECDSA256,
			cfg:       &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
			wantGroup: "X25519MLKEM768", wantSupported: Yes, wantPreferred: Yes,
			wantPQGroups: []string{"X25519MLKEM768"}, wantClassical: No,
			wantVersions: map[string]Tri{"TLS 1.3": Yes, "TLS 1.2": No, "TLS 1.1": No, "TLS 1.0": No},
			wantKey:      "ECDSA P-256", wantSigClass: pqc.Classical,
		},
		{
			name: "classical-only server", key: tlstest.RSA2048,
			cfg:       &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
			wantGroup: "X25519", wantSupported: No, wantPreferred: No,
			wantPQGroups: []string{}, wantClassical: Yes,
			wantVersions: map[string]Tri{"TLS 1.3": Yes, "TLS 1.2": Yes, "TLS 1.1": No, "TLS 1.0": No},
			wantKey:      "RSA-2048", wantSigClass: pqc.Classical,
		},
		{
			name: "supports PQ but prefers classical", key: tlstest.ECDSA256, cfg: prefers,
			wantGroup: "X25519", wantSupported: Yes, wantPreferred: No,
			wantPQGroups: []string{"X25519MLKEM768"}, wantClassical: Yes,
			wantKey: "ECDSA P-256", wantSigClass: pqc.Classical,
		},
		{
			name: "all hybrid groups", key: tlstest.ECDSA256,
			cfg:       &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519}},
			wantGroup: "X25519MLKEM768", wantSupported: Yes, wantPreferred: Yes,
			wantPQGroups:  []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"},
			wantClassical: Yes, wantKey: "ECDSA P-256", wantSigClass: pqc.Classical,
		},
		{
			name: "legacy TLS 1.0-1.2 server", key: tlstest.RSA2048,
			cfg:       &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12},
			wantGroup: "X25519", wantSupported: No, wantPreferred: No,
			wantPQGroups: []string{}, wantClassical: Yes,
			wantVersions: map[string]Tri{"TLS 1.3": No, "TLS 1.2": Yes, "TLS 1.1": Yes, "TLS 1.0": Yes},
			wantKey:      "RSA-2048", wantSigClass: pqc.Classical,
		},
		{
			name: "ML-DSA certificate", key: tlstest.MLDSA65,
			cfg:       &tls.Config{MinVersion: tls.VersionTLS13},
			wantGroup: "X25519MLKEM768", wantSupported: Yes, wantPreferred: Yes,
			wantPQGroups:  []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
			wantClassical: Yes, wantKey: "ML-DSA ML-DSA-65", wantSigClass: pqc.PostQuantum,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := probe(t, tc.cfg, tc.key)
			if !r.Reachable || r.Error != "" {
				t.Fatalf("unexpected failure: reachable=%v err=%q handshakes=%+v", r.Reachable, r.Error, r.Handshakes)
			}
			if r.Group != tc.wantGroup {
				t.Errorf("group = %q, want %q", r.Group, tc.wantGroup)
			}
			if r.PQSupported != tc.wantSupported || r.PQPreferred != tc.wantPreferred {
				t.Errorf("pq supported/preferred = %s/%s, want %s/%s", r.PQSupported, r.PQPreferred, tc.wantSupported, tc.wantPreferred)
			}
			if !slices.Equal(r.PQGroups, tc.wantPQGroups) {
				t.Errorf("pq groups = %v, want %v", r.PQGroups, tc.wantPQGroups)
			}
			if r.ClassicalAccepted != tc.wantClassical {
				t.Errorf("classical accepted = %s, want %s", r.ClassicalAccepted, tc.wantClassical)
			}
			for v, want := range tc.wantVersions {
				if r.Versions[v] != want {
					t.Errorf("version %s = %s, want %s", v, r.Versions[v], want)
				}
			}
			leaf := r.Leaf()
			if leaf == nil {
				t.Fatal("no certificate recorded")
			}
			if leaf.PublicKey.String() != tc.wantKey || leaf.SignatureClass != tc.wantSigClass {
				t.Errorf("leaf key/sig = %s/%s, want %s/%s", leaf.PublicKey, leaf.SignatureClass, tc.wantKey, tc.wantSigClass)
			}
			if tc.wantVersions["TLS 1.3"] == No {
				if len(r.Notes) == 0 || slices.ContainsFunc(r.Handshakes, func(h Handshake) bool { return strings.HasPrefix(h.Name, "pq-only") }) {
					t.Errorf("TLS 1.2 server: PQ probes must be skipped with a note; notes=%v", r.Notes)
				}
			}
			if r.ChainVerified != Yes {
				t.Errorf("chain not verified: %s", r.VerifyError)
			}
		})
	}
}

func TestProbeUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens here now
	r := Probe(context.Background(), addr, Options{Timeout: 2 * time.Second})
	if r.Reachable || r.Error == "" {
		t.Fatalf("expected unreachable with error, got reachable=%v err=%q", r.Reachable, r.Error)
	}
	// Nothing was measured, so nothing may be claimed.
	if r.PQSupported != Unknown || r.PQPreferred != Unknown || r.ClassicalAccepted != Unknown {
		t.Errorf("unreachable target must stay unknown, got %s/%s/%s", r.PQSupported, r.PQPreferred, r.ClassicalAccepted)
	}
}

func TestProbeUntrustedChain(t *testing.T) {
	cert, _ := tlstest.Cert(t, tlstest.ECDSA256)
	addr := tlstest.Serve(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	_, otherPool := tlstest.Cert(t, tlstest.ECDSA256)
	r := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second, RootCAs: otherPool})
	if r.ChainVerified != No || r.VerifyError == "" {
		t.Errorf("chain verified = %s (%q), want no with error", r.ChainVerified, r.VerifyError)
	}
	if r.Leaf() == nil {
		t.Error("certificate should still be recorded when verification fails")
	}
}

func TestParseTarget(t *testing.T) {
	tests := []struct{ in, host, addr string }{
		{"example.com", "example.com", "example.com:443"},
		{"example.com:8443", "example.com", "example.com:8443"},
		{"https://example.com/path", "example.com", "example.com:443"},
		{" example.com ", "example.com", "example.com:443"},
		{"[::1]:8443", "::1", "[::1]:8443"},
		{"::1", "::1", "[::1]:443"},
	}
	for _, tc := range tests {
		host, addr, err := ParseTarget(tc.in)
		if err != nil || host != tc.host || addr != tc.addr {
			t.Errorf("ParseTarget(%q) = %q, %q, %v; want %q, %q", tc.in, host, addr, err, tc.host, tc.addr)
		}
	}
	for _, bad := range []string{"", "   ", "exa mple.com"} {
		if _, _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) should fail", bad)
		}
	}
}

func TestClassifyErr(t *testing.T) {
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	tests := []struct {
		name string
		err  error
		want Tri
	}{
		{"alert", &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}, No},
		{"eof after hello", fmt.Errorf("handshake: %w", io.EOF), No},
		{"reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, No},
		{"timeout", timeout, Unknown},
		{"dial refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, Unknown},
		{"wrong group", errors.New("tls: server selected unsupported group"), No},
		{"not tls", errors.New("tls: first record does not look like a TLS handshake"), Unknown},
	}
	for _, tc := range tests {
		if got := classifyErr(tc.err); got != tc.want {
			t.Errorf("%s: classifyErr = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestErrTextHidesLocalAddress(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(192, 168, 1, 8), Port: 57243}
	remote := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 443}
	got := errText(fmt.Errorf("handshake: %w", &net.OpError{Op: "read", Net: "tcp", Source: local, Addr: remote, Err: syscall.ECONNRESET}))
	if strings.Contains(got, "192.168.1.8") || !strings.Contains(got, "203.0.113.5:443") {
		t.Errorf("errText = %q: must drop the local address and keep the remote one", got)
	}
}

// A server that answers TCP but completes no handshake must not be scored:
// its refusals say nothing about PQ or protocol versions.
func TestProbeRejectsEverything(t *testing.T) {
	addr := tlstest.Serve(t, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("reject all")
	}})
	r := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second})
	if r.Reachable || r.Error == "" {
		t.Fatalf("Reachable=%v Error=%q, want unreachable with error", r.Reachable, r.Error)
	}
	if r.PQSupported != Unknown || r.PQPreferred != Unknown || r.ClassicalAccepted != Unknown {
		t.Errorf("PQ/classical = %s/%s/%s, want all unknown", r.PQSupported, r.PQPreferred, r.ClassicalAccepted)
	}
	for v, got := range r.Versions {
		if got != Unknown {
			t.Errorf("%s = %s, want unknown", v, got)
		}
	}
}

// Legacy servers offering only RSA key exchange must still be detected: Go's
// default client suites no longer include those.
func TestProbeLegacyRSAKeyExchange(t *testing.T) {
	cert, pool := tlstest.Cert(t, tlstest.RSA2048)
	addr := tlstest.Serve(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	r := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second, RootCAs: pool})
	for _, v := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"} {
		if r.Versions[v] != Yes {
			t.Errorf("%s = %s, want yes", v, r.Versions[v])
		}
	}
	if r.Versions["TLS 1.3"] != No {
		t.Errorf("TLS 1.3 = %s, want no", r.Versions["TLS 1.3"])
	}
}

// dropServer closes the TCP connection without an alert when drop(hello) is true.
func dropServer(t *testing.T, drop func(*tls.ClientHelloInfo) bool) string {
	cert, _ := tlstest.Cert(t, tlstest.ECDSA256)
	return tlstest.Serve(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if drop(h) {
				_ = h.Conn.Close()
				return nil, errors.New("dropped")
			}
			return nil, nil
		},
	})
}

func offersPQ(h *tls.ClientHelloInfo) bool {
	return slices.ContainsFunc(h.SupportedCurves, func(id tls.CurveID) bool { return pqc.LookupGroup(id).Class.QuantumSafe() })
}

// Like many real servers, this one resets (no alert) when no offered group is
// acceptable. The default TLS 1.3 handshake carried a PQ key share and passed,
// so the path is fine and the reset is the server refusing: "no".
func TestProbePQOnlyResetAfterPQPathProven(t *testing.T) {
	addr := dropServer(t, func(h *tls.ClientHelloInfo) bool { return len(h.SupportedCurves) == 1 && offersPQ(h) })
	r := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second})
	if r.PQSupported != No || r.PQPreferred != No {
		t.Errorf("PQSupported/PQPreferred = %s/%s, want no/no", r.PQSupported, r.PQPreferred)
	}
}

// A middlebox that drops every hello carrying a PQ group: nothing proves the
// path, so PQ-only drops must stay "unknown", never "no".
func TestProbePQDroppedByMiddleboxIsUnknown(t *testing.T) {
	addr := dropServer(t, offersPQ)
	r := Probe(context.Background(), addr, Options{Timeout: 3 * time.Second})
	if r.PQSupported != Unknown {
		t.Errorf("PQSupported = %s, want unknown", r.PQSupported)
	}
	for _, h := range r.Handshakes {
		if strings.HasPrefix(h.Name, "pq-only:") && h.Outcome != Unknown {
			t.Errorf("%s outcome = %s, want unknown in the recorded handshake too", h.Name, h.Outcome)
		}
	}
	if r.ClassicalAccepted != Yes {
		t.Errorf("ClassicalAccepted = %s, want yes", r.ClassicalAccepted)
	}
}

func TestExplicitRefusal(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{alert, true},
		{errors.New("tls: server selected unsupported group"), true},
		{io.EOF, false},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
	} {
		if got := explicitRefusal(tc.err); got != tc.want {
			t.Errorf("explicitRefusal(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestProbeStartTLS(t *testing.T) {
	for _, proto := range []string{"smtp", "imap", "pop3"} {
		t.Run(proto, func(t *testing.T) {
			cert, pool := tlstest.Cert(t, tlstest.ECDSA256)
			addr := tlstest.ServeStartTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, proto, true)
			r := Probe(context.Background(), proto+"://"+addr, Options{Timeout: 3 * time.Second, RootCAs: pool})
			if r.StartTLS != proto || !r.Reachable {
				t.Fatalf("StartTLS=%q Reachable=%v Error=%q", r.StartTLS, r.Reachable, r.Error)
			}
			if r.PQPreferred != Yes || r.Group != "X25519MLKEM768" {
				t.Errorf("PQPreferred=%s Group=%s, want yes X25519MLKEM768", r.PQPreferred, r.Group)
			}
			if r.Leaf() == nil || r.ChainVerified != Yes {
				t.Errorf("chain not recorded/verified: %+v", r.ChainVerified)
			}
		})
	}
}

// A server that does not offer STARTTLS tells us nothing about its TLS.
func TestProbeStartTLSNotOffered(t *testing.T) {
	for _, proto := range []string{"smtp", "imap", "pop3"} {
		addr := tlstest.ServeStartTLS(t, &tls.Config{}, proto, false)
		r := Probe(context.Background(), proto+"://"+addr, Options{Timeout: 3 * time.Second})
		if r.Reachable || r.PQSupported != Unknown || !strings.Contains(r.Error, "starttls") {
			t.Errorf("%s: Reachable=%v PQSupported=%s Error=%q", proto, r.Reachable, r.PQSupported, r.Error)
		}
	}
}

func TestParseTargetSchemes(t *testing.T) {
	for _, tc := range []struct{ in, addr, proto string }{
		{"smtp://mail.example.com", "mail.example.com:25", "smtp"},
		{"submission://mail.example.com", "mail.example.com:587", "smtp"},
		{"imaps://mail.example.com", "mail.example.com:993", ""},
		{"POP3://mail.example.com:1110", "mail.example.com:1110", "pop3"},
	} {
		_, addr, proto, err := parseTarget(tc.in)
		if err != nil || addr != tc.addr || proto != tc.proto {
			t.Errorf("parseTarget(%q) = %q %q %v", tc.in, addr, proto, err)
		}
	}
	if _, _, _, err := parseTarget("ftp://example.com"); err == nil {
		t.Error("unknown scheme should fail")
	}
}
