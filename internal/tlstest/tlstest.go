// Package tlstest starts local TLS servers with controlled post-quantum
// behaviour so the probe can be tested without network access.
// Certificates are generated at test time; no key material is committed.
package tlstest

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// KeyType selects the server certificate's key algorithm.
type KeyType string

const (
	RSA2048  KeyType = "rsa2048"
	ECDSA256 KeyType = "ecdsa-p256"
	MLDSA65  KeyType = "mldsa65"
)

// Cert returns a self-signed certificate valid for 127.0.0.1 and localhost,
// plus a pool containing it for chain verification.
func Cert(t testing.TB, kt KeyType) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	var key crypto.Signer
	var err error
	switch kt {
	case RSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case ECDSA256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case MLDSA65:
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	default:
		t.Fatalf("unknown key type %q", kt)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "qscan test " + string(kt)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create %s cert: %v", kt, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// Serve starts a TLS server on 127.0.0.1 that completes handshakes and closes
// connections. It returns the address; the server stops when the test ends.
func Serve(t testing.TB, cfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// PrefersClassical returns a server config that supports X25519MLKEM768 but
// picks X25519 whenever the client also offers it. Go's server always prefers
// PQ internally, so the preference is emulated by narrowing the groups per ClientHello.
func PrefersClassical(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			groups := []tls.CurveID{tls.X25519MLKEM768}
			if slices.Contains(h.SupportedCurves, tls.X25519) {
				groups = []tls.CurveID{tls.X25519}
			}
			return &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups}, nil
		},
	}
}

// ServeStartTLS is Serve for a plaintext protocol ("smtp", "imap" or "pop3")
// that upgrades with STARTTLS. With offer false the server refuses the upgrade.
func ServeStartTLS(t testing.TB, cfg *tls.Config, proto string, offer bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if plaintextUpgrade(c, proto, offer) {
					_ = tls.Server(c, cfg).Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// plaintextUpgrade plays the server side of the STARTTLS exchange.
func plaintextUpgrade(c net.Conn, proto string, offer bool) bool {
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	read := func() string { l, _ := r.ReadString('\n'); return strings.TrimSpace(l) }
	switch proto {
	case "smtp":
		say("220 test ESMTP")
		read() // EHLO
		if !offer {
			say("250 test")
			return false
		}
		say("250-test\r\n250-PIPELINING\r\n250 STARTTLS")
		read() // STARTTLS
		say("220 go ahead")
	case "imap":
		say("* OK test IMAP ready")
		tag, _, _ := strings.Cut(read(), " ")
		if !offer {
			say(tag + " BAD unknown command")
			return false
		}
		say(tag + " OK begin TLS")
	case "pop3":
		say("+OK test POP3 ready")
		read() // STLS
		if !offer {
			say("-ERR not supported")
			return false
		}
		say("+OK begin TLS")
	}
	return true
}
