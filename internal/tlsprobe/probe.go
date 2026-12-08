// Package tlsprobe measures the post-quantum posture of one TLS endpoint.
//
// It performs several ordinary TLS handshakes, each answering one question:
//
//	default         – which group does the server pick when offered PQ and classical (like a modern browser)?
//	pq-only:<group> – does the server support this post-quantum group at all?
//	classical-only  – does the server still accept purely classical key exchange?
//	tls1.x-only     – which protocol versions are enabled?
//
// "Supports PQ" and "prefers PQ" are separate answers: a server can support
// X25519MLKEM768 yet still pick X25519 when the client offers both.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// Tri is a three-valued answer. Unknown means the probe could not measure it.
type Tri string

const (
	Yes     Tri = "yes"
	No      Tri = "no"
	Unknown Tri = "unknown"
)

// Options configures a probe.
type Options struct {
	Timeout time.Duration  // per handshake; default 8s
	RootCAs *x509.CertPool // for chain verification; nil means system roots
}

// Handshake records one handshake attempt and the question it answers.
type Handshake struct {
	Name        string    `json:"name"`
	Question    string    `json:"question"`
	Offered     []string  `json:"offered"`
	Outcome     Tri       `json:"outcome"` // yes = handshake succeeded, no = server refused, unknown = could not tell
	Error       string    `json:"error,omitempty"`
	Version     string    `json:"version,omitempty"`
	CipherSuite string    `json:"cipher_suite,omitempty"`
	Group       string    `json:"group,omitempty"`
	GroupClass  pqc.Class `json:"group_class,omitempty"`
	HelloRetry  bool      `json:"hello_retry_request,omitempty"`
	err         error     // raw failure, for decisions that need more than Outcome
}

// CertInfo describes one certificate of the served chain.
type CertInfo struct {
	Subject            string      `json:"subject"`
	Issuer             string      `json:"issuer"`
	SignatureAlgorithm string      `json:"signature_algorithm"`
	SignatureClass     pqc.Class   `json:"signature_class"`
	WeakSignature      bool        `json:"weak_signature,omitempty"`
	PublicKey          pqc.KeyInfo `json:"public_key"`
	NotBefore          time.Time   `json:"not_before"`
	NotAfter           time.Time   `json:"not_after"`
}

// Result is everything measured about one target.
type Result struct {
	Target    string    `json:"target"`
	Address   string    `json:"address"`
	ScannedAt time.Time `json:"scanned_at"`
	StartTLS  string    `json:"starttls,omitempty"` // smtp, imap or pop3 when TLS follows a plaintext upgrade
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`

	// Outcome of the browser-like default handshake.
	TLSVersion        string    `json:"tls_version,omitempty"`
	CipherSuite       string    `json:"cipher_suite,omitempty"`
	Group             string    `json:"group,omitempty"`
	GroupClass        pqc.Class `json:"group_class,omitempty"`
	HelloRetryRequest bool      `json:"hello_retry_request,omitempty"`

	PQSupported       Tri            `json:"pq_supported"`
	PQPreferred       Tri            `json:"pq_preferred"`
	PQGroups          []string       `json:"pq_groups_supported"`
	ClassicalAccepted Tri            `json:"classical_accepted"`
	Versions          map[string]Tri `json:"versions"`

	Chain         []CertInfo `json:"chain,omitempty"`
	ChainVerified Tri        `json:"chain_verified"`
	VerifyError   string     `json:"verify_error,omitempty"`

	Handshakes []Handshake `json:"handshakes"`
	Notes      []string    `json:"notes,omitempty"` // conclusions drawn without a dedicated handshake, with their reason
}

// Leaf returns the end-entity certificate, or nil.
func (r *Result) Leaf() *CertInfo {
	if len(r.Chain) == 0 {
		return nil
	}
	return &r.Chain[0]
}

// ParseTarget turns "example.com", "example.com:8443", "https://example.com/x"
// or "smtp://mail.example.com" into a host (for SNI and verification) and a
// dialable host:port address. The scheme picks the default port.
func ParseTarget(target string) (host, addr string, err error) {
	host, addr, _, err = parseTarget(target)
	return host, addr, err
}

// parseTarget is ParseTarget plus the STARTTLS dialect implied by the scheme.
func parseTarget(target string) (host, addr, starttls string, err error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "", "", errors.New("empty target")
	}
	sc := schemes["https"]
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid target %q: %w", target, err)
		}
		var ok bool
		if sc, ok = schemes[strings.ToLower(u.Scheme)]; !ok {
			return "", "", "", fmt.Errorf("unsupported scheme %q in target %q", u.Scheme, target)
		}
		t = u.Host
	}
	t = strings.TrimSuffix(t, "/")
	host, port, err := net.SplitHostPort(t)
	if err != nil {
		// No port given (or bare IPv6): use the scheme's default.
		host, port = strings.Trim(t, "[]"), sc.port
	}
	if host == "" || strings.ContainsAny(host, " /") {
		return "", "", "", fmt.Errorf("invalid target %q", target)
	}
	return host, net.JoinHostPort(host, port), sc.starttls, nil
}

var versionNames = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0",
	tls.VersionTLS11: "TLS 1.1",
	tls.VersionTLS12: "TLS 1.2",
	tls.VersionTLS13: "TLS 1.3",
}

// Probe runs all handshakes against one target. It never returns an error:
// failures are recorded in the Result so a batch scan keeps going.
func Probe(ctx context.Context, target string, opts Options) *Result {
	if opts.Timeout == 0 {
		opts.Timeout = 8 * time.Second
	}
	r := &Result{
		Target: target, ScannedAt: time.Now().UTC(),
		PQSupported: Unknown, PQPreferred: Unknown, ClassicalAccepted: Unknown, ChainVerified: Unknown,
		PQGroups: []string{},
		Versions: map[string]Tri{"TLS 1.0": Unknown, "TLS 1.1": Unknown, "TLS 1.2": Unknown, "TLS 1.3": Unknown},
	}
	host, addr, proto, err := parseTarget(target)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Address, r.StartTLS = addr, proto
	p := prober{host: host, addr: addr, starttls: proto, opts: opts}

	// 1. Browser-like default: Go's default groups offer hybrid PQ and classical key shares.
	defQ := "Which key exchange does the server choose when the client offers both post-quantum and classical groups?"
	def, state := p.run(ctx, "default", defQ, &tls.Config{MinVersion: tls.VersionTLS12})
	if def.Outcome == Unknown && ctx.Err() == nil {
		// One retry absorbs transient network loss before declaring the target unmeasurable.
		def, state = p.run(ctx, "default", defQ, &tls.Config{MinVersion: tls.VersionTLS12})
	}
	r.Handshakes = append(r.Handshakes, def)
	if def.Outcome == Unknown && state == nil {
		// Could not reach the server at all; further handshakes would only repeat the failure.
		r.Error = def.Error
		return r
	}
	r.Reachable = true
	if state != nil {
		r.TLSVersion, r.CipherSuite, r.Group, r.GroupClass, r.HelloRetryRequest = def.Version, def.CipherSuite, def.Group, def.GroupClass, def.HelloRetry
		r.Versions[def.Version] = Yes
		if state.Version < tls.VersionTLS13 {
			// The client offered TLS 1.3 and the server chose lower: it does not support 1.3.
			r.Versions["TLS 1.3"] = No
		}
		p.fillChain(r, state)
	}

	// 2. Each PQ group alone (TLS 1.3 only: RFC 10024 defines hybrids for TLS 1.3).
	// A server that answered a TLS 1.3 offer with TLS 1.2 cannot support them, so those
	// probes are skipped; some such servers stall on TLS 1.3-only hellos instead of refusing.
	anyPQUnknown := false
	if r.Versions["TLS 1.3"] == No {
		r.Notes = append(r.Notes, "PQ-only handshakes skipped: the server negotiated "+r.TLSVersion+
			" although TLS 1.3 was offered, and PQ groups exist only in TLS 1.3 (RFC 10024).")
	}
	for _, id := range pqc.PQGroups() {
		if r.Versions["TLS 1.3"] == No {
			break
		}
		g := pqc.LookupGroup(id)
		hs, _ := p.run(ctx, "pq-only:"+g.Name, "Does the server support "+g.Name+"?",
			&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{id}})
		if hs.Outcome == No && !explicitRefusal(hs.err) && (state == nil || state.Version != tls.VersionTLS13) {
			// A bare close/reset counts as a refusal only once a successful TLS 1.3 default
			// handshake (which carries a PQ key share) has shown the path passes PQ hellos;
			// otherwise a middlebox dropping large ClientHellos cannot be ruled out.
			hs.Outcome = Unknown
			hs.Error += " (no TLS alert, and no PQ-carrying handshake succeeded: treated as unknown)"
		}
		r.Handshakes = append(r.Handshakes, hs)
		switch hs.Outcome {
		case Yes:
			r.PQGroups = append(r.PQGroups, g.Name)
		case Unknown:
			anyPQUnknown = true
		}
	}
	switch {
	case len(r.PQGroups) > 0:
		r.PQSupported = Yes
	case !anyPQUnknown:
		r.PQSupported = No
	}
	if state != nil {
		switch {
		case r.GroupClass.QuantumSafe():
			r.PQPreferred = Yes
		case r.GroupClass == pqc.Classical:
			// Offered PQ, got classical: the server does not prefer PQ (whether or not it supports it).
			r.PQPreferred = No
		}
	}

	// 3. Classical groups only.
	cl, _ := p.run(ctx, "classical-only", "Does the server still accept purely classical (quantum-vulnerable) key exchange?",
		&tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: pqc.ClassicalGroups(), CipherSuites: allSuites()})
	r.Handshakes = append(r.Handshakes, cl)
	r.ClassicalAccepted = cl.Outcome

	// 4. Protocol versions not settled by the default handshake.
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		name := versionNames[v]
		if r.Versions[name] != Unknown {
			continue
		}
		hs, st := p.run(ctx, strings.ToLower(strings.ReplaceAll(name, " ", ""))+"-only", "Is "+name+" enabled?",
			&tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: allSuites()})
		r.Handshakes = append(r.Handshakes, hs)
		r.Versions[name] = hs.Outcome
		if st != nil && r.Chain == nil {
			p.fillChain(r, st)
		}
	}
	if !slices.ContainsFunc(r.Handshakes, func(h Handshake) bool { return h.Outcome == Yes }) {
		// Something answered but never completed a handshake (not TLS, or rejects every
		// client): refusals tell us nothing about PQ or versions, so nothing is measured.
		r.Error = "no handshake succeeded"
		r.Reachable = false
		r.PQSupported, r.PQPreferred, r.ClassicalAccepted = Unknown, Unknown, Unknown
		r.PQGroups = []string{}
		for v := range r.Versions {
			r.Versions[v] = Unknown
		}
	}
	return r
}

type prober struct {
	host, addr, starttls string
	opts                 Options
}

// run performs one handshake. The certificate is not verified during the
// handshake (we want to inspect even invalid chains); fillChain verifies it.
func (p prober) run(ctx context.Context, name, question string, cfg *tls.Config) (Handshake, *tls.ConnectionState) {
	cfg.InsecureSkipVerify = true //nolint:gosec // chain is verified separately in fillChain
	if net.ParseIP(p.host) == nil {
		cfg.ServerName = p.host
	}
	hs := Handshake{Name: name, Question: question, Offered: offered(cfg)}
	ctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()
	conn, err := p.dial(ctx, cfg)
	if err != nil {
		hs.Outcome, hs.Error, hs.err = classifyErr(err), errText(err), err
		return hs, nil
	}
	defer func() { _ = conn.Close() }()
	st := conn.ConnectionState()
	g := pqc.LookupGroup(st.CurveID)
	hs.Outcome = Yes
	hs.Version = versionNames[st.Version]
	hs.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if st.CurveID != 0 {
		hs.Group, hs.GroupClass = g.Name, g.Class
	}
	hs.HelloRetry = st.HelloRetryRequest
	return hs, &st
}

// dial connects, runs the STARTTLS upgrade if the target needs one, and
// completes the TLS handshake.
func (p prober) dial(ctx context.Context, cfg *tls.Config) (*tls.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	if p.starttls != "" {
		if err := startTLS(ctx, raw, p.starttls); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// offered lists what the client put in its ClientHello for this handshake.
func offered(cfg *tls.Config) []string {
	var out []string
	if cfg.CurvePreferences == nil {
		out = append(out, "groups: Go default (hybrid PQ + classical)")
	} else {
		names := make([]string, 0, len(cfg.CurvePreferences))
		for _, id := range cfg.CurvePreferences {
			names = append(names, pqc.LookupGroup(id).Name)
		}
		out = append(out, "groups: "+strings.Join(names, ", "))
	}
	lo, hi := cfg.MinVersion, cfg.MaxVersion
	if hi == 0 {
		hi = tls.VersionTLS13
	}
	if lo == hi {
		out = append(out, "version: "+versionNames[lo])
	} else {
		out = append(out, "versions: "+versionNames[lo]+" - "+versionNames[hi])
	}
	return out
}

// classifyErr decides whether a failed handshake is a refusal by the server
// (No) or a measurement failure (Unknown). Only clear refusals count as No.
func classifyErr(err error) Tri {
	var pe preambleError
	if errors.As(err, &pe) {
		return Unknown // the plaintext STARTTLS exchange failed: nothing about TLS was learned
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		// crypto/tls reports a received alert (handshake_failure, protocol_version, ...) this way.
		return No
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return Unknown
	}
	if op != nil && op.Op == "dial" {
		return Unknown // TCP connect failed: nothing about TLS was learned
	}
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || isReset(err) {
		// Server closed the connection in response to our ClientHello: a refusal.
		return No
	}
	msg := err.Error()
	if strings.Contains(msg, "server selected unsupported") || strings.Contains(msg, "server chose an unconfigured") {
		return No // server answered with parameters we did not offer
	}
	return Unknown
}

// explicitRefusal reports whether the server itself said no: a TLS alert, or
// parameters we never offered.
func explicitRefusal(err error) bool {
	if err == nil {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "server selected unsupported") || strings.Contains(msg, "server chose an unconfigured")
}

// allSuites offers every cipher suite Go implements, insecure ones included, so
// a version probe is not refused merely because the default list dropped the
// server's only suites (e.g. RSA key exchange on legacy servers). TLS 1.3
// suites are not configurable and are ignored here.
func allSuites() []uint16 {
	var ids []uint16
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, cs.ID)
	}
	return ids
}

// errText renders an error without the scanner's own local address, so reports
// can be shared without leaking the scanning host's (often private) IP.
func errText(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		if op.Addr != nil {
			return op.Op + " " + op.Addr.String() + ": " + op.Err.Error()
		}
		return op.Op + ": " + op.Err.Error()
	}
	return err.Error()
}

// isReset catches platform-specific "connection reset" errors (e.g. WSAECONNRESET on Windows).
func isReset(err error) bool {
	return strings.Contains(err.Error(), "connection reset") || strings.Contains(err.Error(), "forcibly closed")
}

// fillChain records the served chain and verifies it against the root pool.
func (p prober) fillChain(r *Result, st *tls.ConnectionState) {
	certs := st.PeerCertificates
	if len(certs) == 0 {
		return
	}
	r.Chain = r.Chain[:0]
	for _, c := range certs {
		r.Chain = append(r.Chain, CertInfo{
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			SignatureClass:     pqc.ClassifySignature(c.SignatureAlgorithm),
			WeakSignature:      pqc.WeakSignature(c.SignatureAlgorithm),
			PublicKey:          pqc.ClassifyPublicKey(c.PublicKey),
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
		})
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: p.host, Roots: p.opts.RootCAs, Intermediates: inter})
	if err != nil {
		r.ChainVerified, r.VerifyError = No, err.Error()
	} else {
		r.ChainVerified = Yes
	}
}
