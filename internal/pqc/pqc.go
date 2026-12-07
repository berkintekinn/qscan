// Package pqc classifies cryptographic algorithms by their resistance to a
// cryptographically relevant quantum computer (CRQC).
//
// Sources:
//   - RFC 10024: PQ/T hybrid key agreement groups for TLS 1.3 (codepoints, Sec. 7).
//   - NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
//   - NIST IR 8547 (final, Oct 2026), Tables 2 and 4: every quantum-vulnerable
//     signature and key-establishment scheme (RSA, ECDSA, EdDSA, FFDH, ECDH)
//     is deprecated after 2030 and disallowed after 2035, regardless of key size.
package pqc

import (
	"crypto/tls"
	"fmt"
)

// Class is the quantum-resistance class of an algorithm.
type Class string

const (
	// Classical algorithms are broken by Shor's algorithm (RSA, (EC)DH, (EC)DSA, EdDSA).
	Classical Class = "classical"
	// Hybrid combines a classical and a post-quantum component; it stays secure
	// if either component holds (NIST IR 8547 Sec. 3.2.1).
	Hybrid Class = "hybrid"
	// PostQuantum algorithms are standardized quantum-resistant schemes (FIPS 203/204/205).
	PostQuantum Class = "post-quantum"
	// Unknown means the algorithm was not recognized; never guess.
	Unknown Class = "unknown"
)

// QuantumSafe reports whether a class protects against a CRQC.
func (c Class) QuantumSafe() bool { return c == Hybrid || c == PostQuantum }

// Group describes a TLS key-exchange group (NamedGroup).
type Group struct {
	ID     tls.CurveID
	Name   string
	Class  Class
	Source string
}

// Groups the scanner knows about. Hybrid codepoints are from RFC 10024 Sec. 7;
// classical ones from the IANA TLS Supported Groups registry (RFC 8446, RFC 7748).
// MLKEM1024 (pure ML-KEM, 0x0202) is taken from Go's crypto/tls, which tracks
// the IANA registry; it is not defined by RFC 10024.
var knownGroups = []Group{
	{tls.X25519MLKEM768, "X25519MLKEM768", Hybrid, "RFC 10024"},
	{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", Hybrid, "RFC 10024"},
	{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", Hybrid, "RFC 10024"},
	{tls.MLKEM1024, "MLKEM1024", PostQuantum, "FIPS 203; IANA TLS Supported Groups"},
	{tls.X25519, "X25519", Classical, "RFC 8446/RFC 7748"},
	{tls.CurveP256, "secp256r1", Classical, "RFC 8446"},
	{tls.CurveP384, "secp384r1", Classical, "RFC 8446"},
	{tls.CurveP521, "secp521r1", Classical, "RFC 8446"},
}

// LookupGroup returns metadata for a group ID. Unrecognized IDs are reported
// as Unknown with their numeric codepoint, never guessed.
func LookupGroup(id tls.CurveID) Group {
	for _, g := range knownGroups {
		if g.ID == id {
			return g
		}
	}
	return Group{ID: id, Name: fmt.Sprintf("unknown(0x%04X)", uint16(id)), Class: Unknown}
}

// PQGroups are the quantum-safe groups the TLS probe tests individually.
func PQGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
}

// ClassicalGroups are offered in the classical-only probe.
func ClassicalGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}
