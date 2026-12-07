package pqc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
)

// KeyInfo describes a public key without exposing key material.
type KeyInfo struct {
	Algorithm string `json:"algorithm"`        // RSA, ECDSA, Ed25519, ML-DSA, ...
	Detail    string `json:"detail,omitempty"` // curve or parameter set, e.g. P-256, ML-DSA-65
	Bits      int    `json:"bits,omitempty"`   // modulus/curve size where meaningful
	Class     Class  `json:"class"`
}

// String renders a short label such as "RSA-2048" or "ECDSA P-256".
func (k KeyInfo) String() string {
	switch {
	case k.Algorithm == "RSA" && k.Bits > 0:
		return fmt.Sprintf("RSA-%d", k.Bits)
	case k.Detail != "":
		return k.Algorithm + " " + k.Detail
	default:
		return k.Algorithm
	}
}

// ClassifyPublicKey classifies a parsed public key (from crypto/x509 or similar).
func ClassifyPublicKey(pub any) KeyInfo {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return KeyInfo{Algorithm: "RSA", Bits: k.N.BitLen(), Class: Classical}
	case *ecdsa.PublicKey:
		return KeyInfo{Algorithm: "ECDSA", Detail: k.Curve.Params().Name, Bits: k.Curve.Params().BitSize, Class: Classical}
	case ed25519.PublicKey:
		return KeyInfo{Algorithm: "Ed25519", Bits: 256, Class: Classical}
	case *mldsa.PublicKey:
		return KeyInfo{Algorithm: "ML-DSA", Detail: k.Parameters().String(), Class: PostQuantum}
	default:
		return KeyInfo{Algorithm: fmt.Sprintf("%T", pub), Class: Unknown}
	}
}

// ClassifySignature classifies an X.509 signature algorithm.
func ClassifySignature(alg x509.SignatureAlgorithm) Class {
	switch alg {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return PostQuantum
	case x509.UnknownSignatureAlgorithm:
		return Unknown
	}
	// Every other algorithm crypto/x509 knows is RSA, DSA, ECDSA or EdDSA.
	return Classical
}

// WeakSignature reports signature algorithms that are already broken or
// disallowed classically (MD5/SHA-1), independent of quantum risk.
func WeakSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}
