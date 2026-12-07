package svc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

// rsa.GenerateKey(rand.Reader, 1024) is only mentioned in this comment.
func Keys(pub ed25519.PublicKey) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	_, _, _ = k, e, dk
}
