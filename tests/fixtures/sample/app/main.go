package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
)

func main() {
	// ecdsa.GenerateKey is replaced by ML-DSA once the HSM supports it.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12}
	_, _, _ = key, dk, cfg
}
