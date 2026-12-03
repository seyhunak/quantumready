// Classical TLS server with an RSA certificate and classical key exchange.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	// Long-term RSA key: confidentiality and authenticity both fall to Shor's algorithm.
	if _, err := rsa.GenerateKey(rand.Reader, 2048); err != nil {
		log.Fatal(err)
	}

	// ECDSA signing key for API tokens.
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	digest := sha256.Sum256([]byte("token"))
	if _, err := ecdsa.SignASN1(rand.Reader, signer, digest[:]); err != nil {
		log.Fatal(err)
	}

	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	srv := &http.Server{Addr: ":8443", TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("rsa-2048.crt", "rsa-2048.key"))
}
