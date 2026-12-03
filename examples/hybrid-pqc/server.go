// Hybrid post-quantum TLS server (Go 1.24+).
package main

import (
	"crypto/mlkem"
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	// Standalone ML-KEM-768 (FIPS 203) key, e.g. for application-layer key wrapping.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		log.Fatal(err)
	}
	_ = dk.EncapsulationKey()

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Hybrid group first; Go 1.24 enables it by default, listed here to be explicit.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	srv := &http.Server{Addr: ":8443", TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("server.crt", "server.key"))
}
