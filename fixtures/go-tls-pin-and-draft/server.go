package demo

import (
	"crypto/tls"
	"net/http"
)

func newServer() *http.Server {
	// Legacy draft reference should trigger LPQC001: Kyber768
	return &http.Server{
		TLSConfig: &tls.Config{
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		},
	}
}
