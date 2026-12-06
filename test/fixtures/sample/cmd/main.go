package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem" // expect: OK
	"crypto/rand"
	"crypto/tls"
	"crypto"
	"crypto/x509"
)

func main() {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: P2
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}} // expect: P1
	dk, _ := mlkem.GenerateKey768() // expect: none
	_, _, _ = priv, cfg, dk
}

func issue(tmpl, parent *x509.Certificate, signer crypto.Signer) {
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, parent, signer.Public(), signer) // expect: P2
	tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256 // expect: P2
	env, _ := pkcs7.Encrypt(der, []*x509.Certificate{parent}) // expect: P1
	algs := []jose.SignatureAlgorithm{jose.ES256, jose.HS256} // expect: P3
	enc := jose.RSA_OAEP_256 // expect: P1
	cert, _ := x509.ParseCertificate(der) // expect: none
	_, _, _, _ = env, algs, enc, cert
}

var tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12} // expect: P1
var mldsaImport = "go.step.sm/crypto/mldsa" // expect: OK
