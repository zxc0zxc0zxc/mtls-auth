// A throwaway certificate authority, so that tests never carry fixture keys.

package testca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// CA issues client certificates under a key generated per test.
type CA struct {
	Cert *x509.Certificate
	Pool *x509.CertPool

	key *ecdsa.PrivateKey
	seq int64
}

// New returns a CA valid for the duration of the test.
func New(tb testing.TB) *CA {
	tb.Helper()

	key := newKey(tb)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "testca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	cert := sign(tb, tmpl, tmpl, &key.PublicKey, key)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Cert: cert, Pool: pool, key: key}
}

// Issue returns a client certificate for cn over the given validity period.
func (ca *CA) Issue(tb testing.TB, cn string, notBefore, notAfter time.Time) *x509.Certificate {
	tb.Helper()

	key := newKey(tb)
	ca.seq++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.seq + 1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return sign(tb, tmpl, ca.Cert, &key.PublicKey, ca.key)
}

// Valid issues a certificate for cn that is current right now.
func (ca *CA) Valid(tb testing.TB, cn string) *x509.Certificate {
	tb.Helper()
	return ca.Issue(tb, cn, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func newKey(tb testing.TB) *ecdsa.PrivateKey {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate key: %v", err)
	}
	return key
}

func sign(tb testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	tb.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		tb.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("parse certificate: %v", err)
	}
	return cert
}
