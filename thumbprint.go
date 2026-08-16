// Thumbprint derivation: the one value that names a certificate everywhere else.

package mtlsauth

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// Thumbprint returns the RFC 8705 x5t#S256 value of cert: the unpadded base64url
// encoding of the SHA-256 digest over its DER bytes.
//
// The digest covers cert.Raw, never the PEM text, because PEM line wrapping and
// headers differ between encoders while the DER encoding does not.
func Thumbprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var errBadPEM = errors.New("mtlsauth: bad certificate PEM")

// ParseCertificatePEM decodes the first CERTIFICATE block in data, skipping
// blocks of any other type.
func ParseCertificatePEM(data []byte) (*x509.Certificate, error) {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errBadPEM, err)
		}
		return cert, nil
	}
	return nil, fmt.Errorf("%w: no CERTIFICATE block", errBadPEM)
}
