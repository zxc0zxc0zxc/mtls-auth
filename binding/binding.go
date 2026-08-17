// Certificate-bound access tokens: the cnf.x5t#S256 claim of RFC 8705, section 3.

package binding

import (
	"crypto/subtle"
	"crypto/x509"
	"errors"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
)

// Claim names fixed by RFC 8705.
const (
	ConfirmationClaim = "cnf"
	ThumbprintKey     = "x5t#S256"
)

var (
	// ErrNotBound is returned when a token carries no confirmation claim, and so
	// is a bearer token that anyone holding it may use.
	ErrNotBound = errors.New("binding: token carries no cnf.x5t#S256 claim")
	// ErrMismatch is returned when the token is bound to a different certificate.
	ErrMismatch = errors.New("binding: token is bound to another certificate")
)

// Confirmation returns the cnf claim value that binds a token to cert. Put it in
// the token under ConfirmationClaim when issuing.
func Confirmation(cert *x509.Certificate) map[string]any {
	return map[string]any{ThumbprintKey: mtlsauth.Thumbprint(cert)}
}

// Verify reports whether claims came from a token bound to cert, which is the
// certificate presented on the connection carrying the token. A stolen token
// fails here because the thief cannot present the matching certificate.
//
// Claims are taken as decoded JSON, so the confirmation value may arrive as
// either map[string]any or map[string]string.
func Verify(claims map[string]any, cert *x509.Certificate) error {
	if cert == nil {
		return ErrMismatch
	}
	bound, ok := boundThumbprint(claims)
	if !ok {
		return ErrNotBound
	}
	if subtle.ConstantTimeCompare([]byte(bound), []byte(mtlsauth.Thumbprint(cert))) != 1 {
		return ErrMismatch
	}
	return nil
}

func boundThumbprint(claims map[string]any) (string, bool) {
	switch cnf := claims[ConfirmationClaim].(type) {
	case map[string]any:
		tp, ok := cnf[ThumbprintKey].(string)
		return tp, ok && tp != ""
	case map[string]string:
		tp, ok := cnf[ThumbprintKey]
		return tp, ok && tp != ""
	default:
		return "", false
	}
}
