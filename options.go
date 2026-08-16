// Construction-time options for an Authenticator.

package mtlsauth

import (
	"context"
	"crypto/x509"
	"time"
)

// Option configures an Authenticator.
type Option func(*Authenticator)

// WithClock replaces the time source. Tests use it to reach an expiry without
// waiting for one.
func WithClock(now func() time.Time) Option {
	return func(a *Authenticator) {
		if now != nil {
			a.now = now
		}
	}
}

// WithChainVerification additionally requires the certificate to chain to roots
// with client-authentication usage, so that registration and issuance must both
// hold. See the Authenticator doc for what is given up by omitting it.
func WithChainVerification(roots *x509.CertPool) Option {
	return func(a *Authenticator) { a.roots = roots }
}

// WithAuthHook installs a callback run after every attempt, accepted or not, for
// metrics and audit. Exactly one of id and err is non-nil.
func WithAuthHook(fn func(ctx context.Context, id *Identity, err error)) Option {
	return func(a *Authenticator) { a.hook = fn }
}
