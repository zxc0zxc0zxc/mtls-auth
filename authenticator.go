// Authenticator turns a presented client certificate into a registered identity.

package mtlsauth

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"
)

// Authenticator resolves client certificates against a Store.
//
// By default the thumbprint alone is the trust anchor: a certificate is accepted
// because it was registered, not because it chains to an authority. That keeps
// enrolment explicit and survives a change of issuer, but it also means a
// certificate outliving its CA still authenticates. WithChainVerification
// requires both.
type Authenticator struct {
	store Store
	now   func() time.Time
	roots *x509.CertPool
	hook  func(context.Context, *Identity, error)
}

// New returns an Authenticator backed by store.
func New(store Store, opts ...Option) *Authenticator {
	a := &Authenticator{store: store, now: time.Now}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Authenticate resolves cert to its registered identity, or reports why it was
// rejected. A nil cert yields ErrNoCertificate.
func (a *Authenticator) Authenticate(ctx context.Context, cert *x509.Certificate) (*Identity, error) {
	id, err := a.authenticate(ctx, cert)
	if a.hook != nil {
		a.hook(ctx, id, err)
	}
	return id, err
}

func (a *Authenticator) authenticate(ctx context.Context, cert *x509.Certificate) (*Identity, error) {
	if cert == nil {
		return nil, ErrNoCertificate
	}
	now := a.now()

	switch {
	case now.Before(cert.NotBefore):
		return nil, ErrNotYetValid
	case now.After(cert.NotAfter):
		return nil, ErrExpired
	}

	if a.roots != nil {
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:       a.roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return nil, fmt.Errorf("mtlsauth: chain verification: %w", err)
		}
	}

	id, err := a.store.Lookup(ctx, Thumbprint(cert))
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, ErrUnknownCertificate
	}

	if id.Revoked {
		return nil, ErrRevoked
	}
	if !id.NotAfter.IsZero() && now.After(id.NotAfter) {
		return nil, ErrExpired
	}
	return id, nil
}
