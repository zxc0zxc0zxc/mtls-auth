// Identity is what a certificate resolves to; Store is where that mapping lives.

package mtlsauth

import (
	"context"
	"errors"
	"time"
)

// Identity is the registered owner of one client certificate.
type Identity struct {
	// Subject names the principal, for logs and authorization decisions.
	Subject string
	// Thumbprint is the x5t#S256 value the certificate was registered under.
	Thumbprint string
	// NotAfter, when set, retires the registration ahead of the certificate's own
	// expiry. The certificate's validity period applies regardless.
	NotAfter time.Time
	// Revoked withdraws the registration without deleting it.
	Revoked bool
	// Attrs carries caller-defined data, such as a tenant or a plan.
	Attrs map[string]string
}

// Store resolves a thumbprint to the identity registered for it.
//
// Lookup must report ErrUnknownCertificate, bare or wrapped, when nothing is
// registered. Every other error is treated as a store failure and reaches the
// caller unchanged.
type Store interface {
	Lookup(ctx context.Context, thumbprint string) (*Identity, error)
}

var (
	// ErrNoCertificate is returned when the peer presented no certificate at all.
	ErrNoCertificate = errors.New("mtlsauth: no client certificate presented")
	// ErrUnknownCertificate is returned when the thumbprint is not registered.
	ErrUnknownCertificate = errors.New("mtlsauth: certificate not registered")
	// ErrRevoked is returned when the registration has been withdrawn.
	ErrRevoked = errors.New("mtlsauth: certificate revoked")
	// ErrExpired is returned when the certificate or its registration has lapsed.
	ErrExpired = errors.New("mtlsauth: certificate expired")
	// ErrNotYetValid is returned when the certificate's validity has not begun.
	ErrNotYetValid = errors.New("mtlsauth: certificate not yet valid")
)
