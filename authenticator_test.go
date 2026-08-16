package mtlsauth_test

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
	"github.com/zxc0zxc0zxc/mtls-auth/internal/testca"
	"github.com/zxc0zxc0zxc/mtls-auth/store/memory"
)

func TestAuthenticate(t *testing.T) {
	t.Parallel()

	ca := testca.New(t)
	now := time.Now()

	registered := ca.Issue(t, "client-a", now.Add(-time.Hour), now.Add(time.Hour))
	stranger := ca.Issue(t, "client-b", now.Add(-time.Hour), now.Add(time.Hour))
	expired := ca.Issue(t, "client-c", now.Add(-2*time.Hour), now.Add(-time.Hour))
	premature := ca.Issue(t, "client-d", now.Add(time.Hour), now.Add(2*time.Hour))
	revoked := ca.Issue(t, "client-e", now.Add(-time.Hour), now.Add(time.Hour))
	retired := ca.Issue(t, "client-f", now.Add(-time.Hour), now.Add(time.Hour))

	store := memory.New(
		mtlsauth.Identity{Subject: "client-a", Thumbprint: mtlsauth.Thumbprint(registered)},
		mtlsauth.Identity{Subject: "client-c", Thumbprint: mtlsauth.Thumbprint(expired)},
		mtlsauth.Identity{Subject: "client-d", Thumbprint: mtlsauth.Thumbprint(premature)},
		mtlsauth.Identity{Subject: "client-e", Thumbprint: mtlsauth.Thumbprint(revoked), Revoked: true},
		mtlsauth.Identity{Subject: "client-f", Thumbprint: mtlsauth.Thumbprint(retired), NotAfter: now.Add(-time.Minute)},
	)
	auth := mtlsauth.New(store, mtlsauth.WithClock(func() time.Time { return now }))

	tests := []struct {
		name        string
		cert        *x509.Certificate
		wantSubject string
		wantErr     error
	}{
		{name: "registered and current", cert: registered, wantSubject: "client-a"},
		{name: "no certificate", cert: nil, wantErr: mtlsauth.ErrNoCertificate},
		{name: "never registered", cert: stranger, wantErr: mtlsauth.ErrUnknownCertificate},
		{name: "certificate expired", cert: expired, wantErr: mtlsauth.ErrExpired},
		{name: "certificate not yet valid", cert: premature, wantErr: mtlsauth.ErrNotYetValid},
		{name: "registration revoked", cert: revoked, wantErr: mtlsauth.ErrRevoked},
		{name: "registration retired early", cert: retired, wantErr: mtlsauth.ErrExpired},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			id, err := auth.Authenticate(t.Context(), tt.cert)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil {
				return
			}
			if id.Subject != tt.wantSubject {
				t.Errorf("subject = %q, want %q", id.Subject, tt.wantSubject)
			}
		})
	}
}

// A registered certificate from an untrusted issuer is accepted on pinning alone
// and rejected once chain verification is switched on.
func TestAuthenticateChainVerification(t *testing.T) {
	t.Parallel()

	ours, theirs := testca.New(t), testca.New(t)
	mine := ours.Valid(t, "mine")
	foreign := theirs.Valid(t, "foreign")

	store := memory.New(
		mtlsauth.Identity{Subject: "mine", Thumbprint: mtlsauth.Thumbprint(mine)},
		mtlsauth.Identity{Subject: "foreign", Thumbprint: mtlsauth.Thumbprint(foreign)},
	)

	pinning := mtlsauth.New(store)
	if _, err := pinning.Authenticate(t.Context(), foreign); err != nil {
		t.Fatalf("pinning rejected a registered certificate: %v", err)
	}

	chained := mtlsauth.New(store, mtlsauth.WithChainVerification(ours.Pool))
	if _, err := chained.Authenticate(t.Context(), mine); err != nil {
		t.Fatalf("own certificate rejected: %v", err)
	}
	if _, err := chained.Authenticate(t.Context(), foreign); err == nil {
		t.Fatal("certificate from an untrusted CA was accepted")
	}
}

func TestAuthHookSeesEveryAttempt(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	store := memory.New(mtlsauth.Identity{Subject: "client", Thumbprint: mtlsauth.Thumbprint(cert)})

	var seen []string
	auth := mtlsauth.New(store, mtlsauth.WithAuthHook(func(_ context.Context, id *mtlsauth.Identity, err error) {
		if err != nil {
			seen = append(seen, "rejected")
			return
		}
		seen = append(seen, id.Subject)
	}))

	if _, err := auth.Authenticate(t.Context(), cert); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := auth.Authenticate(t.Context(), nil); err == nil {
		t.Fatal("expected a rejection")
	}

	if want := []string{"client", "rejected"}; !slices.Equal(seen, want) {
		t.Errorf("hook saw %v, want %v", seen, want)
	}
}

// A store failure is not a rejection: it must not be mistaken for an unknown
// certificate by callers matching on ErrUnknownCertificate.
func TestAuthenticateSurfacesStoreFailure(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	boom := errors.New("database is down")
	auth := mtlsauth.New(failingStore{err: boom})

	_, err := auth.Authenticate(t.Context(), cert)
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want %v", err, boom)
	}
	if errors.Is(err, mtlsauth.ErrUnknownCertificate) {
		t.Error("store failure reported as an unknown certificate")
	}
}

type failingStore struct{ err error }

func (s failingStore) Lookup(context.Context, string) (*mtlsauth.Identity, error) {
	return nil, s.err
}
