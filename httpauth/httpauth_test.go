package httpauth_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
	"github.com/zxc0zxc0zxc/mtls-auth/httpauth"
	"github.com/zxc0zxc0zxc/mtls-auth/internal/testca"
	"github.com/zxc0zxc0zxc/mtls-auth/store/memory"
)

func TestMiddleware(t *testing.T) {
	t.Parallel()

	ca := testca.New(t)
	known := ca.Valid(t, "client-a")
	unknown := ca.Valid(t, "client-b")

	auth := mtlsauth.New(memory.New(
		mtlsauth.Identity{Subject: "client-a", Thumbprint: mtlsauth.Thumbprint(known)},
	))

	tests := []struct {
		name        string
		cert        *x509.Certificate
		wantStatus  int
		wantSubject string
	}{
		{name: "registered certificate", cert: known, wantStatus: http.StatusNoContent, wantSubject: "client-a"},
		{name: "unregistered certificate", cert: unknown, wantStatus: http.StatusUnauthorized},
		{name: "plain HTTP request", cert: nil, wantStatus: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var subject string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, ok := httpauth.Identity(r.Context())
				if !ok {
					t.Error("identity missing from the request context")
					return
				}
				subject = id.Subject
				w.WriteHeader(http.StatusNoContent)
			})

			rec := httptest.NewRecorder()
			httpauth.Middleware(auth)(next).ServeHTTP(rec, request(tt.cert))

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if subject != tt.wantSubject {
				t.Errorf("subject = %q, want %q", subject, tt.wantSubject)
			}
		})
	}
}

// A rejection must not describe itself to the client.
func TestMiddlewareRejectionIsOpaque(t *testing.T) {
	t.Parallel()

	ca := testca.New(t)
	expired := ca.Valid(t, "expired")
	unknown := ca.Valid(t, "unknown")

	auth := mtlsauth.New(memory.New(
		mtlsauth.Identity{Subject: "expired", Thumbprint: mtlsauth.Thumbprint(expired), Revoked: true},
	))
	handler := httpauth.Middleware(auth)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler reached")
	}))

	first, second := httptest.NewRecorder(), httptest.NewRecorder()
	handler.ServeHTTP(first, request(expired))
	handler.ServeHTTP(second, request(unknown))

	if first.Body.String() != second.Body.String() {
		t.Errorf("revoked and unknown answer differently: %q vs %q", first.Body, second.Body)
	}
}

func TestMiddlewareWithErrorHandler(t *testing.T) {
	t.Parallel()

	auth := mtlsauth.New(memory.New())

	var got error
	handler := httpauth.Middleware(auth, httpauth.WithErrorHandler(
		func(w http.ResponseWriter, _ *http.Request, err error) {
			got = err
			w.WriteHeader(http.StatusForbidden)
		},
	))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler reached")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request(nil))

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got == nil {
		t.Error("error handler received no error")
	}
}

// request builds a request carrying cert as the TLS peer certificate, or a plain
// HTTP request when cert is nil.
func request(cert *x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	return r
}
