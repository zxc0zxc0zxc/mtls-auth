// Middleware that authenticates the TLS client certificate of an HTTP request.

package httpauth

import (
	"context"
	"crypto/x509"
	"net/http"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
)

type contextKey struct{}

type config struct {
	onError func(http.ResponseWriter, *http.Request, error)
}

// Option configures the middleware.
type Option func(*config)

// WithErrorHandler replaces the rejection response. The default answers 401 and
// says nothing else.
func WithErrorHandler(fn func(w http.ResponseWriter, r *http.Request, err error)) Option {
	return func(c *config) {
		if fn != nil {
			c.onError = fn
		}
	}
}

// Middleware authenticates the client certificate of every request and puts the
// resulting identity in the request context. Rejected requests never reach next.
//
// The server has to ask for the certificate in the first place: set
// tls.Config.ClientAuth to at least tls.RequestClientCert, or to
// tls.RequireAnyClientCert when every route is behind this middleware.
//
// The certificate must reach Go's TLS stack directly. Behind a terminating proxy
// r.TLS describes the hop from the proxy, not the client, and this middleware
// will not see the client certificate at all.
func Middleware(a *mtlsauth.Authenticator, opts ...Option) func(http.Handler) http.Handler {
	cfg := config{onError: deny}
	for _, opt := range opts {
		opt(&cfg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := a.Authenticate(r.Context(), peerCertificate(r))
			if err != nil {
				cfg.onError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, id)))
		})
	}
}

// Identity returns the identity authenticated for the request, if Middleware ran.
func Identity(ctx context.Context) (*mtlsauth.Identity, bool) {
	id, ok := ctx.Value(contextKey{}).(*mtlsauth.Identity)
	return id, ok
}

func peerCertificate(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

// deny withholds the reason on purpose: which check failed is useful to someone
// probing for a certificate that is merely expired rather than unknown.
func deny(w http.ResponseWriter, _ *http.Request, _ error) {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}
