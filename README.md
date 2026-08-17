# mtls-auth

[![CI](https://github.com/zxc0zxc0zxc/mtls-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/zxc0zxc0zxc/mtls-auth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zxc0zxc0zxc/mtls-auth.svg)](https://pkg.go.dev/github.com/zxc0zxc0zxc/mtls-auth)
[![Go Report Card](https://goreportcard.com/badge/github.com/zxc0zxc0zxc/mtls-auth)](https://goreportcard.com/report/github.com/zxc0zxc0zxc/mtls-auth)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Authenticate TLS clients by their certificate, not by a shared secret.

A client presents a certificate. The library reduces it to its SHA-256 thumbprint,
looks that thumbprint up in a store you provide, and hands back the `Identity` you
registered it for. Tokens you issue afterwards can be bound to the same
certificate, so that a token copied off the wire is worthless on its own.

No API keys to rotate, no secrets in config, and revocation is a row in your own
database rather than a CRL nobody fetches.

## Design

```
   CONNECTION                  mtls-auth                      YOUR CODE

 ┌────────────┐
 │   client   │  cert    ┌──────────────┐   thumbprint   ┌──────────────┐
 │ certificate│─────────▶│ Authenticator│───────────────▶│    Store     │
 └────────────┘          └──────────────┘                └──────────────┘
                                 │                               │
                                 │            Identity           │
                                 ◀───────────────────────────────┘
                                 │
                          ┌──────────────┐
                          │ cnf.x5t#S256 │  token bound to that certificate
                          └──────────────┘
```

| Package | Role |
|---|---|
| `mtlsauth` | the core: thumbprint, `Authenticator`, `Store`, typed errors. Standard library only. |
| `binding` | RFC 8705 certificate-bound tokens: build and check the `cnf` claim |
| `httpauth` | `net/http` middleware, identity in the request context |
| `store/memory` | in-memory store for tests and fixed client rosters |

## The one interface

Everything site-specific lives behind a single method:

```go
type Store interface {
    Lookup(ctx context.Context, thumbprint string) (*Identity, error)
}
```

Back it with Postgres, Redis, or a config file. Return `ErrUnknownCertificate`
when nothing is registered; any other error is treated as a store failure and
reaches the caller intact, so an outage never looks like a rejection.

## Use

```go
auth := mtlsauth.New(store,
    mtlsauth.WithChainVerification(roots),
    mtlsauth.WithAuthHook(recordAttempt),
)

mux := http.NewServeMux()
mux.Handle("/v1/", httpauth.Middleware(auth)(api))

srv := &http.Server{
    Handler:   mux,
    TLSConfig: &tls.Config{ClientAuth: tls.RequireAnyClientCert},
}
```

Inside a handler:

```go
id, _ := httpauth.Identity(r.Context())
log.Printf("tenant %s", id.Attrs["tenant"])
```

Binding a token at issue time, and checking it on use:

```go
claims["cnf"] = binding.Confirmation(cert)   // issuing

if err := binding.Verify(claims, cert); err != nil {   // accepting
    return err
}
```

## Threat model

What this stops:

- **Stolen bearer tokens.** A bound token presented without its certificate fails
  `binding.Verify`. This is the main reason to prefer it over an API key.
- **Credential sharing.** The private key never leaves the client, so a
  certificate cannot be pasted into a chat the way a key can.
- **Enumeration.** Rejections are opaque: the middleware answers 401 without
  saying whether the certificate was unknown, expired, or revoked.

What it does not stop, and you should handle elsewhere:

- **A compromised client key.** Revocation is only as fast as your store. Mark the
  registration revoked; there is no CRL or OCSP here.
- **A malicious client acting within its rights.** This is authentication, not
  authorization. `Identity.Attrs` is where you hang the data your policy needs.
- **A terminating proxy.** If TLS ends before Go, `r.TLS` describes the proxy, not
  the client, and there is nothing to authenticate. Forwarded-certificate headers
  are trivially spoofable unless the hop is itself locked down, so they are
  deliberately not supported.

Assumptions worth stating:

- **Pinning is the default trust anchor, not chain validation.** A registered
  certificate is accepted even if its issuer is unknown or gone. That is the point
  — enrolment is explicit and survives a CA migration — but it also means a
  certificate is trusted until you say otherwise. `WithChainVerification` requires
  both, and is what you want if clients are issued by a CA you run.
- **Thumbprints are digests of DER, never of PEM text.** PEM wrapping varies
  between encoders; DER does not.
- **The leaf is what gets pinned.** Re-issuing a client certificate changes its
  thumbprint and requires re-registration. Plan the rollover, or pin at the chain
  instead.

## Status

The core, binding, HTTP middleware and the in-memory store are done, tested under
`-race`, and fuzzed on the parsing path. A gRPC interceptor and a `database/sql`
store are next.
