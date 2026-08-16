# mtls-auth

Authenticate TLS clients by their certificate, not by a shared secret.

A client presents a certificate; the library reduces it to its SHA-256 thumbprint
and looks that thumbprint up in a store you provide. What comes back is an
`Identity` — whoever you registered the certificate for.

```go
auth := mtlsauth.New(store)

id, err := auth.Authenticate(ctx, cert)
if err != nil {
    return err
}
log.Printf("hello, %s", id.Subject)
```

## The one interface

Everything site-specific lives behind a single method:

```go
type Store interface {
    Lookup(ctx context.Context, thumbprint string) (*Identity, error)
}
```

Back it with Postgres, Redis, a config file, or the bundled in-memory store. The
core has no dependencies outside the standard library.

## Status

Early. The core and the in-memory store are done and tested.
