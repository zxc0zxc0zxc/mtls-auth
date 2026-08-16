// An in-memory Store, for tests and for deployments with a fixed client roster.

package memory

import (
	"context"
	"maps"
	"sync"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
)

// Store keeps registrations in a map, keyed by thumbprint. Safe for concurrent use.
type Store struct {
	mu  sync.RWMutex
	ids map[string]mtlsauth.Identity
}

// New returns a Store holding the given identities.
func New(ids ...mtlsauth.Identity) *Store {
	s := &Store{ids: make(map[string]mtlsauth.Identity, len(ids))}
	for _, id := range ids {
		s.Add(id)
	}
	return s
}

// Add registers id, replacing any entry with the same thumbprint.
func (s *Store) Add(id mtlsauth.Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids[id.Thumbprint] = clone(id)
}

// Revoke withdraws a registration and reports whether it existed.
func (s *Store) Revoke(thumbprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.ids[thumbprint]
	if !ok {
		return false
	}
	id.Revoked = true
	s.ids[thumbprint] = id
	return true
}

// Lookup implements mtlsauth.Store.
func (s *Store) Lookup(_ context.Context, thumbprint string) (*mtlsauth.Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.ids[thumbprint]
	if !ok {
		return nil, mtlsauth.ErrUnknownCertificate
	}
	out := clone(id)
	return &out, nil
}

// clone copies Attrs so that stored and handed-out identities never alias.
func clone(id mtlsauth.Identity) mtlsauth.Identity {
	id.Attrs = maps.Clone(id.Attrs)
	return id
}
