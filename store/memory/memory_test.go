package memory_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
	"github.com/zxc0zxc0zxc/mtls-auth/store/memory"
)

func TestLookup(t *testing.T) {
	t.Parallel()

	s := memory.New(mtlsauth.Identity{Subject: "client", Thumbprint: "tp"})

	got, err := s.Lookup(t.Context(), "tp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Subject != "client" {
		t.Errorf("subject = %q, want %q", got.Subject, "client")
	}

	if _, err := s.Lookup(t.Context(), "absent"); !errors.Is(err, mtlsauth.ErrUnknownCertificate) {
		t.Errorf("error = %v, want %v", err, mtlsauth.ErrUnknownCertificate)
	}
}

func TestRevoke(t *testing.T) {
	t.Parallel()

	s := memory.New(mtlsauth.Identity{Subject: "client", Thumbprint: "tp"})

	if !s.Revoke("tp") {
		t.Fatal("Revoke() = false for a registered thumbprint")
	}
	if s.Revoke("absent") {
		t.Error("Revoke() = true for an unregistered thumbprint")
	}

	got, err := s.Lookup(t.Context(), "tp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Revoked {
		t.Error("identity is not marked revoked")
	}
}

// Attrs is a map, so a shallow copy would let a caller edit the store's own
// records, and let a later Add mutate identities already handed out.
func TestStoreCopiesAttrs(t *testing.T) {
	t.Parallel()

	attrs := map[string]string{"tenant": "acme"}
	s := memory.New(mtlsauth.Identity{Thumbprint: "tp", Attrs: attrs})
	attrs["tenant"] = "changed-after-add"

	first, err := s.Lookup(t.Context(), "tp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if first.Attrs["tenant"] != "acme" {
		t.Errorf("store observed a caller's later edit: %q", first.Attrs["tenant"])
	}

	first.Attrs["tenant"] = "changed-by-caller"

	second, err := s.Lookup(t.Context(), "tp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if second.Attrs["tenant"] != "acme" {
		t.Errorf("caller edited the stored record: %q", second.Attrs["tenant"])
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()

	s := memory.New()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()

			tp := fmt.Sprintf("tp-%d", i)
			s.Add(mtlsauth.Identity{Subject: tp, Thumbprint: tp})
			s.Revoke(tp)
			if _, err := s.Lookup(t.Context(), tp); err != nil {
				t.Errorf("Lookup(%q) error = %v", tp, err)
			}
		}()
	}
	wg.Wait()
}
