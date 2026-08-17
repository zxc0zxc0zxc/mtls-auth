package binding_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/zxc0zxc0zxc/mtls-auth/binding"
	"github.com/zxc0zxc0zxc/mtls-auth/internal/testca"
)

func TestVerifyAcceptsTheBoundCertificate(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	claims := map[string]any{
		"sub":                     "client",
		binding.ConfirmationClaim: binding.Confirmation(cert),
	}

	if err := binding.Verify(claims, cert); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

// Claims normally reach Verify after a JSON round trip, which turns the nested
// object into map[string]any. That path must work as well as the direct one.
func TestVerifyAfterJSONRoundTrip(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	encoded, err := json.Marshal(map[string]any{
		binding.ConfirmationClaim: binding.Confirmation(cert),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var claims map[string]any
	if err := json.Unmarshal(encoded, &claims); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := binding.Verify(claims, cert); err != nil {
		t.Errorf("Verify() error = %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()

	ca := testca.New(t)
	cert := ca.Valid(t, "client")
	other := ca.Valid(t, "thief")

	tests := []struct {
		name    string
		claims  map[string]any
		wantErr error
	}{
		{
			name:    "token bound to another certificate",
			claims:  map[string]any{binding.ConfirmationClaim: binding.Confirmation(other)},
			wantErr: binding.ErrMismatch,
		},
		{
			name:    "no confirmation claim",
			claims:  map[string]any{"sub": "client"},
			wantErr: binding.ErrNotBound,
		},
		{
			name:    "confirmation is not an object",
			claims:  map[string]any{binding.ConfirmationClaim: "x5t#S256"},
			wantErr: binding.ErrNotBound,
		},
		{
			name:    "confirmation object is empty",
			claims:  map[string]any{binding.ConfirmationClaim: map[string]any{}},
			wantErr: binding.ErrNotBound,
		},
		{
			name:    "thumbprint is empty",
			claims:  map[string]any{binding.ConfirmationClaim: map[string]string{binding.ThumbprintKey: ""}},
			wantErr: binding.ErrNotBound,
		},
		{
			name:    "thumbprint is not a string",
			claims:  map[string]any{binding.ConfirmationClaim: map[string]any{binding.ThumbprintKey: 42}},
			wantErr: binding.ErrNotBound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := binding.Verify(tt.claims, cert); !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyWithoutCertificate(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	claims := map[string]any{binding.ConfirmationClaim: binding.Confirmation(cert)}

	if err := binding.Verify(claims, nil); !errors.Is(err, binding.ErrMismatch) {
		t.Errorf("error = %v, want %v", err, binding.ErrMismatch)
	}
}
