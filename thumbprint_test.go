package mtlsauth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"testing"

	mtlsauth "github.com/zxc0zxc0zxc/mtls-auth"
	"github.com/zxc0zxc0zxc/mtls-auth/internal/testca"
)

func TestThumbprintDigestsDER(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")

	sum := sha256.Sum256(cert.Raw)
	want := base64.RawURLEncoding.EncodeToString(sum[:])

	got := mtlsauth.Thumbprint(cert)
	if got != want {
		t.Fatalf("Thumbprint() = %q, want %q", got, want)
	}
	// 32 bytes of digest, unpadded base64url.
	if len(got) != 43 {
		t.Errorf("len = %d, want 43", len(got))
	}
}

func TestThumbprintIgnoresPEMFormatting(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}

	reparsed, err := mtlsauth.ParseCertificatePEM(pem.EncodeToMemory(block))
	if err != nil {
		t.Fatalf("ParseCertificatePEM() error = %v", err)
	}
	if got, want := mtlsauth.Thumbprint(reparsed), mtlsauth.Thumbprint(cert); got != want {
		t.Errorf("thumbprint changed across a PEM round trip: %q != %q", got, want)
	}
}

func TestParseCertificatePEM(t *testing.T) {
	t.Parallel()

	cert := testca.New(t).Valid(t, "client")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{name: "certificate", data: encoded},
		{name: "certificate after another block", data: append(key, encoded...)},
		{name: "empty input", data: nil, wantErr: true},
		{name: "not PEM at all", data: []byte("hello"), wantErr: true},
		{name: "no certificate block", data: key, wantErr: true},
		{name: "certificate block with junk DER", data: pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := mtlsauth.ParseCertificatePEM(tt.data)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(cert) {
				t.Error("parsed a different certificate")
			}
		})
	}
}

func FuzzParseCertificatePEM(f *testing.F) {
	cert := testca.New(f).Valid(f, "client")
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte(""))

	// Parsing attacker-supplied PEM must not panic, and must not report success
	// and failure at the same time.
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := mtlsauth.ParseCertificatePEM(data)
		if (got == nil) == (err == nil) {
			t.Fatalf("cert = %v, err = %v", got, err)
		}
	})
}
