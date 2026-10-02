package caissuingprocess_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

const testCaId = "test_ca_1"

func testCaConfig(keyConfig types.KeyConfigType) types.CertificateAuthorityType {
	return types.CertificateAuthorityType{
		Subject:         types.CertificateAuthoritySubjectType{CommonName: testCaId},
		KeyConfig:       keyConfig,
		CrlTtl:          12 * time.Hour,
		Validity:        testCaValidity,
		NameConstraints: types.NameConstraintsType{PermittedIPRanges: []string{"0.0.0.0/0"}, ExcludedIPRanges: []string{"0.0.0.0/0"}},
		Policy:          allowAll,
	}
}

var rsaKeyConfig = types.KeyConfigType{Type: "rsa", Size: 2048}

func mustLoadTestCa(t *testing.T, caId, dataDirectory string, config types.CertificateAuthorityType) *caissuingprocess.OneCaType {
	t.Helper()
	oneCa, err := loadTestCa(caId, dataDirectory, config)
	if err != nil {
		t.Fatal(err)
	}
	return oneCa
}

func loadTestCa(caId, dataDirectory string, config types.CertificateAuthorityType) (*caissuingprocess.OneCaType, error) {
	return caissuingprocess.LoadOneCa(context.Background(), slog.Default(), caId, dataDirectory, config, nil)
}

// keyTypes are the CA key types every key-independent behaviour is checked with.
var keyTypes = []struct {
	name      string
	keyConfig types.KeyConfigType
	// changed is another key configuration, refused for a CA that already has a key.
	changed types.KeyConfigType
	newKey  func() (crypto.Signer, error)
}{
	{
		name:      "rsa",
		keyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
		changed:   types.KeyConfigType{Type: "rsa", Size: 3072},
		newKey:    func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) },
	},
	{
		name:      "ecdsa",
		keyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-256"},
		changed:   types.KeyConfigType{Type: "rsa", Size: 2048},
		newKey:    func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
	},
}

func TestOneCaPerKeyType(t *testing.T) {
	for _, keyType := range keyTypes {
		t.Run(keyType.name+"/invalid IP ranges", func(t *testing.T) {
			for _, ranges := range []types.NameConstraintsType{
				{PermittedIPRanges: []string{"INVALIDME"}, ExcludedIPRanges: []string{"0.0.0.0/0"}},
				{PermittedIPRanges: []string{"0.0.0.0/0"}, ExcludedIPRanges: []string{"INVALIDME"}},
			} {
				config := testCaConfig(keyType.keyConfig)
				config.NameConstraints = ranges
				if _, err := loadTestCa(testCaId, t.TempDir(), config); err == nil {
					t.Errorf("%+v loaded", ranges)
				}
			}
		})

		t.Run(keyType.name+"/bootstrap and sign RSA and ECDSA CSRs", func(t *testing.T) {
			dataDirectory := t.TempDir()
			config := testCaConfig(keyType.keyConfig)
			if _, err := loadTestCa(testCaId, dataDirectory, config); err != nil {
				t.Fatal(err)
			}
			rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			for name, key := range map[string]crypto.Signer{"rsa": rsaKey, "ecdsa": ecKey} {
				spoolTestCsr(t, dataDirectory, name, key)
			}
			ca, err := loadTestCa(testCaId, dataDirectory, config)
			if err != nil {
				t.Fatal(err)
			}
			if err := ca.IssueAllCsrInQueue(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
		})

		t.Run(keyType.name+"/changed key configuration", func(t *testing.T) {
			dataDirectory := t.TempDir()
			config := testCaConfig(keyType.keyConfig)
			if _, err := loadTestCa(testCaId, dataDirectory, config); err != nil {
				t.Fatal(err)
			}
			config.KeyConfig = keyType.changed
			if _, err := loadTestCa(testCaId, dataDirectory, config); !errors.Is(err, types.ErrKeyDoesNotMatchConfig) {
				t.Fatalf("err %v, want ErrKeyDoesNotMatchConfig", err)
			}
		})

		// A different key of the same kind and size is caught only by comparing it with the certificate.
		t.Run(keyType.name+"/key not matching the certificate", func(t *testing.T) {
			dataDirectory := t.TempDir()
			config := testCaConfig(keyType.keyConfig)
			if _, err := loadTestCa(testCaId, dataDirectory, config); err != nil {
				t.Fatal(err)
			}
			otherKey, err := keyType.newKey()
			if err != nil {
				t.Fatal(err)
			}
			otherKeyPem, err := pemhelper.ToPem(otherKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dataDirectory, testCaId, "ca.key.pem"), otherKeyPem, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadTestCa(testCaId, dataDirectory, config); !errors.Is(err, caissuingprocess.ErrCaKeyMismatch) {
				t.Fatalf("err %v, want ErrCaKeyMismatch", err)
			}
		})
	}
}

// spoolTestCsr drops a CSR signed by key into the test CA's spool.
func spoolTestCsr(t *testing.T, dataDirectory, name string, key crypto.Signer) {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dataDirectory, testCaId, "data", "csr", name+".csr.pem")
	if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0o644); err != nil {
		t.Fatal(err)
	}
}
