package caissuingprocess_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/opa"
	"github.com/tomaluca95/simple-ca/internal/types"
)

// FuzzSignCsrPem feeds arbitrary PEM to the signing path, up to the policy,
// which always denies: no panic, nothing issued, and whatever reaches the
// policy carries a CSR and a kind (the policy answers anything else with no
// result, which fails as unavailable).
func FuzzSignCsrPem(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "www.example.com"},
		DNSNames: []string{"www.example.com"},
	}, key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{0x30, 0x00}}))
	f.Add([]byte("not pem"))

	policyServer := newPolicyServer(func(input map[string]any) map[string]any {
		if kind := input["kind"]; input["csr"] == nil || (kind != caissuingprocess.KindLeaf && kind != caissuingprocess.KindCa) {
			return nil
		}
		return denied
	})
	f.Cleanup(policyServer.Close)
	crlUrls := []string{"http://pki.example.com/fuzz.crl"}
	configData := types.CertificateAuthorityType{
		Subject:               types.CertificateAuthoritySubjectType{CommonName: "fuzz_ca"},
		KeyConfig:             types.KeyConfigType{Type: "ecdsa", Curve: "P-256"},
		CrlTtl:                12 * time.Hour,
		Validity:              testCaValidity,
		CrlDistributionPoints: crlUrls,
		Policy:                policyOf(policyServer),
	}
	oneCa, err := loadTestCa("fuzz_ca", f.TempDir(), configData)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, csrPem []byte) {
		issued, err := oneCa.SignCsrPem(context.Background(), nil, nil, csrPem, soon(), nil)
		if err == nil || issued != nil {
			t.Fatalf("a denying policy let a certificate through: %v", err)
		}
		if errors.Is(err, opa.ErrUnavailable) {
			t.Fatalf("the policy was asked without a CSR or a kind: %v", err)
		}
	})
}
