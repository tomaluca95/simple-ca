package caissuingprocess_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

// loadUrlTestCa is a leaf-issuing CA that publishes where its CRL and its
// certificate are.
func loadUrlTestCa(t *testing.T, crlUrls, issuerUrls []string) (*caissuingprocess.OneCaType, string, *policyLog) {
	t.Helper()
	dataDirectory := t.TempDir()
	configData := testCaConfig(rsaKeyConfig)
	configData.CrlDistributionPoints = crlUrls
	configData.IssuingCertificateUrls = issuerUrls
	policy, asked := recordingPolicy(t)
	configData.Policy = policy
	oneCa := mustLoadTestCa(t, "test_ca_1", dataDirectory, configData)
	return oneCa, filepath.Join(dataDirectory, "test_ca_1", "data", "csr"), asked
}

func signCsrWithExtensions(t *testing.T, oneCa *caissuingprocess.OneCaType, csrDir string, extensions []pkix.Extension) (*x509.Certificate, error) {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "www.example.com"},
		DNSNames:        []string{"www.example.com"},
		ExtraExtensions: extensions,
	}, privKey)
	if err != nil {
		t.Fatal(err)
	}
	csrFilename := filepath.Join(csrDir, "request.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDer}), 0o644); err != nil {
		t.Fatal(err)
	}
	pemBytes, err := oneCa.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		soon(),
	)
	if err != nil {
		return nil, err
	}
	certificate, err := pemhelper.FromPemToCertificate(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, nil
}

// What describes the issuer is the CA's to assert. A CSR asking for it is
// refused before any policy is asked, not copied into a certificate the CA
// signs: an authority key identifier naming another key, or a CRL location an
// attacker serves, would otherwise carry this CA's signature.
func TestCsrCaAssertedExtensionsAreRefused(t *testing.T) {
	oneCa, csrDir, asked := loadUrlTestCa(t, nil, nil)
	for name, oid := range map[string]asn1.ObjectIdentifier{
		"authorityKeyIdentifier":         {2, 5, 29, 35},
		"cRLDistributionPoints":          {2, 5, 29, 31},
		"freshestCRL":                    {2, 5, 29, 46},
		"issuerAltName":                  {2, 5, 29, 18},
		"authorityInfoAccess":            {1, 3, 6, 1, 5, 5, 7, 1, 1},
		"id-pkix-ocsp-nocheck":           {1, 3, 6, 1, 5, 5, 7, 48, 1, 5},
		"signedCertificateTimestampList": {1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
		"precertificate poison":          {1, 3, 6, 1, 4, 1, 11129, 2, 4, 3},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := signCsrWithExtensions(t, oneCa, csrDir, []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}})
			if !errors.Is(err, caissuingprocess.ErrInvalidCsr) {
				t.Fatalf("CSR with %s = %v, want ErrInvalidCsr", name, err)
			}
			if calls := len(asked.decisions(caissuingprocess.ActionSign)); calls != 0 {
				t.Fatalf("the policy was asked %d times about a CSR the CA refuses", calls)
			}
		})
	}
}

// An extension named twice is ambiguous: which one the certificate carries
// would depend on the encoder, so the CSR is refused.
func TestCsrRepeatedExtensionIsRefused(t *testing.T) {
	oneCa, csrDir, _ := loadUrlTestCa(t, nil, nil)
	eku := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}}
	if _, err := signCsrWithExtensions(t, oneCa, csrDir, []pkix.Extension{eku, eku}); !errors.Is(err, caissuingprocess.ErrInvalidCsr) {
		t.Fatalf("CSR with a repeated extension = %v, want ErrInvalidCsr", err)
	}
}

// Every certificate carries the key identifiers RFC 5280 §4.2.1.1 and
// §4.2.1.2 ask for, computed by the CA: a subjectKeyIdentifier in the CSR is
// replaced, not trusted.
func TestIssuedCertificateCarriesComputedKeyIdentifiers(t *testing.T) {
	oneCa, csrDir, _ := loadUrlTestCa(t, nil, nil)
	bogusSki := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: []byte{0x04, 0x02, 0xde, 0xad}}
	leaf, err := signCsrWithExtensions(t, oneCa, csrDir, []pkix.Extension{bogusSki})
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.SubjectKeyId) != 20 || bytes.Equal(leaf.SubjectKeyId, []byte{0xde, 0xad}) {
		t.Fatalf("subjectKeyIdentifier = %x, want the CA-computed 20-byte identifier", leaf.SubjectKeyId)
	}
	caPem, err := oneCa.CertificatePem()
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := pemhelper.FromPemToCertificate(caPem)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leaf.AuthorityKeyId, caCertificate.SubjectKeyId) {
		t.Fatalf("authorityKeyIdentifier = %x, want the CA's %x", leaf.AuthorityKeyId, caCertificate.SubjectKeyId)
	}
	if len(leaf.CRLDistributionPoints) != 0 || len(leaf.IssuingCertificateURL) != 0 {
		t.Fatalf("a CA with no URLs configured wrote %v and %v", leaf.CRLDistributionPoints, leaf.IssuingCertificateURL)
	}
}

func TestIssuedCertificateCarriesTheConfiguredUrls(t *testing.T) {
	crlUrls := []string{"http://pki.example.com/ca/test_ca_1/crl"}
	issuerUrls := []string{"http://pki.example.com/ca/test_ca_1/ca.crt"}
	oneCa, csrDir, _ := loadUrlTestCa(t, crlUrls, issuerUrls)
	leaf, err := signCsrWithExtensions(t, oneCa, csrDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.CRLDistributionPoints, crlUrls) {
		t.Fatalf("cRLDistributionPoints = %v, want %v", leaf.CRLDistributionPoints, crlUrls)
	}
	if !slices.Equal(leaf.IssuingCertificateURL, issuerUrls) {
		t.Fatalf("caIssuers = %v, want %v", leaf.IssuingCertificateURL, issuerUrls)
	}
}

func TestCaUrlsMustBeAbsoluteHttp(t *testing.T) {
	urlProblems := func(configData types.CertificateAuthorityType) []string {
		names := []string{}
		for _, problem := range configData.Validate() {
			for _, field := range []string{"crl_distribution_points", "issuing_certificate_urls"} {
				if errors.Is(problem, types.ErrInvalidConfig) && strings.Contains(problem.Error(), field) {
					names = append(names, field)
				}
			}
		}
		return names
	}
	for _, entry := range []string{"https://pki.example.com/crl", "ldap://pki.example.com/cn=crl", "/crl", "http://user@pki.example.com/crl", "http://pki.example.com/crl#x", ""} {
		configData := testCaConfig(rsaKeyConfig)
		configData.CrlDistributionPoints = []string{entry}
		configData.IssuingCertificateUrls = []string{entry}
		if got := urlProblems(configData); len(got) != 2 {
			t.Errorf("%q: want both URL lists refused, got %v", entry, got)
		}
	}
	configData := testCaConfig(rsaKeyConfig)
	configData.CrlDistributionPoints = []string{"http://pki.example.com/crl"}
	configData.IssuingCertificateUrls = []string{"http://pki.example.com/ca.crt"}
	if got := urlProblems(configData); len(got) != 0 {
		t.Errorf("valid URLs refused: %v", got)
	}
}

// A second revocation of one certificate is refused by name, and the first
// one, with its reason, is what the index keeps.
func TestRevokingARevokedCertificateIsRefused(t *testing.T) {
	ca := newRevokeTestCa(t)
	if err := ca.oneCa.RevokeSerial(context.Background(), nil, ca.leaf.SerialNumber, caissuingprocess.ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")
	before, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	err = ca.oneCa.RevokeCertificate(context.Background(), nil, ca.leaf, caissuingprocess.ReasonSuperseded)
	if !errors.Is(err, caissuingprocess.ErrAlreadyRevoked) {
		t.Fatalf("second revocation = %v, want ErrAlreadyRevoked", err)
	}
	after, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("the refused revocation rewrote the index:\n%s\nwas:\n%s", after, before)
	}
}

// RFC 5280 §3.3: an entry stays on the CRL until one regularly scheduled CRL
// issued beyond the certificate's validity has carried it, so an entry whose
// certificate expired moments ago is still listed.
func TestCrlKeepsARecentlyExpiredRevocation(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")
	justExpired := time.Now().Add(-time.Minute).UnixMilli()
	if err := os.WriteFile(crlIndexFilename, []byte(
		"- serial_number: \"999123\"\n"+
			"  revocation_time: 1714575000000\n"+
			"  revocation_expires_at: "+strconv.FormatInt(justExpired, 10)+"\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ca.oneCa.UpdateCrl(); err != nil {
		t.Fatal(err)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].String() != "999123" {
		t.Fatalf("CRL entries = %v, want the just-expired revocation still listed", serials)
	}
}
