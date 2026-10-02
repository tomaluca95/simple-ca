package caissuingprocess_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/opa"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

// hierarchyConfig is a root, a generic intermediate and a name-constrained
// ECDSA intermediate below it.
func hierarchyConfig(dataDirectory string) types.ConfigFileType {
	policy := allowAll
	return types.ConfigFileType{
		DataDirectory: dataDirectory,
		CertificateAuthorities: map[string]types.CertificateAuthorityType{
			"root": {
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Test Root"},
				KeyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				PathLen:   new(1),
				Policy:    policy,
			},
			"generic": {
				Parent:    "root",
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Test Generic Intermediate"},
				KeyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				PathLen:   new(0),
				Policy:    policy,
			},
			"constrained": {
				Parent:    "root",
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Test Constrained Intermediate"},
				KeyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-256"},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				NameConstraints: types.NameConstraintsType{
					Critical:            true,
					PermittedDNSDomains: []string{"example.com"},
				},
				Policy: policy,
			},
		},
	}
}

// openCas opens config and releases its lock at once, so a test can open the
// same data directory again.
func openCas(t *testing.T, config types.ConfigFileType) (map[string]*caissuingprocess.OneCaType, error) {
	t.Helper()
	all, unlock, err := caissuingprocess.Open(context.Background(), slog.Default(), config)
	if err != nil {
		return nil, err
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	return all, nil
}

func loadHierarchy(t *testing.T, dataDirectory string) map[string]*caissuingprocess.OneCaType {
	t.Helper()
	return loadHierarchyWithPolicy(t, dataDirectory, allowAll)
}

// loadHierarchyWithPolicy loads the hierarchy with policy for every CA.
func loadHierarchyWithPolicy(t *testing.T, dataDirectory string, policy *types.PolicyType) map[string]*caissuingprocess.OneCaType {
	t.Helper()
	config := hierarchyConfig(dataDirectory)
	for caId, ca := range config.CertificateAuthorities {
		ca.Policy = policy
		config.CertificateAuthorities[caId] = ca
	}
	all, err := openCas(t, config)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func certificatesFromPem(t *testing.T, pemBytes []byte) []*x509.Certificate {
	t.Helper()
	certificates := []*x509.Certificate{}
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certificates = append(certificates, certificate)
	}
	return certificates
}

func leafCsrPem(t *testing.T, dnsName string, extensions ...pkix.Extension) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: dnsName},
		DNSNames:        []string{dnsName},
		ExtraExtensions: extensions,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestHierarchyBootstrapsIntermediatesSignedByTheRoot(t *testing.T) {
	all := loadHierarchy(t, t.TempDir())

	rootPem, err := all["root"].CertificatePem()
	if err != nil {
		t.Fatal(err)
	}
	root := certificatesFromPem(t, rootPem)[0]
	if root.MaxPathLen != 1 || !root.IsCA || root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("root: pathLen %d, isCA %t, keyUsage %v", root.MaxPathLen, root.IsCA, root.KeyUsage)
	}
	if len(root.SubjectKeyId) == 0 || !bytes.Equal(root.AuthorityKeyId, root.SubjectKeyId) {
		t.Error("the root must carry a subject key id and name it as its authority key id")
	}
	if root.SerialNumber.BitLen() < 64 {
		t.Errorf("the root serial %s is not random", root.SerialNumber)
	}
	if chain, _ := all["root"].ChainPem(); len(chain) != 0 {
		t.Errorf("the root's chain must be empty, got %q", chain)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	for _, caId := range []string{"generic", "constrained"} {
		chainPem, err := all[caId].ChainPem()
		if err != nil {
			t.Fatal(err)
		}
		chain := certificatesFromPem(t, chainPem)
		if len(chain) != 1 {
			t.Fatalf("%s: the chain must hold the intermediate only, got %d certificates", caId, len(chain))
		}
		intermediate := chain[0]
		if !bytes.Equal(intermediate.AuthorityKeyId, root.SubjectKeyId) || len(intermediate.SubjectKeyId) == 0 {
			t.Errorf("%s: key ids do not link to the root", caId)
		}
		if intermediate.ExtKeyUsage != nil || intermediate.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
			t.Errorf("%s: unexpected usages %v %v", caId, intermediate.KeyUsage, intermediate.ExtKeyUsage)
		}
		if _, err := intermediate.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Errorf("%s: does not verify against the root: %v", caId, err)
		}
		servedRoot, err := all[caId].RootPem()
		if err != nil || !bytes.Equal(servedRoot, rootPem) {
			t.Errorf("%s: serves another root: %v", caId, err)
		}
	}
	generic := certificatesFromPem(t, mustPem(t, all["generic"].CertificatePem))[0]
	if generic.MaxPathLen != 0 || !generic.MaxPathLenZero {
		t.Errorf("generic: pathLen %d zero %t, want 0", generic.MaxPathLen, generic.MaxPathLenZero)
	}
	constrained := certificatesFromPem(t, mustPem(t, all["constrained"].CertificatePem))[0]
	if !constrained.PermittedDNSDomainsCritical || len(constrained.PermittedDNSDomains) != 1 || constrained.PermittedDNSDomains[0] != "example.com" {
		t.Errorf("constrained: name constraints %v critical %t", constrained.PermittedDNSDomains, constrained.PermittedDNSDomainsCritical)
	}
}

func mustPem(t *testing.T, get func() ([]byte, error)) []byte {
	t.Helper()
	pemBytes, err := get()
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes
}

func TestHierarchyReloadKeepsTheIssuedIntermediates(t *testing.T) {
	dataDirectory := t.TempDir()
	first := mustPem(t, loadHierarchy(t, dataDirectory)["generic"].CertificatePem)
	second := mustPem(t, loadHierarchy(t, dataDirectory)["generic"].CertificatePem)
	if !bytes.Equal(first, second) {
		t.Error("a reload must not issue a new intermediate certificate")
	}
}

func TestHierarchyLeafChainsToTheRoot(t *testing.T) {
	all := loadHierarchy(t, t.TempDir())
	leafPem, err := all["generic"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificatesFromPem(t, leafPem)[0]
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(mustPem(t, all["generic"].RootPem))
	intermediates := x509.NewCertPool()
	intermediates.AppendCertsFromPEM(mustPem(t, all["generic"].ChainPem))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "www.example.net"}); err != nil {
		t.Fatalf("the leaf does not chain to the root: %v", err)
	}
	if leaf.SerialNumber.BitLen() < 64 {
		t.Errorf("leaf serial %s is not random", leaf.SerialNumber)
	}
}

func TestHierarchyPathLenZeroRefusesASubordinateCa(t *testing.T) {
	policy, asked := recordingPolicy(t)
	all := loadHierarchyWithPolicy(t, t.TempDir(), policy)
	_, err := all["generic"].SignCsrPem(
		context.Background(),
		nil,
		nil,
		leafCsrPem(t, "sub.example.net", caTrueExtension()),
		soon(),
		nil,
	)
	if calls := len(asked.decisions(caissuingprocess.ActionSign)); !errors.Is(err, caissuingprocess.ErrInvalidCsr) || calls != 0 {
		t.Fatalf("expected ErrInvalidCsr before the policy, got %v after %d questions", err, calls)
	}
}

func caTrueExtension() pkix.Extension {
	return pkix.Extension{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}
}

func TestHierarchyNameConstraintsAreEnforced(t *testing.T) {
	all := loadHierarchy(t, t.TempDir())
	if _, err := all["constrained"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.com"), soon(), nil); err != nil {
		t.Fatalf("a name inside the constraint must be signed: %v", err)
	}
	if _, err := all["constrained"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.org"), soon(), nil); err == nil {
		t.Fatal("a name outside the constraint must be refused")
	}
}

func TestHierarchyRevokedIntermediateIsListedWithItsReasonAndStopsSigning(t *testing.T) {
	dataDirectory := t.TempDir()
	all := loadHierarchy(t, dataDirectory)
	generic := certificatesFromPem(t, mustPem(t, all["generic"].CertificatePem))[0]

	if err := all["root"].RevokeCertificate(context.Background(), nil, generic, caissuingprocess.ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	crlPem, _, err := all["root"].GetCrlPemAndModTime()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(crlPem)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 ||
		crl.RevokedCertificateEntries[0].SerialNumber.Cmp(generic.SerialNumber) != 0 ||
		crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Fatalf("the root CRL must list the intermediate with reason keyCompromise, got %+v", crl.RevokedCertificateEntries)
	}

	_, err = all["generic"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil)
	if !errors.Is(err, caissuingprocess.ErrCaRevoked) {
		t.Fatalf("a revoked intermediate must refuse to sign, got %v", err)
	}
	// It still loads, so that it keeps publishing its own CRL.
	reloaded := loadHierarchy(t, dataDirectory)
	if _, _, err := reloaded["generic"].GetCrlPemAndModTime(); err != nil {
		t.Fatal(err)
	}
	if err := all["generic"].RevokeSerial(context.Background(), nil, generic.SerialNumber, caissuingprocess.ReasonUnspecified); !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Errorf("an intermediate must not revoke itself, got %v", err)
	}
}

func TestHierarchyDefaultUsages(t *testing.T) {
	var decision atomic.Value
	all := loadHierarchyWithPolicy(t, t.TempDir(), testPolicy(t, func(map[string]any) map[string]any {
		return decision.Load().(map[string]any)
	}))
	sign := func(result map[string]any, extensions ...pkix.Extension) *x509.Certificate {
		t.Helper()
		decision.Store(result)
		leafPem, err := all["generic"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net", extensions...), soon(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return certificatesFromPem(t, leafPem)[0]
	}

	none := sign(allowed)
	if none.KeyUsage != 0 || len(none.ExtKeyUsage) != 0 {
		t.Errorf("no policy usages: got %v %v", none.KeyUsage, none.ExtKeyUsage)
	}

	fromPolicy := sign(map[string]any{"allow": true, "key_usage": []string{"digital_signature"}, "ext_key_usage": []string{"client_auth"}})
	if fromPolicy.KeyUsage != x509.KeyUsageDigitalSignature || len(fromPolicy.ExtKeyUsage) != 1 || fromPolicy.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("policy defaults: got %v %v", fromPolicy.KeyUsage, fromPolicy.ExtKeyUsage)
	}

	// The CSR's own extendedKeyUsage (codeSigning) wins over the policy's.
	codeSigning := pkix.Extension{Id: []int{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03}}
	fromCsr := sign(map[string]any{"allow": true, "ext_key_usage": []string{"client_auth"}}, codeSigning)
	if len(fromCsr.ExtKeyUsage) != 1 || fromCsr.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning {
		t.Errorf("CSR usages: got %v", fromCsr.ExtKeyUsage)
	}
}

func TestCrlIsRewrittenOnlyWhenItChanges(t *testing.T) {
	dataDirectory := t.TempDir()
	all := loadHierarchy(t, dataDirectory)
	oneCa := all["generic"]
	crlFilename := filepath.Join(dataDirectory, "generic", "ca.crl.pem")
	before, err := os.ReadFile(crlFilename)
	if err != nil {
		t.Fatal(err)
	}
	if err := oneCa.UpdateCrl(); err != nil {
		t.Fatal(err)
	}
	unchanged, err := os.ReadFile(crlFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, unchanged) {
		t.Error("a CRL that lists the same entries and is far from expiry must not be rewritten")
	}

	leafPem, err := oneCa.SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pemhelper.FromPemToCertificate(leafPem)
	if err != nil {
		t.Fatal(err)
	}
	if err := oneCa.RevokeSerial(context.Background(), nil, leaf.SerialNumber, caissuingprocess.ReasonSuperseded); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(crlFilename)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("a revocation must rewrite the CRL")
	}
	block, _ := pem.Decode(after)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].ReasonCode != int(caissuingprocess.ReasonSuperseded) {
		t.Errorf("expected one entry with reason superseded, got %+v", crl.RevokedCertificateEntries)
	}
}

func TestIdempotentSigning(t *testing.T) {
	var deny atomic.Bool
	all := loadHierarchyWithPolicy(t, t.TempDir(), testPolicy(t, func(map[string]any) map[string]any {
		if deny.Load() {
			return denied
		}
		return allowed
	}))
	oneCa := all["generic"]
	csrPem := leafCsrPem(t, "www.example.net")
	expiry := soon()

	first, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, expiry, nil)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, expiry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, replay) {
		t.Error("the same key and request must answer with the same certificate")
	}

	_, err = oneCa.SignCsrPem(context.Background(), nil, new("order-1"), leafCsrPem(t, "www.example.net"), expiry, nil)
	if !errors.Is(err, caissuingprocess.ErrIdempotencyKeyReused) {
		t.Errorf("the same key with another CSR must be refused, got %v", err)
	}
	notAfter := time.Now().Add(30 * time.Minute)
	_, err = oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, notAfter, nil)
	if !errors.Is(err, caissuingprocess.ErrIdempotencyKeyReused) {
		t.Errorf("the same key with another notAfter must be refused, got %v", err)
	}

	other, err := oneCa.SignCsrPem(context.Background(), nil, new("order-2"), csrPem, expiry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, other) {
		t.Error("another key must sign another certificate")
	}

	// A replay asks the policy again.
	deny.Store(true)
	_, err = oneCa.SignCsrPem(
		context.Background(),
		nil,
		new("order-1"),
		csrPem,
		expiry,
		nil,
	)
	if !errors.Is(err, opa.ErrNotAuthorized) {
		t.Errorf("a replay must be refused when the policy refuses, got %v", err)
	}
	deny.Store(false)

	// Past the window the key is forgotten.
	if err := oneCa.PruneIdempotencyRecords(time.Now().Add(types.DefaultIdempotencyWindow + time.Minute)); err != nil {
		t.Fatal(err)
	}
	fresh, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), leafCsrPem(t, "www.example.net"), expiry, nil)
	if err != nil {
		t.Fatalf("a pruned key must be usable again: %v", err)
	}
	if bytes.Equal(first, fresh) {
		t.Error("a pruned key must sign a new certificate")
	}

	if _, err := oneCa.SignCsrPem(context.Background(), nil, new("bad\nkey"), csrPem, expiry, nil); !errors.Is(err, caissuingprocess.ErrInvalidIdempotencyKey) {
		t.Errorf("expected ErrInvalidIdempotencyKey, got %v", err)
	}
	if _, err := oneCa.SignCsrPem(context.Background(), nil, new("order-9"), []byte("not pem"), expiry, nil); !errors.Is(err, caissuingprocess.ErrInvalidCsr) {
		t.Errorf("expected ErrInvalidCsr, got %v", err)
	}
}

func TestHierarchyIntermediateCarriesTheParentUrls(t *testing.T) {
	config := hierarchyConfig(t.TempDir())
	root := config.CertificateAuthorities["root"]
	root.CrlDistributionPoints = []string{"http://pki.example.com/root.crl"}
	root.IssuingCertificateUrls = []string{"http://pki.example.com/root.crt"}
	config.CertificateAuthorities["root"] = root
	all, err := openCas(t, config)
	if err != nil {
		t.Fatal(err)
	}
	intermediate := certificatesFromPem(t, mustPem(t, all["generic"].CertificatePem))[0]
	if !slices.Equal(intermediate.CRLDistributionPoints, root.CrlDistributionPoints) {
		t.Errorf("cRLDistributionPoints = %v, want the root's %v", intermediate.CRLDistributionPoints, root.CrlDistributionPoints)
	}
	if !slices.Equal(intermediate.IssuingCertificateURL, root.IssuingCertificateUrls) {
		t.Errorf("caIssuers = %v, want the root's %v", intermediate.IssuingCertificateURL, root.IssuingCertificateUrls)
	}
	self := certificatesFromPem(t, mustPem(t, all["root"].CertificatePem))[0]
	if len(self.CRLDistributionPoints) != 0 || len(self.IssuingCertificateURL) != 0 {
		t.Error("a self-signed root must not point at its own CRL or certificate")
	}
}
