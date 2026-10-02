package caissuingprocess_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
	"gopkg.in/yaml.v3"
)

func TestIssueAllCsrInQueueQuarantinesPermanentFailures(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	configData.NameConstraints = types.NameConstraintsType{PermittedIPRanges: []string{"0.0.0.0/0"}, ExcludedIPRanges: []string{"0.0.0.0/0"}}
	configData.Policy = testPolicy(t, func(input map[string]any) map[string]any {
		if subjectOf(input) == "CN=denied.example.com" {
			return denied
		}
		return allowed
	})
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)

	spoolDir := filepath.Join(dataDirectory, caId, "data", "csr")
	writeCsr := func(name, commonName string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: commonName},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(spoolDir, name),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
			0o644,
		); err != nil {
			t.Fatal(err)
		}
	}

	// A spool holding one signable CSR, one denied by the policy, one with a
	// tampered signature, a stray text file and a stray directory.
	writeCsr("valid.csr.pem", "valid.example.com")
	writeCsr("denied.csr.pem", "denied.example.com")
	if err := os.WriteFile(filepath.Join(spoolDir, "tampered.csr.pem"),
		[]byte("-----BEGIN CERTIFICATE REQUEST-----\ntampered\n-----END CERTIFICATE REQUEST-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "notes.txt"),
		[]byte("reminder: renew the wildcard in autumn"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(spoolDir, "old"), 0o755); err != nil {
		t.Fatal(err)
	}

	err := ca.IssueAllCsrInQueue(context.Background(), nil)
	if err == nil {
		t.Fatal("expected the first run to report the failed entries")
	}
	for _, name := range []string{"denied.csr.pem", "tampered.csr.pem"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the reported error must name %s, got: %v", name, err)
		}
	}

	assertPresent := func(dir, name string, mustBePresent bool) {
		t.Helper()
		_, err := os.Stat(filepath.Join(dir, name))
		if mustBePresent && err != nil {
			t.Errorf("%s must exist, got: %v", filepath.Join(dir, name), err)
		}
		if !mustBePresent && !os.IsNotExist(err) {
			t.Errorf("%s must not exist, got: %v", filepath.Join(dir, name), err)
		}
	}

	assertPresent(spoolDir, "valid.csr.pem", false) // signed and consumed
	assertPresent(spoolDir, "denied.csr.pem", false)
	assertPresent(spoolDir, "tampered.csr.pem", false)
	assertPresent(spoolDir, "notes.txt", true)
	assertPresent(spoolDir, "old", true)

	failedDir := filepath.Join(spoolDir, "signature-failed")
	assertPresent(failedDir, "denied.csr.pem", true)
	assertPresent(failedDir, "tampered.csr.pem", true)

	// What is left in the spool must not fail a second run.
	if err := ca.IssueAllCsrInQueue(context.Background(), nil); err != nil {
		t.Errorf("expected the second run to succeed, got: %v", err)
	}
}

func TestChangedSubjectFails(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	mustLoadTestCa(t, caId, dataDirectory, configData)

	configData.Subject = types.CertificateAuthoritySubjectType{
		CommonName: "different_ca",
	}
	_, err := loadTestCa(caId, dataDirectory, configData)
	if !errors.Is(err, caissuingprocess.ErrCaCertificateMismatch) {
		t.Errorf("expected ErrCaCertificateMismatch, got %v", err)
	}
	if err != nil {
		if !strings.Contains(err.Error(), "subject") {
			t.Errorf("expected the error to name the subject, got %v", err)
		}
	}
}

func TestChangedValidityFails(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	mustLoadTestCa(t, caId, dataDirectory, configData)

	// A different declared expiry is a different CA lifetime, and the report
	// names both instants, because the fix for it is to put back the date the
	// certificate actually carries.
	changedValidity := testCaValidity
	changedValidity.NotAfter = changedValidity.NotAfter.AddDate(3, 0, 0)
	configData.Validity = changedValidity
	_, err := loadTestCa(caId, dataDirectory, configData)
	if !errors.Is(err, caissuingprocess.ErrCaCertificateMismatch) {
		t.Fatalf("expected ErrCaCertificateMismatch, got %v", err)
	}
	for _, expected := range []string{
		"2099-01-01T00:00:00Z",
		"2102-01-01T00:00:00Z",
	} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("expected the report to name %s, got %v", expected, err)
		}
	}
}

func TestSignCsrFilePastNotAfter(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Error(err)
		return
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "name 1"},
	}, privKey)
	if err != nil {
		t.Error(err)
		return
	}
	csrFilename := filepath.Join(dataDirectory, caId, "data", "csr", "past-notafter.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csr,
	}), os.FileMode(0o644)); err != nil {
		t.Error(err)
		return
	}

	past := time.Now().UTC().Add(-time.Hour)
	_, err = ca.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		past,
	)
	if !errors.Is(err, caissuingprocess.ErrInvalidLifetime) {
		t.Errorf("expected ErrInvalidLifetime, got %v", err)
	}

	// Past the CA's own notAfter is refused too, not capped.
	beyond := configData.Validity.NotAfter.Add(time.Hour)
	_, err = ca.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		beyond,
	)
	if !errors.Is(err, caissuingprocess.ErrInvalidLifetime) || !strings.Contains(err.Error(), "after this CA's notAfter") {
		t.Errorf("expected ErrInvalidLifetime past the CA notAfter, got %v", err)
	}
}

func TestPolicyCallsAreNotSerialized(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	var mu sync.Mutex
	var activeDecisions int
	var maxActiveDecisions int
	const policyLatency = 300 * time.Millisecond
	configData.Policy = testPolicy(t, func(map[string]any) map[string]any {
		mu.Lock()
		activeDecisions++
		maxActiveDecisions = max(maxActiveDecisions, activeDecisions)
		mu.Unlock()
		time.Sleep(policyLatency)
		mu.Lock()
		activeDecisions--
		mu.Unlock()
		return allowed
	})
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)

	csrFilenames := []string{}
	for i := 0; i < 2; i++ {
		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Error(err)
			return
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: fmt.Sprintf("name %d", i)},
		}, privKey)
		if err != nil {
			t.Error(err)
			return
		}
		csrFilename := filepath.Join(dataDirectory, caId, "data", "csr", fmt.Sprintf("concurrent-%d.csr.pem", i))
		if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: csr,
		}), os.FileMode(0o644)); err != nil {
			t.Error(err)
			return
		}
		csrFilenames = append(csrFilenames, csrFilename)
	}

	signErrors := make(chan error, len(csrFilenames))
	var waitGroup sync.WaitGroup
	for _, csrFilename := range csrFilenames {
		waitGroup.Add(1)
		go func(csrFilename string) {
			defer waitGroup.Done()
			_, err := ca.SignCsrFile(context.Background(), nil, csrFilename, soon())
			signErrors <- err
		}(csrFilename)
	}
	waitGroup.Wait()
	close(signErrors)
	for err := range signErrors {
		if err != nil {
			t.Errorf("concurrent sign failed: %v", err)
		}
	}

	if maxActiveDecisions != 2 {
		t.Errorf("policy decisions must overlap (OPA stays out of the CA lock); max concurrent decisions = %d, want 2", maxActiveDecisions)
	}
}

func TestCreateMissingDataDirectory(t *testing.T) {

	dataDirectory := filepath.Join(t.TempDir(), "not-yet-created", "data")
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	mustLoadTestCa(t, caId, dataDirectory, configData)
	if fileInfo, err := os.Stat(dataDirectory); err != nil || !fileInfo.IsDir() {
		t.Errorf("expected the missing data directory to be created, stat=%v err=%v", fileInfo, err)
	}
}

func TestDataDirectoryIsFileFails(t *testing.T) {

	dataDirectory := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(dataDirectory, []byte("not a directory"), os.FileMode(0o600)); err != nil {
		t.Error(err)
		return
	}
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	_, err := loadTestCa(caId, dataDirectory, configData)
	if err == nil {
		t.Error("expected an error when the data directory is a file")
		return
	}
	if !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("expected an is-not-a-directory error, got %v", err)
	}
}

func TestInitialCrlExists(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)

	crlBody, _, err := ca.GetCrlPemAndModTime()
	if err != nil {
		t.Error(err)
		return
	}
	if len(crlBody) == 0 {
		t.Error("expected the CRL to exist right after loading the CA")
		return
	}
	pemBlock, rest := pem.Decode(crlBody)
	if len(rest) != 0 {
		t.Error("invalid reminder")
		return
	}
	if pemBlock == nil {
		t.Error("no pem block in CRL")
		return
	}
	parseCrl, err := x509.ParseRevocationList(pemBlock.Bytes)
	if err != nil {
		t.Error(err)
		return
	}
	if crlLen := len(parseCrl.RevokedCertificateEntries); crlLen != 0 {
		t.Errorf("expected an empty CRL, got %d revoked entries", crlLen)
	}
}

func TestGetCrlPemReportsMissingFile(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)

	// A missing CRL file must surface as an error, not as an empty body: the
	// handler answers No Content with it instead of a 200 that a client would
	// read as "nothing is revoked".
	if err := os.Remove(filepath.Join(dataDirectory, caId, "ca.crl.pem")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ca.GetCrlPemAndModTime(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected fs.ErrNotExist for a missing CRL file, got %v", err)
	}
}

func TestClockSkewBackdatesValidityTimes(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"
	const clockSkew = 5 * time.Minute

	beforeLoad := time.Now()
	configData := testCaConfig(rsaKeyConfig)
	configData.ClockSkew = clockSkew
	ca := mustLoadTestCa(t, caId, dataDirectory, configData)
	afterLoad := time.Now()

	assertBackdated := func(label string, value time.Time) {
		t.Helper()
		// x509 stores these times truncated to whole seconds, and the real
		// time.Now() at each write sits somewhere between beforeLoad and
		// afterLoad, so allow a small tolerance.
		const tolerance = 2 * time.Second
		if value.Before(beforeLoad.Add(-clockSkew - tolerance)) {
			t.Errorf("%s %s is backdated more than the %s skew", label, value.Format(time.RFC3339), clockSkew)
		}
		if value.After(afterLoad.Add(-clockSkew + tolerance)) {
			t.Errorf("%s %s is not backdated by the %s skew", label, value.Format(time.RFC3339), clockSkew)
		}
	}

	// The root certificate is backdated.
	issuerPem, err := ca.CertificatePem()
	if err != nil {
		t.Error(err)
		return
	}
	issuerPemBlock, _ := pem.Decode(issuerPem)
	if issuerPemBlock == nil {
		t.Error("no PEM block in the issuer certificate")
		return
	}
	issuerCertificate, err := x509.ParseCertificate(issuerPemBlock.Bytes)
	if err != nil {
		t.Error(err)
		return
	}
	assertBackdated("issuer not_before", issuerCertificate.NotBefore)

	// The CRL ThisUpdate is backdated.
	crlBody, _, err := ca.GetCrlPemAndModTime()
	if err != nil {
		t.Error(err)
		return
	}
	crlPemBlock, _ := pem.Decode(crlBody)
	if crlPemBlock == nil {
		t.Error("no PEM block in the CRL")
		return
	}
	parseCrl, err := x509.ParseRevocationList(crlPemBlock.Bytes)
	if err != nil {
		t.Error(err)
		return
	}
	assertBackdated("crl this_update", parseCrl.ThisUpdate)

	// An issued certificate is backdated too.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Error(err)
		return
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "name 1"},
	}, privKey)
	if err != nil {
		t.Error(err)
		return
	}
	csrFilename := filepath.Join(dataDirectory, caId, "data", "csr", "skew.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csr,
	}), os.FileMode(0o644)); err != nil {
		t.Error(err)
		return
	}
	signedPem, err := ca.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		soon(),
	)
	if err != nil {
		t.Error(err)
		return
	}
	signedPemBlock, _ := pem.Decode(signedPem)
	if signedPemBlock == nil {
		t.Error("no PEM block in the signed certificate")
		return
	}
	signedCertificate, err := x509.ParseCertificate(signedPemBlock.Bytes)
	if err != nil {
		t.Error(err)
		return
	}
	assertBackdated("issued not_before", signedCertificate.NotBefore)

	// Reloading with the same skew must not flag the root certificate as
	// changed: the validity window is identical.
	mustLoadTestCa(t, caId, dataDirectory, configData)
}

func TestMissingCaKeyWithExistingCertificateFails(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	mustLoadTestCa(t, caId, dataDirectory, configData)

	caKeyFilename := filepath.Join(dataDirectory, caId, "ca.key.pem")
	if err := os.Remove(caKeyFilename); err != nil {
		t.Error(err)
		return
	}

	if _, err := loadTestCa(caId, dataDirectory, configData); !errors.Is(err, caissuingprocess.ErrCaKeyMismatch) {
		t.Errorf("expected ErrCaKeyMismatch, got %v", err)
	}

	// The load is stopped before any key is generated, so the lost key is not
	// replaced by one the operator cannot use.
	if _, err := os.Stat(caKeyFilename); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected no private key to be created, got %v", err)
	}
}

func TestCaKeyMissingAndCertificateMissingBootstraps(t *testing.T) {

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	mustLoadTestCa(t, caId, dataDirectory, configData)

	// Only the certificate is gone: the key can still sign for it, so the CA
	// issues its certificate again instead of refusing to start.
	caCertificateFilename := filepath.Join(dataDirectory, caId, "data", "ca.crt.pem")
	if err := os.Remove(caCertificateFilename); err != nil {
		t.Error(err)
		return
	}

	mustLoadTestCa(t, caId, dataDirectory, configData)
	if _, err := os.Stat(caCertificateFilename); err != nil {
		t.Error(err)
	}
}

// revokeTestCa is a loaded CA that has already issued one leaf certificate,
// together with the paths and certificates a test needs to revoke something.
type revokeTestCa struct {
	oneCa          *caissuingprocess.OneCaType
	issuedCertsDir string
	leaf           *x509.Certificate
	caCertificate  *x509.Certificate
	asked          *policyLog
}

func newRevokeTestCa(t *testing.T) revokeTestCa {
	t.Helper()

	dataDirectory := t.TempDir()
	caId := "test_ca_1"

	configData := testCaConfig(rsaKeyConfig)
	configData.NameConstraints = types.NameConstraintsType{PermittedIPRanges: []string{"0.0.0.0/0"}, ExcludedIPRanges: []string{"0.0.0.0/0"}}
	policy, asked := recordingPolicy(t)
	configData.Policy = policy
	oneCa := mustLoadTestCa(t, caId, dataDirectory, configData)

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf.example.com"},
	}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	csrFilename := filepath.Join(t.TempDir(), "leaf.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDer,
	}), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}
	leafPemBytes, err := oneCa.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		soon(),
	)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pemhelper.FromPemToCertificate(leafPemBytes)
	if err != nil {
		t.Fatal(err)
	}

	caPemBytes, err := oneCa.CertificatePem()
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := pemhelper.FromPemToCertificate(caPemBytes)
	if err != nil {
		t.Fatal(err)
	}

	return revokeTestCa{
		oneCa:          oneCa,
		issuedCertsDir: filepath.Join(dataDirectory, caId, "data", "crt"),
		leaf:           leaf,
		caCertificate:  caCertificate,
		asked:          asked,
	}
}

func revokedSerialsInCrl(t *testing.T, oneCa *caissuingprocess.OneCaType) []*big.Int {
	t.Helper()
	crlBody, _, err := oneCa.GetCrlPemAndModTime()
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, _ := pem.Decode(crlBody)
	if pemBlock == nil {
		t.Fatal("no pem block in CRL")
	}
	parseCrl, err := x509.ParseRevocationList(pemBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	serials := []*big.Int{}
	for _, entry := range parseCrl.RevokedCertificateEntries {
		serials = append(serials, entry.SerialNumber)
	}
	return serials
}

// The serial in the request names the file to read, so it has to agree with the
// certificate in it. A copy of a certificate under a second name is still a
// certificate of this CA and would verify, so what must be refused is the copy
// putting its own name in the CRL while a policy is asked about that name.
func TestRevokeSerialOfACopyIsRefused(t *testing.T) {
	ca := newRevokeTestCa(t)

	aliasSerial := new(big.Int).Add(ca.leaf.SerialNumber, big.NewInt(1))
	leafPemBytes, err := pemhelper.ToPem(ca.leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(ca.issuedCertsDir, aliasSerial.String()+".crt.pem"),
		leafPemBytes,
		os.FileMode(0o644),
	); err != nil {
		t.Fatal(err)
	}

	err = ca.oneCa.RevokeSerial(
		context.Background(),
		nil,
		aliasSerial,
		caissuingprocess.ReasonUnspecified,
	)
	if !errors.Is(err, caissuingprocess.ErrRevokeSerialMismatch) {
		t.Errorf("expected ErrRevokeSerialMismatch, got %v", err)
	}
	if len(ca.asked.serials(caissuingprocess.ActionRevoke)) != 0 {
		t.Error("expected the policy not to be asked about a serial that does not match the certificate")
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected an empty CRL, got %v", serials)
	}
}

// x509.Verify accepts the self-signed root as a leaf, because the root is in the
// store it is verified against, so verification alone would let a CA publish a
// CRL revoking itself while still serving the certificate at /ca.pem.
func TestRevokeTheCaCertificateBySerialIsRefused(t *testing.T) {
	ca := newRevokeTestCa(t)

	// The policy is counted as well as the error checked: refusing the CA
	// certificate is meant to happen before a policy is asked about it, and
	// the CRL index would refuse the same serial later for its own reasons,
	// so the error alone would not say which check did the work.
	err := ca.oneCa.RevokeSerial(
		context.Background(),
		nil,
		ca.caCertificate.SerialNumber,
		caissuingprocess.ReasonUnspecified,
	)
	if !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Errorf("expected ErrCannotRevokeCaCertificate, got %v", err)
	}
	if asked := ca.asked.serials(caissuingprocess.ActionRevoke); len(asked) != 0 {
		t.Errorf("expected the policy not to be asked about the CA certificate, got %v", asked)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected an empty CRL, got %v", serials)
	}
}

func TestRevokeTheCaCertificateByCertificateIsRefused(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeCertificate(
		context.Background(),
		nil,
		ca.caCertificate,
		caissuingprocess.ReasonUnspecified,
	)
	if !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Errorf("expected ErrCannotRevokeCaCertificate, got %v", err)
	}
	if asked := ca.asked.serials(caissuingprocess.ActionRevoke); len(asked) != 0 {
		t.Errorf("expected the policy not to be asked about the CA certificate, got %v", asked)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected an empty CRL, got %v", serials)
	}
}

// A certificate of another CA is not one this CA issued, so it does not belong
// in this CA's CRL whichever way it is presented.
func TestRevokeACertificateOfAnotherCaIsRefusedByCertificate(t *testing.T) {
	ca := newRevokeTestCa(t)
	other := newRevokeTestCa(t)

	err := ca.oneCa.RevokeCertificate(context.Background(), nil, other.leaf, caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrCertificateNotIssuedByThisCa) {
		t.Errorf("expected ErrCertificateNotIssuedByThisCa, got %v", err)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected an empty CRL, got %v", serials)
	}
}

func TestRevokeACertificateOfAnotherCaIsRefusedBySerial(t *testing.T) {
	ca := newRevokeTestCa(t)
	other := newRevokeTestCa(t)

	// The serial of the other CA's leaf, filed in this CA's directory: the
	// file exists, so an unknown serial is not the refusal, and the
	// certificate in it is not one this CA issued.
	leafPemBytes, err := pemhelper.ToPem(other.leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(ca.issuedCertsDir, other.leaf.SerialNumber.String()+".crt.pem"),
		leafPemBytes,
		os.FileMode(0o644),
	); err != nil {
		t.Fatal(err)
	}

	err = ca.oneCa.RevokeSerial(context.Background(), nil, other.leaf.SerialNumber, caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrCertificateNotIssuedByThisCa) {
		t.Errorf("expected ErrCertificateNotIssuedByThisCa, got %v", err)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected an empty CRL, got %v", serials)
	}
}

func TestRevokeSerialUnknownSerial(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeSerial(context.Background(), nil, big.NewInt(4242), caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrUnknownSerial) {
		t.Errorf("expected ErrUnknownSerial, got %v", err)
	}
}

// Both paths end in the same place, and the serial that goes into the CRL is
// the one on the certificate, which is the one the policy was asked about.
func TestRevokeSerialRevokes(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeSerial(
		context.Background(),
		nil,
		ca.leaf.SerialNumber,
		caissuingprocess.ReasonUnspecified,
	)
	if err != nil {
		t.Error(err)
		return
	}
	if asked := ca.asked.serials(caissuingprocess.ActionRevoke); !slices.Equal(asked, []string{ca.leaf.SerialNumber.String()}) {
		t.Errorf("expected the policy to be asked about %s, got %v", ca.leaf.SerialNumber, asked)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].Cmp(ca.leaf.SerialNumber) != 0 {
		t.Errorf("expected the CRL to revoke %s, got %v", ca.leaf.SerialNumber, serials)
	}
}

func TestRevokeCertificateRevokes(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeCertificate(
		context.Background(),
		nil,
		ca.leaf,
		caissuingprocess.ReasonUnspecified,
	)
	if err != nil {
		t.Error(err)
		return
	}
	if asked := ca.asked.serials(caissuingprocess.ActionRevoke); !slices.Equal(asked, []string{ca.leaf.SerialNumber.String()}) {
		t.Errorf("expected the policy to be asked about %s, got %v", ca.leaf.SerialNumber, asked)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].Cmp(ca.leaf.SerialNumber) != 0 {
		t.Errorf("expected the CRL to revoke %s, got %v", ca.leaf.SerialNumber, serials)
	}
}

func TestRevokeCertificateNilCertificate(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeCertificate(context.Background(), nil, nil, caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrCertificateNotIssuedByThisCa) {
		t.Errorf("expected ErrCertificateNotIssuedByThisCa, got %v", err)
	}
}

func TestRevokeSerialNilSerial(t *testing.T) {
	ca := newRevokeTestCa(t)

	err := ca.oneCa.RevokeSerial(context.Background(), nil, nil, caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrUnknownSerial) {
		t.Errorf("expected ErrUnknownSerial, got %v", err)
	}
}

// revocationStaysMillis is a revocation_expires_at far enough ahead that a test
// about something else does not accidentally become a test about pruning.
const revocationStaysMillis = 4102444800000 // 2100-01-01T00:00:00Z

// The CRL index is a file in the data directory that entries are added to
// without going through either revoking path, so it is checked on the way into
// the CRL: a serial added by hand cannot be this CA's own.
func TestCrlIndexWithTheCaSerialIsRefused(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	if err := os.WriteFile(crlIndexFilename, []byte(
		"- serial_number: \""+ca.caCertificate.SerialNumber.String()+"\"\n"+
			"  revocation_time: 1714575000000\n"+
			"  revocation_expires_at: "+strconv.FormatInt(revocationStaysMillis, 10)+"\n",
	), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	err := ca.oneCa.UpdateCrl()
	if !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Errorf("expected ErrCannotRevokeCaCertificate, got %v", err)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected the published CRL to be left without the entry, got %v", serials)
	}
}

// A serial in the index that is not the CA's own is left alone: it names no
// certificate, so it cannot mislead anyone into distrusting one, and an
// operator keeping the index by hand is not the threat the CA certificate is.
func TestCrlIndexWithAnUnissuedSerialIsKept(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	unissued := new(big.Int).Add(ca.leaf.SerialNumber, big.NewInt(7))
	if err := os.WriteFile(crlIndexFilename, []byte(
		"- serial_number: \""+unissued.String()+"\"\n"+
			"  revocation_time: 1714575000000\n"+
			"  revocation_expires_at: "+strconv.FormatInt(revocationStaysMillis, 10)+"\n",
	), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	if err := ca.oneCa.UpdateCrl(); err != nil {
		t.Fatal(err)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].Cmp(unissued) != 0 {
		t.Errorf("expected the CRL to revoke %s, got %v", unissued, serials)
	}
}

// The index is written only once the CRL it describes has been issued, so a
// CRL that cannot be built leaves crl.yml exactly as it was. This is the shape
// writing the index first produced: an entry the CA refused was rewritten onto
// disk by the step that then refused it, so every later load read the refusal
// back and the CA could not start until the index was edited by hand.
func TestCrlIndexIsLeftAloneWhenTheCrlIsNotIssued(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	seeded := []byte(
		"- serial_number: \"" + ca.caCertificate.SerialNumber.String() + "\"\n" +
			"  revocation_time: 1714575000000\n" +
			"  revocation_expires_at: " + strconv.FormatInt(revocationStaysMillis, 10) + "\n",
	)
	if err := os.WriteFile(crlIndexFilename, seeded, os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	err := ca.oneCa.UpdateCrl()
	if !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Fatalf("expected ErrCannotRevokeCaCertificate, got %v", err)
	}

	after, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(seeded) {
		t.Errorf("the index must not be rewritten when no CRL was issued:\n before: %q\n after:  %q", seeded, after)
	}
}

// A revocation that cannot become a CRL must not reach the index either: the
// serial is appended in memory, an entry already in the index is rejected, and
// the file keeps only what it had. Writing the index first persisted the
// append before the rejection, so the index named a revocation the CA had
// never published.
func TestCrlIndexKeepsNoEntryForARevocationTheCrlRefused(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	seeded := []byte(
		"- serial_number: \"" + ca.caCertificate.SerialNumber.String() + "\"\n" +
			"  revocation_time: 1714575000000\n" +
			"  revocation_expires_at: " + strconv.FormatInt(revocationStaysMillis, 10) + "\n",
	)
	if err := os.WriteFile(crlIndexFilename, seeded, os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	err := ca.oneCa.RevokeSerial(context.Background(), nil, ca.leaf.SerialNumber, caissuingprocess.ReasonUnspecified)
	if !errors.Is(err, caissuingprocess.ErrCannotRevokeCaCertificate) {
		t.Fatalf("expected ErrCannotRevokeCaCertificate, got %v", err)
	}

	index, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(index), ca.leaf.SerialNumber.String()) {
		t.Errorf("the index must not name a revocation no CRL was issued for:\n%s", index)
	}
}

// The moved write is still there: on the path that succeeds, the index records
// the serial the CRL was just shown to revoke.
func TestCrlIndexRecordsARevocationThatWasIssued(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	if err := ca.oneCa.RevokeSerial(context.Background(), nil, ca.leaf.SerialNumber, caissuingprocess.ReasonUnspecified); err != nil {
		t.Fatal(err)
	}

	index, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), ca.leaf.SerialNumber.String()) {
		t.Errorf("the index should record the revoked serial %s:\n%s", ca.leaf.SerialNumber, index)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].Cmp(ca.leaf.SerialNumber) != 0 {
		t.Errorf("expected the CRL to revoke %s, got %v", ca.leaf.SerialNumber, serials)
	}
}

// crlIndexEntry mirrors the index schema so a test can read the file the CA
// wrote, comment prefix and all.
type crlIndexEntry struct {
	SerialNumber        *big.Int `yaml:"serial_number"`
	RevocationTime      int64    `yaml:"revocation_time"`
	RevocationExpiresAt int64    `yaml:"revocation_expires_at"`
}

func readCrlIndexEntries(t *testing.T, crlIndexFilename string) []crlIndexEntry {
	t.Helper()
	content, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	var entries []crlIndexEntry
	if err := yaml.Unmarshal(content, &entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

// A revocation records when it stops mattering, so the entry can leave the list
// on its own: the certificate's own notAfter, which issuance already caps at
// the CA's.
func TestRevocationRecordsTheCertificateExpiry(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	if err := ca.oneCa.RevokeSerial(context.Background(), nil, ca.leaf.SerialNumber, caissuingprocess.ReasonUnspecified); err != nil {
		t.Fatal(err)
	}

	entries := readCrlIndexEntries(t, crlIndexFilename)
	if len(entries) != 1 {
		t.Fatalf("expected one index entry, got %d", len(entries))
	}
	if wantExpiresAt := ca.leaf.NotAfter.UnixMilli(); entries[0].RevocationExpiresAt != wantExpiresAt {
		t.Errorf("revocation_expires_at = %d, want the certificate's notAfter %d", entries[0].RevocationExpiresAt, wantExpiresAt)
	}
}

// Once the certificate a revocation names can no longer be valid, the entry
// leaves the CRL: a verifier rejects the expired certificate on its own, so
// keeping it only makes the CRL grow. It stays in the index, the one record of
// the revocation, so the certificate still reads revoked, with its reason.
func TestAnExpiredRevocationLeavesTheCrlButNotTheIndex(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	// Past its expiry by more than clock_skew plus crl_ttl (12h here): RFC
	// 5280 §3.3 no longer asks for it to be listed.
	longExpired := time.Now().Add(-13 * time.Hour).UnixMilli()
	if err := os.WriteFile(crlIndexFilename, []byte(
		"- serial_number: \""+ca.leaf.SerialNumber.String()+"\"\n"+
			"  revocation_time: 1714575000000\n"+
			"  revocation_expires_at: "+strconv.FormatInt(longExpired, 10)+"\n"+
			"  reason: key_compromise\n",
	), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	if err := ca.oneCa.UpdateCrl(); err != nil {
		t.Fatal(err)
	}
	if serials := revokedSerialsInCrl(t, ca.oneCa); len(serials) != 0 {
		t.Errorf("expected the expired revocation to leave the CRL, got %v", serials)
	}
	if entries := readCrlIndexEntries(t, crlIndexFilename); len(entries) != 1 {
		t.Errorf("expected the expired revocation to stay in the index, got %v", entries)
	}
	record, err := ca.oneCa.ReadCertificateRecord(context.Background(), nil, ca.leaf.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if !record.Revoked || record.RevocationReason != "key_compromise" || !record.RevokedAt.Equal(time.UnixMilli(1714575000000)) {
		t.Errorf("record = revoked %v, reason %q, at %v", record.Revoked, record.RevocationReason, record.RevokedAt)
	}
}

// An entry an operator wrote has to say when it stops mattering: without it
// there is nothing to drop it from the CRL against, and guessing would either drop a live
// revocation or keep a dead one forever.
func TestCrlIndexRefusesAnEntryWithNoExpiry(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	if err := os.WriteFile(crlIndexFilename, []byte(
		"- serial_number: \"999123\"\n"+
			"  revocation_time: 1714575000000\n",
	), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	err := ca.oneCa.UpdateCrl()
	if !errors.Is(err, caissuingprocess.ErrInvalidCrlIndex) {
		t.Fatalf("expected ErrInvalidCrlIndex, got %v", err)
	}
	if !strings.Contains(err.Error(), "revocation_expires_at") {
		t.Errorf("expected the report to name revocation_expires_at, got %v", err)
	}
}

// An entry appended under the empty index is not a second entry: yaml sees only
// the first document, so reading it as one would discard the appended line,
// rewrite the index without it, and publish a CRL with no revocation and no
// error. It is refused by name, and the file is left as it was.
func TestCrlIndexRefusesAnEntryAppendedUnderTheEmptyIndex(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	seeded := []byte(
		"[]\n" +
			"- serial_number: \"999123\"\n" +
			"  revocation_time: 1714575000000\n" +
			"  revocation_expires_at: " + strconv.FormatInt(revocationStaysMillis, 10) + "\n",
	)
	if err := os.WriteFile(crlIndexFilename, seeded, os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	err := ca.oneCa.UpdateCrl()
	if !errors.Is(err, caissuingprocess.ErrInvalidCrlIndex) {
		t.Fatalf("expected ErrInvalidCrlIndex, got %v", err)
	}
	after, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(seeded) {
		t.Errorf("a refused index must be left as it was:\n before: %q\n after:  %q", seeded, after)
	}
}

// A second YAML document is not an index either: yaml.Unmarshal read the first
// and left the rest, which is the same silent loss in another shape.
func TestCrlIndexRefusesASecondDocument(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlIndexFilename := filepath.Join(filepath.Dir(ca.issuedCertsDir), "crl.yml")

	if err := os.WriteFile(crlIndexFilename, []byte(
		"[]\n---\n- serial_number: \"999123\"\n"+
			"  revocation_time: 1714575000000\n"+
			"  revocation_expires_at: "+strconv.FormatInt(revocationStaysMillis, 10)+"\n",
	), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	if err := ca.oneCa.UpdateCrl(); !errors.Is(err, caissuingprocess.ErrInvalidCrlIndex) {
		t.Fatalf("expected ErrInvalidCrlIndex, got %v", err)
	}
}

// capturingLogger is a logger that keeps its output, so a test can assert what
// the CA reported about a spool entry it skipped.
func capturingLogger() (*slog.Logger, *bytes.Buffer) {
	var logOutput bytes.Buffer
	logger := slog.New(types.NewLogHandler(
		slog.NewTextHandler(&logOutput, &slog.HandlerOptions{Level: slog.LevelDebug}),
	))
	return logger, &logOutput
}

// A ca.crl.pem no parser can read is replaced, not read: the next CRL takes its
// number from the clock and the revocations the index holds come back in the
// file. Reading the old CRL to number the new one is what made a corrupt file
// refuse every load, of the very artifact this call rewrites.
func TestCorruptCrlIsReplacedInsteadOfRead(t *testing.T) {
	ca := newRevokeTestCa(t)
	crlFilename := filepath.Join(filepath.Dir(filepath.Dir(ca.issuedCertsDir)), "ca.crl.pem")

	if err := ca.oneCa.RevokeSerial(context.Background(), nil, ca.leaf.SerialNumber, caissuingprocess.ReasonUnspecified); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFilename, []byte("{{{ this is not a crl\n"), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	if err := ca.oneCa.UpdateCrl(); err != nil {
		t.Fatalf("a corrupt CRL must be replaced, not read: %v", err)
	}
	serials := revokedSerialsInCrl(t, ca.oneCa)
	if len(serials) != 1 || serials[0].Cmp(ca.leaf.SerialNumber) != 0 {
		t.Errorf("expected the replacement CRL to revoke %s, got %v", ca.leaf.SerialNumber, serials)
	}
}

func loadCaWithLogger(t *testing.T, logger *slog.Logger) (*caissuingprocess.OneCaType, string) {
	t.Helper()
	dataDirectory := t.TempDir()
	oneCa, err := caissuingprocess.LoadOneCa(context.Background(), logger, "test_ca_1", dataDirectory, testCaConfig(rsaKeyConfig), nil)
	if err != nil {
		t.Fatal(err)
	}
	return oneCa, dataDirectory
}

// A spool entry larger than any CSR is skipped before it is read: the spool is
// a drop box, and one enormous file in it must not decide how much memory a
// run uses. The HTTP path caps a sign request at the same size.
func TestCsrSpoolSkipsAnEntryLargerThanACsr(t *testing.T) {
	logger, logOutput := capturingLogger()
	oneCa, dataDirectory := loadCaWithLogger(t, logger)

	bigFilename := filepath.Join(dataDirectory, "test_ca_1", "data", "csr", "big.csr.pem")
	if err := os.WriteFile(bigFilename, make([]byte, 32*1024+1), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	if err := oneCa.IssueAllCsrInQueue(context.Background(), nil); err != nil {
		t.Fatalf("an oversized entry must be skipped, not fail the queue: %v", err)
	}
	if !strings.Contains(logOutput.String(), "larger than a CSR can be") {
		t.Errorf("expected the oversized entry to be reported, got:\n%s", logOutput.String())
	}
	if _, err := os.Stat(bigFilename); err != nil {
		t.Errorf("a skipped entry must be left where it is: %v", err)
	}
}

func loadSigningTestCa(t *testing.T) (*caissuingprocess.OneCaType, string, string, *policyLog) {
	t.Helper()
	dataDirectory := t.TempDir()
	caId := "test_ca_1"
	configData := testCaConfig(rsaKeyConfig)
	configData.NameConstraints = types.NameConstraintsType{PermittedIPRanges: []string{"0.0.0.0/0"}}
	policy, asked := recordingPolicy(t)
	configData.Policy = policy
	oneCa := mustLoadTestCa(t, caId, dataDirectory, configData)
	return oneCa, dataDirectory, caId, asked
}

func TestMalformedBasicConstraintsRefusedBeforeThePolicy(t *testing.T) {
	oneCa, dataDirectory, caId, asked := loadSigningTestCa(t)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "sub-ca.example.com"},
		ExtraExtensions: []pkix.Extension{
			// CA:TRUE plus trailing byte: provisional parse must fail closed.
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff, 0x00}},
		},
	}, privKey)
	if err != nil {
		t.Fatal(err)
	}
	csrFilename := filepath.Join(dataDirectory, caId, "data", "csr", "malformed-bc.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDer,
	}), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	_, err = oneCa.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		soon(),
	)
	if !errors.Is(err, caissuingprocess.ErrInvalidCsr) {
		t.Fatalf("expected ErrInvalidCsr, got %v", err)
	}
	if calls := len(asked.decisions(caissuingprocess.ActionSign)); calls != 0 {
		t.Fatalf("the policy must not be asked about malformed basicConstraints, got %d calls", calls)
	}
	crtDir := filepath.Join(dataDirectory, caId, "data", "crt")
	entries, err := os.ReadDir(crtDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("malformed BC must not write a leaf certificate, crt dir: %v", entries)
	}
}

func TestLeafKeyCertSignRefused(t *testing.T) {
	oneCa, dataDirectory, caId, _ := loadSigningTestCa(t)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "www.example.com"},
		DNSNames: []string{"www.example.com"},
		ExtraExtensions: []pkix.Extension{
			// keyCertSign | cRLSign (same encoding as the CA-true fixtures).
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x01, 0x06}},
		},
	}, privKey)
	if err != nil {
		t.Fatal(err)
	}
	csrFilename := filepath.Join(dataDirectory, caId, "data", "csr", "leaf-certsign.csr.pem")
	if err := os.WriteFile(csrFilename, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDer,
	}), os.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}

	_, err = oneCa.SignCsrFile(
		context.Background(),
		nil,
		csrFilename,
		soon(),
	)
	if !errors.Is(err, caissuingprocess.ErrInvalidCsr) {
		t.Fatalf("leaf with keyCertSign must be ErrInvalidCsr, got %v", err)
	}
}
