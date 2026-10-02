package caissuingprocess_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/types"
)

var errSimulatedCrash = errors.New("simulated crash")

// crashGenericAt loads the hierarchy in dataDirectory and stops the generic
// intermediate's bootstrap right after step, as a crash would.
func crashGenericAt(t *testing.T, dataDirectory string, step string) {
	t.Helper()
	restore := caissuingprocess.SetBootstrapCrashHook(func(caId string, reached string) error {
		if caId == "generic" && reached == step {
			return errSimulatedCrash
		}
		return nil
	})
	defer restore()
	_, err := openCas(t, hierarchyConfig(dataDirectory))
	if !errors.Is(err, errSimulatedCrash) {
		t.Fatalf("crash after %s: the load must stop there, got %v", step, err)
	}
}

// rootIssuedForGeneric returns the certificates the root holds in crt/ for the
// generic intermediate's key or subject, ignoring the constrained one.
func rootIssuedForGeneric(t *testing.T, dataDirectory string) []*x509.Certificate {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dataDirectory, "root", "data", "crt", "*.crt.pem"))
	if err != nil {
		t.Fatal(err)
	}
	issued := []*x509.Certificate{}
	for _, match := range matches {
		content, err := os.ReadFile(match)
		if err != nil {
			t.Fatal(err)
		}
		certificate := certificatesFromPem(t, content)[0]
		if certificate.Subject.CommonName != "Test Constrained Intermediate" {
			issued = append(issued, certificate)
		}
	}
	return issued
}

func rootCrlEntries(t *testing.T, root *caissuingprocess.OneCaType) []x509.RevocationListEntry {
	t.Helper()
	crlPem, _, err := root.GetCrlPemAndModTime()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(crlPem)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crl.RevokedCertificateEntries
}

func pendingGenericFilename(dataDirectory string) string {
	return filepath.Join(dataDirectory, "root", "data", "pending-ca", "generic.crt.pem")
}

func TestBootstrapCrashAtEachStepIsSettledOnTheNextStart(t *testing.T) {
	for _, step := range caissuingprocess.BootstrapSteps {
		t.Run(step, func(t *testing.T) {
			dataDirectory := t.TempDir()
			crashGenericAt(t, dataDirectory, step)
			issuedBeforeRestart := rootIssuedForGeneric(t, dataDirectory)
			pendingBeforeRestart, err := os.ReadFile(pendingGenericFilename(dataDirectory))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}

			all := loadHierarchy(t, dataDirectory)
			generic := certificatesFromPem(t, mustPem(t, all["generic"].CertificatePem))[0]

			issued := rootIssuedForGeneric(t, dataDirectory)
			if len(issued) != 1 || !issued[0].Equal(generic) {
				t.Fatalf("the root must hold exactly the certificate the intermediate serves, got %d certificates", len(issued))
			}
			if len(issuedBeforeRestart) == 1 && !issuedBeforeRestart[0].Equal(generic) {
				t.Error("the certificate issued before the crash must be the one adopted")
			}
			if len(pendingBeforeRestart) > 0 && !certificatesFromPem(t, pendingBeforeRestart)[0].Equal(generic) {
				t.Error("the pending certificate must be the one adopted")
			}
			if step != "key-written" && len(pendingBeforeRestart) == 0 && len(issuedBeforeRestart) == 0 {
				t.Error("the crash must leave the issuance on disk for this step to test anything")
			}
			if entries := rootCrlEntries(t, all["root"]); len(entries) != 0 {
				t.Errorf("nothing needs revoking after an adoption, the root CRL lists %d entries", len(entries))
			}
			if _, err := os.Stat(pendingGenericFilename(dataDirectory)); !os.IsNotExist(err) {
				t.Errorf("the pending record must be gone once the certificate is published: %v", err)
			}

			again := mustPem(t, loadHierarchy(t, dataDirectory)["generic"].CertificatePem)
			if !bytes.Equal(again, mustPem(t, all["generic"].CertificatePem)) {
				t.Error("a further start must keep the adopted certificate")
			}
		})
	}
}

func TestBootstrapOrphanThatCannotBeAdoptedIsRevokedAsSuperseded(t *testing.T) {
	for name, tamper := range map[string]func(t *testing.T, dataDirectory string, config *types.ConfigFileType){
		"key lost": func(t *testing.T, dataDirectory string, _ *types.ConfigFileType) {
			if err := os.Remove(filepath.Join(dataDirectory, "generic", "ca.key.pem")); err != nil {
				t.Fatal(err)
			}
		},
		"configuration changed": func(_ *testing.T, _ string, config *types.ConfigFileType) {
			generic := config.CertificateAuthorities["generic"]
			generic.Subject.Organization = []string{"Changed After The Crash"}
			config.CertificateAuthorities["generic"] = generic
		},
	} {
		t.Run(name, func(t *testing.T) {
			dataDirectory := t.TempDir()
			crashGenericAt(t, dataDirectory, "issuance-recorded")
			orphanPem, err := os.ReadFile(pendingGenericFilename(dataDirectory))
			if err != nil {
				t.Fatal(err)
			}
			orphan := certificatesFromPem(t, orphanPem)[0]

			config := hierarchyConfig(dataDirectory)
			tamper(t, dataDirectory, &config)
			all, err := openCas(t, config)
			if err != nil {
				t.Fatal(err)
			}
			generic := certificatesFromPem(t, mustPem(t, all["generic"].CertificatePem))[0]
			if generic.Equal(orphan) {
				t.Fatal("a certificate that cannot be adopted must not be served")
			}
			entries := rootCrlEntries(t, all["root"])
			if len(entries) != 1 || entries[0].SerialNumber.Cmp(orphan.SerialNumber) != 0 || entries[0].ReasonCode != int(caissuingprocess.ReasonSuperseded) {
				t.Fatalf("the root CRL must list the orphan as superseded, got %+v", entries)
			}
			if issued := rootIssuedForGeneric(t, dataDirectory); len(issued) != 2 {
				t.Errorf("the root must hold the orphan and its replacement, got %d", len(issued))
			}
			if _, err := os.Stat(pendingGenericFilename(dataDirectory)); !os.IsNotExist(err) {
				t.Errorf("the pending record must be gone: %v", err)
			}
			if _, err := all["generic"].SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil); err != nil {
				t.Errorf("the replacement must sign: %v", err)
			}
		})
	}
}
