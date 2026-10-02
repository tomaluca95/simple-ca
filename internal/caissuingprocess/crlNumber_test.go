package caissuingprocess

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCrl(t *testing.T, filename string, number *big.Int, issuer *x509.Certificate, key crypto.Signer) {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     number,
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNextCrlNumberIsTheClockWhenThePreviousIsBehindIt(t *testing.T) {
	caCertificate, caKey := testCa(t)
	filename := filepath.Join(t.TempDir(), "ca.crl.pem")
	now := time.Now()
	writeTestCrl(t, filename, big.NewInt(now.UnixMilli()-1000), caCertificate, caKey)

	if got := nextCrlNumber(filename, now, caCertificate); got.Int64() != now.UnixMilli() {
		t.Fatalf("next CRL number = %s, want the clock %d", got, now.UnixMilli())
	}
}

func TestNextCrlNumberRisesWhenTheClockStepsBack(t *testing.T) {
	caCertificate, caKey := testCa(t)
	filename := filepath.Join(t.TempDir(), "ca.crl.pem")
	now := time.Now()
	previous := big.NewInt(now.Add(time.Hour).UnixMilli())
	writeTestCrl(t, filename, previous, caCertificate, caKey)

	got := nextCrlNumber(filename, now, caCertificate)
	if want := new(big.Int).Add(previous, big.NewInt(1)); got.Cmp(want) != 0 {
		t.Fatalf("next CRL number = %s, want %s", got, want)
	}
}

func TestNextCrlNumberIgnoresACrlThisCaDidNotSign(t *testing.T) {
	caCertificate, _ := testCa(t)
	otherCertificate, otherKey := testCa(t)
	filename := filepath.Join(t.TempDir(), "ca.crl.pem")
	now := time.Now()
	writeTestCrl(t, filename, big.NewInt(now.Add(time.Hour).UnixMilli()), otherCertificate, otherKey)

	if got := nextCrlNumber(filename, now, caCertificate); got.Int64() != now.UnixMilli() {
		t.Fatalf("next CRL number = %s, want the clock %d", got, now.UnixMilli())
	}
}

func TestNextCrlNumberIgnoresAnUnreadableCrl(t *testing.T) {
	caCertificate, _ := testCa(t)
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a CRL"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, filename := range []string{garbage, filepath.Join(dir, "missing.pem")} {
		if got := nextCrlNumber(filename, now, caCertificate); got.Int64() != now.UnixMilli() {
			t.Fatalf("%s: next CRL number = %s, want the clock %d", filename, got, now.UnixMilli())
		}
	}
}

func TestNextCrlNumberStaysWithinTwentyOctets(t *testing.T) {
	caCertificate, caKey := testCa(t)
	filename := filepath.Join(t.TempDir(), "ca.crl.pem")
	largest := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), maxCrlNumberBits), big.NewInt(1))
	writeTestCrl(t, filename, largest, caCertificate, caKey)

	now := time.Now()
	if got := nextCrlNumber(filename, now, caCertificate); got.BitLen() > maxCrlNumberBits {
		t.Fatalf("next CRL number has %d bits", got.BitLen())
	}
}
