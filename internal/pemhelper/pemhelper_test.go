package pemhelper_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
)

func TestDecoders(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test"}}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(pemType string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	}
	asAny := func(object any, err error) error { return err }
	decoders := []struct {
		pemType string
		valid   []byte
		decode  func([]byte) error
	}{
		{"PRIVATE KEY", toPem(t, ecKey), func(b []byte) error { return asAny(pemhelper.FromPemToPrivateKey(b)) }},
		{"CERTIFICATE", encode("CERTIFICATE", certificateDER), func(b []byte) error { return asAny(pemhelper.FromPemToCertificate(b)) }},
		{"CERTIFICATE REQUEST", encode("CERTIFICATE REQUEST", csrDER), func(b []byte) error { return asAny(pemhelper.FromPemToCertificateRequest(b)) }},
	}
	for _, decoder := range decoders {
		for _, c := range []struct {
			name  string
			input []byte
			want  error
		}{
			{"valid", decoder.valid, nil},
			{"empty", nil, pemhelper.ErrPemEmpty},
			{"trailing data", append(append([]byte{}, decoder.valid...), "\n---"...), pemhelper.ErrPemInvalidReminder},
			{"wrong type", encode("INVALID BLOCK", nil), pemhelper.ErrPemInvalidTypeFound},
		} {
			if err := decoder.decode(c.input); !errors.Is(err, c.want) {
				t.Errorf("%s %s: err %v, want %v", decoder.pemType, c.name, err, c.want)
			}
		}
		if err := decoder.decode(encode(decoder.pemType, []byte{0x30, 0x03, 0x02, 0x01, 0x01})); err == nil {
			t.Errorf("%s with a garbage body decoded", decoder.pemType)
		}
	}
}

func TestToPem(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []interface{ Equal(crypto.PrivateKey) bool }{rsaKey, ecKey} {
		decoded, err := pemhelper.FromPemToPrivateKey(toPem(t, key))
		if err != nil || !key.Equal(decoded) {
			t.Fatalf("%T round trip: %v", key, err)
		}
	}
	// The legacy PKCS#1 and SEC1 blocks are not keys this CA reads.
	if _, err := pemhelper.FromPemToPrivateKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})); !errors.Is(err, pemhelper.ErrPemInvalidTypeFound) {
		t.Fatalf("PKCS#1 key: err %v, want ErrPemInvalidTypeFound", err)
	}
	certificate := &x509.Certificate{Raw: []byte{1, 2, 3}}
	if got := string(toPem(t, certificate)); !strings.HasPrefix(got, "-----BEGIN CERTIFICATE-----\nAQID\n") {
		t.Fatalf("certificate PEM %q", got)
	}
	for _, object := range []any{nil, "text", rsa.PrivateKey{}, x509.Certificate{}} {
		if _, err := pemhelper.ToPem(object); !errors.Is(err, pemhelper.ErrPemInvalidObject) {
			t.Errorf("ToPem(%T): err %v, want ErrPemInvalidObject", object, err)
		}
	}
}

func toPem(t *testing.T, object any) []byte {
	t.Helper()
	data, err := pemhelper.ToPem(object)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
