package x509view

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func mustDER(t *testing.T, value any, params string) []byte {
	t.Helper()
	der, err := asn1.MarshalWithParams(value, params)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestCSRViewShowsEverything builds a CSR with every kind of content a
// policy must see and checks each one reaches the view, named and decoded.
func TestCSRViewShowsEverything(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	upn := struct {
		TypeID asn1.ObjectIdentifier
		Value  string `asn1:"explicit,tag:0,utf8"`
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, "user@example.com"}
	san := []asn1.RawValue{
		{FullBytes: mustDER(t, upn, "tag:0")},
		{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("a@example.com")},
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("www.example.com")},
		{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("https://example.com/")},
		{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: net.ParseIP("192.0.2.1").To4()},
		{FullBytes: mustDER(t, asn1.ObjectIdentifier{1, 2, 3, 4}, "tag:8")},
	}
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "www.example.com", Organization: []string{"Example"},
			ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3, 99}, Value: "odd"}}},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: mustDER(t, san, "")},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: mustDER(t, struct{ CA bool }{true}, "")},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: mustDER(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}}, "")},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}, Value: mustDER(t, []int{5}, "")},
			{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Value: []byte{0x05, 0x00}},
		},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	document, _ := json.Marshal(FromCSR(csr))
	for _, want := range []string{
		`"oid":"2.5.4.3","name":"commonName","value":"www.example.com"`,
		`"oid":"1.2.3.99","name":"","value":"odd"`,
		`"algorithm":{"oid":"1.2.840.10045.2.1","name":"ecPublicKey"},"bits":256,"curve":{"oid":"1.2.840.10045.3.1.7","name":"secp256r1"}`,
		`"signature_algorithm":{"oid":"1.2.840.10045.4.3.2","name":"ecdsa-with-SHA256"}`,
		`{"type":"otherName","value":"user@example.com","oid":{"oid":"1.3.6.1.4.1.311.20.2.3","name":"szOID_NT_PRINCIPAL_NAME"}}`,
		`{"type":"rfc822Name","value":"a@example.com"}`,
		`{"type":"dNSName","value":"www.example.com"}`,
		`{"type":"uniformResourceIdentifier","value":"https://example.com/"}`,
		`{"type":"iPAddress","value":"192.0.2.1"}`,
		`{"type":"registeredID","value":"1.2.3.4","oid":{"oid":"1.2.3.4","name":""}}`,
		`"name":"basicConstraints","critical":true,"raw":"MAMBAf8=","value":{"ca":true,"path_len":null}`,
		`"value":[{"oid":"1.3.6.1.5.5.7.3.1","name":"serverAuth"}]`,
		`"name":"tlsfeature","critical":false,"raw":"MAMCAQU=","value":[{"value":5,"name":"status_request"}]`,
		`{"oid":"1.2.3.4.5","name":"","critical":false,"raw":"BQA="}`,
		`"attributes":[{"oid":"1.2.840.113549.1.9.14","name":"extensionRequest"`,
		`"spki_sha256":"`,
		`"pem":"-----BEGIN CERTIFICATE REQUEST-----`,
	} {
		if !strings.Contains(string(document), want) {
			t.Errorf("view lacks %s\n%s", want, document)
		}
	}
}

func TestMalformedKnownExtensionIsFlagged(t *testing.T) {
	views := extensions([]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Value: []byte{0x01}}})
	if !views[0].Malformed || views[0].Value != nil || views[0].Name != "keyUsage" {
		t.Fatalf("got %+v", views[0])
	}
}

func TestCertificateView(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	uri, _ := url.Parse("spiffe://example.com/x")
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(3600, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, URIs: []*url.URL{uri},
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		OCSPServer: []string{"http://ocsp.example.com"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	certificate, _ := x509.ParseCertificate(der)
	document, _ := json.Marshal(FromCertificate(certificate))
	for _, want := range []string{
		`"serial":"42"`, `"issuer":{"dn":"CN=x"`, `"value":["digitalSignature","keyCertSign"]`,
		`"value":{"ca":true,"path_len":1}`, `{"type":"uniformResourceIdentifier","value":"spiffe://example.com/x"}`,
		`"method":{"oid":"1.3.6.1.5.5.7.48.1","name":"ocsp"}`, `"name":"secp384r1"`, `"bits":384`,
	} {
		if !strings.Contains(string(document), want) {
			t.Errorf("view lacks %s\n%s", want, document)
		}
	}
}
