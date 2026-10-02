package caissuingprocess

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"log/slog"
	"testing"
	"time"
)

// subjectWithUnnamedAttribute is a subject with an attribute pkix.Name has no
// field for (emailAddress), which only survives issuance if the CA copies the
// encoded subject instead of rebuilding it from the named fields.
func subjectWithUnnamedAttribute() pkix.Name {
	return pkix.Name{
		CommonName: "www.example.com",
		ExtraNames: []pkix.AttributeTypeAndValue{{
			Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1},
			Value: "root@example.com",
		}},
	}
}

func TestSignOneCsrKeepsEverySubjectAttribute(t *testing.T) {
	issuer, issuerKey := testCa(t)
	requesterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := &x509.CertificateRequest{Subject: subjectWithUnnamedAttribute(), DNSNames: []string{"www.example.com"}}
	requestDer, err := x509.CreateCertificateRequest(rand.Reader, request, requesterKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedRequest, err := x509.ParseCertificateRequest(requestDer)
	if err != nil {
		t.Fatal(err)
	}

	shownToThePolicy := [][]byte{}
	recordSubject := func(csr *x509.CertificateRequest, _ string, _ time.Time) (signDecision, error) {
		shownToThePolicy = append(shownToThePolicy, csr.RawSubject)
		return signDecision{}, nil
	}
	notAfter := time.Now().Add(time.Hour)
	requestPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: requestDer})
	issued, _, err := signOneCsr(context.Background(), slog.Default(), testSigningCa(issuer, issuerKey), requestPem, notAfter, recordSubject)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(issued.RawSubject, parsedRequest.RawSubject) {
		t.Errorf("issued subject %q, the CSR asks for %q", issued.Subject, parsedRequest.Subject)
	}
	if len(shownToThePolicy) != 1 || !bytes.Equal(shownToThePolicy[0], parsedRequest.RawSubject) {
		t.Fatalf("the policy was not shown the CSR's subject once: %d questions", len(shownToThePolicy))
	}
}
