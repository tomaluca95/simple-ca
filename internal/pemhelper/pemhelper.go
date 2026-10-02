// Package pemhelper converts between PEM and the key, certificate and CSR types the CA handles.
package pemhelper

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

var (
	ErrPemEmpty            = errors.New("no pem block")
	ErrPemInvalidReminder  = errors.New("invalid rest length")
	ErrPemInvalidTypeFound = errors.New("invalid pem type found")
	ErrPemInvalidObject    = errors.New("invalid object type")
)

// decode parses the one PEM block of rawPemData, which must be of pemType and alone.
func decode[T any](rawPemData []byte, pemType string, parse func([]byte) (T, error)) (T, error) {
	var zero T
	block, rest := pem.Decode(rawPemData)
	if len(rest) != 0 {
		return zero, fmt.Errorf("%w: %d", ErrPemInvalidReminder, len(rest))
	}
	if block == nil {
		return zero, ErrPemEmpty
	}
	if block.Type != pemType {
		return zero, fmt.Errorf("%w: %s expected %s", ErrPemInvalidTypeFound, block.Type, pemType)
	}
	return parse(block.Bytes)
}

// FromPemToPrivateKey reads a PKCS#8 "PRIVATE KEY", the one format the CA stores keys in.
func FromPemToPrivateKey(rawPemData []byte) (any, error) {
	return decode(rawPemData, "PRIVATE KEY", x509.ParsePKCS8PrivateKey)
}

func FromPemToCertificate(rawPemData []byte) (*x509.Certificate, error) {
	return decode(rawPemData, "CERTIFICATE", x509.ParseCertificate)
}

func FromPemToCertificateRequest(rawPemData []byte) (*x509.CertificateRequest, error) {
	return decode(rawPemData, "CERTIFICATE REQUEST", x509.ParseCertificateRequest)
}

// ToPem encodes an RSA or ECDSA private key, as PKCS#8, or a certificate.
func ToPem(object any) ([]byte, error) {
	switch typed := object.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(typed)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	case *x509.Certificate:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: typed.Raw}), nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrPemInvalidObject, object)
	}
}
