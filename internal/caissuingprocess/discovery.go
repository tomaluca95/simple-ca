package caissuingprocess

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// CertificateAuthorityInfo is the public description of one loaded CA, as
// served by the HTTP discovery endpoint.
type CertificateAuthorityInfo struct {
	ID         string
	Parent     string
	CommonName string
	KeyType    string
	NotBefore  time.Time
	NotAfter   time.Time
	Active     bool
}

// Info describes this CA from its loaded certificate and its parents'
// revocation indexes. Active means the certificate is within its validity and
// neither this CA nor any ancestor has been revoked by its parent.
func (oneCa *OneCaType) Info(now time.Time) (CertificateAuthorityInfo, error) {
	if oneCa.caCertificate == nil {
		return CertificateAuthorityInfo{}, errors.New("CA certificate is not loaded")
	}
	revoked, err := oneCa.revokedByAncestor()
	if err != nil {
		return CertificateAuthorityInfo{}, fmt.Errorf("reading the revocation index: %w", err)
	}
	keyType, err := caKeyType(oneCa.caCertificate)
	if err != nil {
		return CertificateAuthorityInfo{}, err
	}
	parentID := ""
	if oneCa.parent != nil {
		parentID = oneCa.parent.caId
	}
	active := revoked == nil &&
		!now.Before(oneCa.caCertificate.NotBefore) &&
		now.Before(oneCa.caCertificate.NotAfter)
	return CertificateAuthorityInfo{
		ID:         oneCa.caId,
		Parent:     parentID,
		CommonName: oneCa.caCertificate.Subject.CommonName,
		KeyType:    keyType,
		NotBefore:  oneCa.caCertificate.NotBefore,
		NotAfter:   oneCa.caCertificate.NotAfter,
		Active:     active,
	}, nil
}

func caKeyType(certificate *x509.Certificate) (string, error) {
	switch certificate.PublicKeyAlgorithm {
	case x509.RSA:
		return "rsa", nil
	case x509.ECDSA:
		return "ecdsa", nil
	default:
		return "", fmt.Errorf("unsupported CA public key algorithm %v", certificate.PublicKeyAlgorithm)
	}
}

// revokedByAncestor returns the CA whose certificate is revoked by its parent
// (this CA or one of its ancestors), or nil when none is.
func (oneCa *OneCaType) revokedByAncestor() (*OneCaType, error) {
	for current := oneCa; current.parent != nil; current = current.parent {
		entry, err := current.parent.revocationEntry(current.caCertificate.SerialNumber)
		if err != nil {
			return nil, err
		}
		if entry != nil {
			return current, nil
		}
	}
	return nil, nil
}
