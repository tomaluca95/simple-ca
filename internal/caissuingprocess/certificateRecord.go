package caissuingprocess

import (
	"context"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"
)

// CertificateRecord is what this CA knows about one certificate it issued.
type CertificateRecord struct {
	Certificate *x509.Certificate
	Metadata    Metadata
	// Revoked is true once the certificate is revoked, expired or not.
	Revoked          bool
	RevokedAt        time.Time
	RevocationReason string
}

// ReadCertificateRecord returns the certificate this CA issued under serial,
// its metadata and its revocation status, once the policy allows it. An
// unknown serial is ErrUnknownSerial, answered before the policy is asked,
// as a revocation by serial is.
func (oneCa *OneCaType) ReadCertificateRecord(ctx context.Context, input map[string]any, serial *big.Int) (*CertificateRecord, error) {
	issuedCertificate, err := oneCa.readIssuedCertificate(serial)
	if err != nil {
		return nil, err
	}
	metadata, err := readMetadataFile(oneCa.issuedCertificatesDir, serial.String())
	if err != nil {
		return nil, err
	}
	if err := oneCa.askRead(ctx, input, issuedCertificate, metadata); err != nil {
		return nil, err
	}
	record := &CertificateRecord{Certificate: issuedCertificate, Metadata: metadata}
	entry, err := oneCa.revocationEntry(serial)
	if err != nil || entry == nil {
		return record, err
	}
	reason, err := ParseRevocationReason(entry.Reason)
	if err != nil {
		return nil, fmt.Errorf("%w: serial %s: %w", ErrInvalidCrlIndex, serial, err)
	}
	record.Revoked, record.RevokedAt, record.RevocationReason = true, time.UnixMilli(entry.RevocationTime).UTC(), reason.String()
	return record, nil
}
