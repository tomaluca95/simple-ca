package webserver

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/tomaluca95/simple-ca/internal/types"
)

// TlsConfig builds the server side of http_server.tls: the server certificate
// and key, and, when client_auth is request or require, the CAs a client
// certificate must chain to. The files are read once, at startup.
func TlsConfig(tlsSettings types.HttpServerTlsType) (*tls.Config, error) {
	serverCertificate, err := tls.LoadX509KeyPair(tlsSettings.CertificateFile, tlsSettings.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("http_server.tls: loading %s and %s: %w", tlsSettings.CertificateFile, tlsSettings.PrivateKeyFile, err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.NoClientCert,
	}

	clientAuth := tlsSettings.ClientAuth
	if clientAuth == types.ClientAuthNone {
		return tlsConfig, nil
	}
	clientCaPem, err := os.ReadFile(tlsSettings.ClientCaFile)
	if err != nil {
		return nil, fmt.Errorf("http_server.tls.client_ca_file: %w", err)
	}
	clientCas := x509.NewCertPool()
	if !clientCas.AppendCertsFromPEM(clientCaPem) {
		return nil, fmt.Errorf("http_server.tls.client_ca_file %s holds no PEM certificate", tlsSettings.ClientCaFile)
	}
	tlsConfig.ClientCAs = clientCas
	switch clientAuth {
	case types.ClientAuthRequest:
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	case types.ClientAuthRequire:
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	default:
		return nil, fmt.Errorf("%w: http_server.tls.client_auth %q", types.ErrInvalidConfig, clientAuth)
	}
	return tlsConfig, nil
}
