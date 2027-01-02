package types

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// MaxHttpServerTimeout bounds http_server.timeout.
const MaxHttpServerTimeout = 10 * time.Minute

type HttpServerType struct {
	ListenAddress string `yaml:"listen_address"`
	ListenPort    uint16 `yaml:"listen_port"`

	// Timeout bounds reading a request, writing its response, and how long a
	// connection may stay idle, and is also how long a shutdown waits for the
	// requests still in flight. Required.
	Timeout time.Duration `yaml:"timeout"`

	// BaseContextPath is the path prefix every route is served under: routes
	// become <base_context_path>/ca/<ca_id>/... . Empty serves the routes at
	// their bare paths, so an upstream proxy can forward the full public URI
	// without rewriting it. It must start with '/', must not end with '/' and
	// must not contain '..'.
	BaseContextPath string `yaml:"base_context_path"`

	// Tls turns on HTTPS. Unset means plain HTTP, for a deployment where a
	// proxy or a private network carries the transport security.
	Tls *HttpServerTlsType `yaml:"tls"`

	// DiscoveryPolicy authorizes GET <base_context_path>/ca/index.json, the
	// list of active CAs. Unset means the endpoint is not served.
	DiscoveryPolicy *PolicyType `yaml:"discovery_policy"`
}

// Client certificate modes of http_server.tls.client_auth.
const (
	ClientAuthNone    = "none"
	ClientAuthRequest = "request"
	ClientAuthRequire = "require"
)

// HttpServerTlsType is the server's certificate and, optionally, the CAs whose
// client certificates it asks for.
type HttpServerTlsType struct {
	// CertificateFile holds the server certificate followed by its chain.
	CertificateFile string `yaml:"certificate_file"`
	PrivateKeyFile  string `yaml:"private_key_file"`

	// ClientCaFile holds the CA certificates a client certificate must chain
	// to. Required unless client_auth is none.
	ClientCaFile string `yaml:"client_ca_file"`

	// ClientAuth is none (no client certificate asked), request (verified when
	// sent, but optional) or require (no connection without one). Required.
	ClientAuth string `yaml:"client_auth"`
}

func (tlsConfig HttpServerTlsType) validate() []error {
	problems := []error{}
	problems = appendFileProblem(problems, "http_server.tls.certificate_file", tlsConfig.CertificateFile)
	problems = appendFileProblem(problems, "http_server.tls.private_key_file", tlsConfig.PrivateKeyFile)
	switch tlsConfig.ClientAuth {
	case ClientAuthNone:
		if tlsConfig.ClientCaFile != "" {
			problems = append(problems, fmt.Errorf("%w: http_server.tls.client_ca_file is set but client_auth is none", ErrInvalidConfig))
		}
	case ClientAuthRequest, ClientAuthRequire:
		if tlsConfig.ClientCaFile == "" {
			problems = append(problems, fmt.Errorf("%w: http_server.tls.client_auth %s needs client_ca_file", ErrInvalidConfig, tlsConfig.ClientAuth))
		} else {
			problems = appendFileProblem(problems, "http_server.tls.client_ca_file", tlsConfig.ClientCaFile)
		}
	default:
		problems = append(problems, fmt.Errorf("%w: http_server.tls.client_auth %q must be one of none, request, require", ErrInvalidConfig, tlsConfig.ClientAuth))
	}
	return problems
}

// appendFileProblem adds a problem unless path names a regular file.
func appendFileProblem(problems []error, key, path string) []error {
	if path == "" {
		return append(problems, fmt.Errorf("%w: %s must be set", ErrInvalidConfig, key))
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return append(problems, fmt.Errorf("%w: %s %q is not a readable file", ErrInvalidConfig, key, path))
	}
	return problems
}

func (httpServer HttpServerType) Validate() []error {
	problems := []error{}

	// An empty address is handed to net.Listen as ":port", which binds every
	// interface the host has: a missing line in the config would silently
	// expose the signing endpoint, and with it the Authorization header, on
	// every network. Requiring a literal address makes the binding explicit;
	// the wildcards 0.0.0.0 and :: are still valid, but only when written out.
	if strings.TrimSpace(httpServer.ListenAddress) == "" {
		problems = append(problems, fmt.Errorf("%w: http_server.listen_address must be set", ErrInvalidConfig))
	} else if net.ParseIP(httpServer.ListenAddress) == nil {
		problems = append(problems, fmt.Errorf(
			"%w: http_server.listen_address %q is not a valid IPv4 or IPv6 address",
			ErrInvalidConfig, httpServer.ListenAddress,
		))
	}

	// Port 0 asks the kernel for an arbitrary free port, which binds somewhere
	// but tells no one where; the operator cannot reach a port it never saw.
	if httpServer.ListenPort == 0 {
		problems = append(problems, fmt.Errorf("%w: http_server.listen_port must not be 0", ErrInvalidConfig))
	}

	if httpServer.Timeout <= 0 || httpServer.Timeout > MaxHttpServerTimeout {
		problems = append(problems, fmt.Errorf("%w: http_server.timeout must be a duration in (0, %s], such as 5s", ErrInvalidConfig, MaxHttpServerTimeout))
	}
	if httpServer.BaseContextPath != "" {
		base := httpServer.BaseContextPath
		if !strings.HasPrefix(base, "/") {
			problems = append(problems, fmt.Errorf("%w: http_server.base_context_path must start with '/'", ErrInvalidConfig))
		}
		if strings.HasSuffix(base, "/") {
			problems = append(problems, fmt.Errorf("%w: http_server.base_context_path must not end with '/'", ErrInvalidConfig))
		}
		if strings.Contains(base, "..") {
			problems = append(problems, fmt.Errorf("%w: http_server.base_context_path must not contain '..'", ErrInvalidConfig))
		}
	}
	if httpServer.Tls != nil {
		problems = append(problems, httpServer.Tls.validate()...)
	}
	if httpServer.DiscoveryPolicy != nil {
		problems = append(problems, httpServer.DiscoveryPolicy.validate("discovery_policy")...)
	}
	return problems
}
