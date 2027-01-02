package types_test

import (
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/types"
)

func validConfigFileData() types.ConfigFileType {
	opaUrl := "http://opa.example/v1/data/simple_ca_sign/allow"
	return types.ConfigFileType{
		DataDirectory: "/tmp/simple-ca-data",
		CertificateAuthorities: map[string]types.CertificateAuthorityType{
			"test_ca_1": {
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "test_ca_1"},
				KeyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				Policy:    &types.PolicyType{Url: opaUrl, Timeout: time.Second},
			},
		},
	}
}

// ca mutates the config's one CA.
func ca(mutate func(caConfig *types.CertificateAuthorityType)) func(*types.ConfigFileType) {
	return func(configObject *types.ConfigFileType) {
		caConfig := configObject.CertificateAuthorities["test_ca_1"]
		mutate(&caConfig)
		configObject.CertificateAuthorities["test_ca_1"] = caConfig
	}
}

func TestValidateConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"s.crt", "s.key", "c.pem"} {
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testCases := []struct {
		name             string
		mutate           func(configObject *types.ConfigFileType)
		expectedProblems []string
		// expectedError, when set, is matched instead of ErrInvalidConfig.
		expectedError error
	}{
		{
			name:   "valid config",
			mutate: func(configObject *types.ConfigFileType) {},
		},
		{
			name:   "valid log level",
			mutate: func(configObject *types.ConfigFileType) { configObject.LogLevel = "debug" },
		},
		{
			name:             "invalid log level",
			mutate:           func(configObject *types.ConfigFileType) { configObject.LogLevel = "verbose" },
			expectedProblems: []string{`log_level "verbose" is not one of debug, info, warn, error`},
		},
		{
			name:             "missing data directory",
			mutate:           func(configObject *types.ConfigFileType) { configObject.DataDirectory = "" },
			expectedProblems: []string{"data_directory must be set"},
		},
		{
			name:             "empty common name",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.Subject.CommonName = "" }),
			expectedProblems: []string{"subject.common_name must not be empty"},
		},
		{
			name: "rsa size below the minimum",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "rsa", Size: 1024}
			}),
			expectedProblems: []string{"key_config of type rsa needs a size between 2048 and 8192"},
		},
		{
			name: "rsa size above the maximum",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "rsa", Size: 40960}
			}),
			expectedProblems: []string{"key_config of type rsa needs a size between 2048 and 8192"},
		},
		{
			name: "unknown ecdsa curve",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "ecdsa", Curve: "P-999"}
			}),
			expectedProblems: []string{"key_config of type ecdsa needs a curve among P-256, P-384, P-521"},
		},
		{
			name: "rsa with a curve",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "rsa", Size: 2048, Curve: "P-256"}
			}),
			expectedProblems: []string{"key_config of type rsa needs a size between 2048 and 8192 and no curve"},
		},
		{
			name: "ecdsa with a size",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "ecdsa", Size: 2048, Curve: "P-256"}
			}),
			expectedProblems: []string{"key_config of type ecdsa needs a curve among P-256, P-384, P-521 and no size"},
		},
		{
			name: "unknown key type",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "dsa"}
			}),
			expectedProblems: []string{`key_config.type "dsa" is not one of rsa, ecdsa`},
		},
		{
			name:             "zero crl ttl",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.CrlTtl = 0 }),
			expectedProblems: []string{"crl_ttl 0s must be at least 10m0s"},
		},
		{
			// The value that reproduced the burn: refresh every millisecond,
			// signing and committing a CRL nobody is waiting for.
			name:             "crl ttl below the minimum",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.CrlTtl = 4 * time.Millisecond }),
			expectedProblems: []string{"crl_ttl 4ms must be at least 10m0s"},
		},
		{
			name:             "crl ttl a nanosecond below the minimum",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.CrlTtl = types.MinCrlTtl - time.Nanosecond }),
			expectedProblems: []string{"must be at least 10m0s"},
		},
		{
			name:             "negative clock skew",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.ClockSkew = -5 * time.Minute }),
			expectedProblems: []string{"clock_skew must not be negative"},
		},
		{
			name:             "clock skew above the maximum",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.ClockSkew = types.MaxClockSkew + time.Second }),
			expectedProblems: []string{"clock_skew must not exceed"},
		},
		{
			name:             "critical dns domains with empty list",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.NameConstraints.Critical = true }),
			expectedProblems: []string{"name_constraints.critical is true but no constraint is set"},
		},
		{
			// Not rejected for being in the past: an expired CA must still load
			// so that what is left of its issuance can be revoked. Only signing
			// a new one refuses a date that has passed.
			name: "expiry already in the past",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.Validity = types.CertificateAuthorityValidityType{NotAfter: time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)}
			}),
		},
		{
			name: "no expiry at all",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.Validity = types.CertificateAuthorityValidityType{}
			}),
			expectedProblems: []string{"validity.not_after must be an ISO 8601 timestamp"},
		},
		{
			name: "invalid permitted ip range",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.NameConstraints.PermittedIPRanges = []string{"not-a-cidr"}
			}),
			expectedProblems: []string{`permitted_ip_ranges entry "not-a-cidr" is not a valid CIDR`},
		},
		{
			name:             "missing opa url",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.Policy = nil }),
			expectedProblems: []string{"policy must be set"},
		},
		{
			name: "opa url that is not a http(s) URL",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.Policy = &types.PolicyType{Url: "notaurl", Timeout: time.Second}
			}),
			expectedProblems: []string{`policy.url "notaurl" is not a valid http(s) URL`},
		},
		{
			name: "reports every problem at once",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.DataDirectory = ""
				caConfig := configObject.CertificateAuthorities["test_ca_1"]
				caConfig.CrlTtl = 0
				caConfig.Policy = nil
				configObject.CertificateAuthorities["test_ca_1"] = caConfig
			},
			expectedProblems: []string{"data_directory must be set", "crl_ttl 0s must be at least 10m0s", "policy must be set"},
		},
		{
			name: "valid http server timeout",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 30 * time.Second}
			},
		},
		{
			name: "http server timeout not set",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000}
			},
			expectedProblems: []string{"http_server.timeout must be a duration in (0, 10m0s]"},
		},
		{
			name: "negative http server timeout",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: -1 * time.Second}
			},
			expectedProblems: []string{"http_server.timeout must be a duration in (0, 10m0s]"},
		},
		{
			name: "http server wildcard ipv4 address",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "0.0.0.0", ListenPort: 5000, Timeout: 5 * time.Second}
			},
		},
		{
			name: "http server wildcard ipv6 address",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "::", ListenPort: 5000, Timeout: 5 * time.Second}
			},
		},
		{
			name: "http server ipv6 address",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "::1", ListenPort: 5000, Timeout: 5 * time.Second}
			},
		},
		{
			name: "missing http server listen address",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenPort: 5000, Timeout: 5 * time.Second}
			},
			expectedProblems: []string{"http_server.listen_address must be set"},
		},
		{
			name: "http server listen address is not an IP",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "localhost", ListenPort: 5000, Timeout: 5 * time.Second}
			},
			expectedProblems: []string{`http_server.listen_address "localhost" is not a valid IPv4 or IPv6 address`},
		},
		{
			name: "http server listen port zero",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 0, Timeout: 5 * time.Second}
			},
			expectedProblems: []string{"http_server.listen_port must not be 0"},
		},
		{
			name: "http server base context path valid",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, BaseContextPath: "/pki"}
			},
		},
		{
			name: "http server base context path without leading slash",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, BaseContextPath: "pki"}
			},
			expectedProblems: []string{"http_server.base_context_path must start with '/'"},
		},
		{
			name: "http server base context path with trailing slash",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, BaseContextPath: "/pki/"}
			},
			expectedProblems: []string{"http_server.base_context_path must not end with '/'"},
		},
		{
			name: "http server base context path with dot dot",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, BaseContextPath: "/a/../b"}
			},
			expectedProblems: []string{"http_server.base_context_path must not contain '..'"},
		},
		{
			name:             "negative opa timeout",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.Policy.Timeout = -1 * time.Second }),
			expectedProblems: []string{"policy.timeout must be a duration in (0, 1m0s]"},
		},
		{
			name: "idempotency window out of range",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.IdempotencyWindow = types.MaxIdempotencyWindow + time.Second
			}),
			expectedProblems: []string{"idempotency_window must be between 0 and"},
		},
		{
			name:             "negative path_len",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.PathLen = new(-1) }),
			expectedProblems: []string{"path_len must not be negative"},
		},
		{
			name: "invalid CA id",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.CertificateAuthorities["Bad.Id"] = configObject.CertificateAuthorities["test_ca_1"]
			},
			expectedProblems: []string{`CA id "Bad.Id" must match`},
		},
		{
			name:             "no CA at all",
			mutate:           func(configObject *types.ConfigFileType) { configObject.CertificateAuthorities = nil },
			expectedProblems: []string{"certificate_authorities must name at least one CA"},
		},
		{
			name: "intermediate below a root",
			mutate: func(configObject *types.ConfigFileType) {
				addIntermediate(configObject, "intermediate", "test_ca_1")
			},
		},
		{
			name: "unknown parent",
			mutate: func(configObject *types.ConfigFileType) {
				addIntermediate(configObject, "intermediate", "missing")
			},
			expectedProblems: []string{`CA "intermediate": parent "missing" is not configured`},
		},
		{
			name: "parent cycle",
			mutate: func(configObject *types.ConfigFileType) {
				addIntermediate(configObject, "a", "b")
				addIntermediate(configObject, "b", "a")
			},
			expectedProblems: []string{"the parent chain loops back"},
		},
		{
			name: "self parent",
			mutate: func(configObject *types.ConfigFileType) {
				addIntermediate(configObject, "a", "a")
			},
			expectedProblems: []string{"the parent chain loops back"},
		},
		{
			name: "intermediate outliving its parent",
			mutate: func(configObject *types.ConfigFileType) {
				addIntermediate(configObject, "intermediate", "test_ca_1")
				caConfig := configObject.CertificateAuthorities["intermediate"]
				caConfig.Validity.NotAfter = caConfig.Validity.NotAfter.Add(time.Hour)
				configObject.CertificateAuthorities["intermediate"] = caConfig
			},
			expectedProblems: []string{"validity.not_after is after the not_after of its parent"},
		},
		{
			name: "path_len 0 with an intermediate below",
			mutate: func(configObject *types.ConfigFileType) {
				root := configObject.CertificateAuthorities["test_ca_1"]
				root.PathLen = new(0)
				configObject.CertificateAuthorities["test_ca_1"] = root
				addIntermediate(configObject, "intermediate", "test_ca_1")
			},
			expectedProblems: []string{`CA "intermediate" is 1 CA certificate(s) below "test_ca_1", whose path_len is 0`},
		},
		{
			name: "path_len 1 with two levels below",
			mutate: func(configObject *types.ConfigFileType) {
				root := configObject.CertificateAuthorities["test_ca_1"]
				root.PathLen = new(1)
				configObject.CertificateAuthorities["test_ca_1"] = root
				addIntermediate(configObject, "level1", "test_ca_1")
				addIntermediate(configObject, "level2", "level1")
			},
			expectedProblems: []string{`CA "level2" is 2 CA certificate(s) below "test_ca_1", whose path_len is 1`},
		},
		{
			name: "child path_len not below its parent's",
			mutate: func(configObject *types.ConfigFileType) {
				root := configObject.CertificateAuthorities["test_ca_1"]
				root.PathLen = new(1)
				configObject.CertificateAuthorities["test_ca_1"] = root
				addIntermediate(configObject, "intermediate", "test_ca_1")
				caConfig := configObject.CertificateAuthorities["intermediate"]
				caConfig.PathLen = new(1)
				configObject.CertificateAuthorities["intermediate"] = caConfig
			},
			expectedProblems: []string{"path_len 1 must be smaller than the path_len 1 of its parent"},
		},
		{
			name: "tls with a server certificate only",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{CertificateFile: "s.crt", PrivateKeyFile: "s.key", ClientAuth: "none"}}
			},
		},
		{
			name: "tls without client_auth",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{CertificateFile: "s.crt", PrivateKeyFile: "s.key"}}
			},
			expectedProblems: []string{`client_auth "" must be one of none, request, require`},
		},
		{
			name: "tls with client certificates",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{CertificateFile: "s.crt", PrivateKeyFile: "s.key", ClientCaFile: "c.pem", ClientAuth: "request"}}
			},
		},
		{
			name: "tls problems",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{ClientAuth: "require"}}
			},
			expectedProblems: []string{"http_server.tls.certificate_file must be set", "http_server.tls.private_key_file must be set", "client_auth require needs client_ca_file"},
		},
		{
			name: "tls files that do not exist",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{CertificateFile: "missing.crt", PrivateKeyFile: ".", ClientCaFile: "missing.pem", ClientAuth: "require"}}
			},
			expectedProblems: []string{`certificate_file "missing.crt" is not a readable file`, `private_key_file "." is not a readable file`, `client_ca_file "missing.pem" is not a readable file`},
		},
		{
			name: "name constraint entries that are not names",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.NameConstraints.PermittedDNSDomains = []string{""}
				caConfig.NameConstraints.ExcludedEmailAddresses = []string{"a b@example.com"}
			}),
			expectedProblems: []string{`permitted_dns_domains entry "" must be`, `excluded_email_addresses entry "a b@example.com" must be`},
		},
		{
			name:             "policy with an empty url",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.Policy = &types.PolicyType{} }),
			expectedProblems: []string{`policy.url "" is not a valid http(s) URL`, "policy.timeout must be a duration in (0, 1m0s]"},
		},
		{
			name: "valid discovery policy",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, DiscoveryPolicy: &types.PolicyType{Url: "http://opa.example/v1/data/simple_ca_discovery/decision", Timeout: 500 * time.Millisecond}}
			},
		},
		{
			name: "discovery policy with an empty url and timeout",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, DiscoveryPolicy: &types.PolicyType{}}
			},
			expectedProblems: []string{`discovery_policy.url "" is not a valid http(s) URL`, "discovery_policy.timeout must be a duration in (0, 1m0s]"},
		},
		{
			name: "tls unknown client auth",
			mutate: func(configObject *types.ConfigFileType) {
				configObject.HttpServer = &types.HttpServerType{ListenAddress: "127.0.0.1", ListenPort: 5000, Timeout: 5 * time.Second, Tls: &types.HttpServerTlsType{CertificateFile: "s.crt", PrivateKeyFile: "s.key", ClientAuth: "maybe"}}
			},
			expectedProblems: []string{`client_auth "maybe" must be one of none, request, require`},
		},
		{
			name:             "the report names the CA",
			mutate:           ca(func(caConfig *types.CertificateAuthorityType) { caConfig.CrlTtl = 0 }),
			expectedProblems: []string{`CA "test_ca_1"`},
		},
		{
			name:   "crl ttl at the minimum",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) { caConfig.CrlTtl = types.MinCrlTtl }),
		},
		{
			name: "unknown curve is ErrInvalidCurve",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "ecdsa", Curve: "P-999"}
			}),
			expectedProblems: []string{"curve"},
			expectedError:    types.ErrInvalidCurve,
		},
		{
			// P-224 was accepted until a CA was found signing with one: it is refused before a key
			// is generated, naming the accepted curves.
			name: "P-224 is ErrInvalidCurve",
			mutate: ca(func(caConfig *types.CertificateAuthorityType) {
				caConfig.KeyConfig = types.KeyConfigType{Type: "ecdsa", Curve: "P-224"}
			}),
			expectedProblems: []string{"P-256, P-384, P-521"},
			expectedError:    types.ErrInvalidCurve,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			configObject := validConfigFileData()
			testCase.mutate(&configObject)

			err := configObject.Validate()
			if len(testCase.expectedProblems) == 0 {
				if err != nil {
					t.Fatalf("expected a valid config, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected problems")
			}
			expectedError := types.ErrInvalidConfig
			if testCase.expectedError != nil {
				expectedError = testCase.expectedError
			}
			if !errors.Is(err, expectedError) {
				t.Errorf("expected %v, got %v", expectedError, err)
			}
			for _, expectedProblem := range testCase.expectedProblems {
				if !strings.Contains(err.Error(), expectedProblem) {
					t.Errorf("expected the report to contain %q, got %v", expectedProblem, err)
				}
			}
		})
	}
}

func addIntermediate(configObject *types.ConfigFileType, caId string, parent string) {
	caConfig := configObject.CertificateAuthorities["test_ca_1"]
	caConfig.Parent = parent
	caConfig.PathLen = nil
	configObject.CertificateAuthorities[caId] = caConfig
}

func TestCaIdsParentsFirst(t *testing.T) {
	configObject := validConfigFileData()
	addIntermediate(&configObject, "z_level1", "test_ca_1")
	addIntermediate(&configObject, "a_level2", "z_level1")
	addIntermediate(&configObject, "b_level1", "test_ca_1")
	got := strings.Join(configObject.CaIdsParentsFirst(), ",")
	if want := "test_ca_1,b_level1,z_level1,a_level2"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	ancestors, err := configObject.Ancestors("a_level2")
	if err != nil || strings.Join(ancestors, ",") != "z_level1,test_ca_1" {
		t.Errorf("ancestors: %v %v", ancestors, err)
	}
}

// The name tables are indexed by Go's constants; this pins every name to the
// constant it stands for.
func TestUsageNamesMatchTheirConstants(t *testing.T) {
	keyUsages := map[string]x509.KeyUsage{
		"digital_signature": x509.KeyUsageDigitalSignature, "content_commitment": x509.KeyUsageContentCommitment,
		"key_encipherment": x509.KeyUsageKeyEncipherment, "data_encipherment": x509.KeyUsageDataEncipherment,
		"key_agreement": x509.KeyUsageKeyAgreement, "encipher_only": x509.KeyUsageEncipherOnly,
		"decipher_only": x509.KeyUsageDecipherOnly,
	}
	for name, want := range keyUsages {
		if got, err := types.ParseKeyUsages([]string{name}); err != nil || got != want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, want)
		}
	}
	extKeyUsages := map[string]x509.ExtKeyUsage{
		"server_auth": x509.ExtKeyUsageServerAuth, "client_auth": x509.ExtKeyUsageClientAuth,
		"code_signing": x509.ExtKeyUsageCodeSigning, "email_protection": x509.ExtKeyUsageEmailProtection,
		"time_stamping": x509.ExtKeyUsageTimeStamping, "ocsp_signing": x509.ExtKeyUsageOCSPSigning,
	}
	for name, want := range extKeyUsages {
		if got, err := types.ParseExtKeyUsages([]string{name}); err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, want)
		}
	}
	for _, refused := range []string{"", "cert_sign", "crl_sign", "any"} {
		if _, err := types.ParseKeyUsages([]string{refused}); err == nil {
			t.Errorf("key usage %q accepted", refused)
		}
		if _, err := types.ParseExtKeyUsages([]string{refused}); err == nil {
			t.Errorf("extended key usage %q accepted", refused)
		}
	}
}
