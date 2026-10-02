package types_test

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/tomaluca95/simple-ca/internal/types"
)

func decodeStrictly(yamlText string) (types.CertificateAuthorityType, error) {
	decoder := yaml.NewDecoder(strings.NewReader(yamlText))
	decoder.KnownFields(true)
	var config types.CertificateAuthorityType
	return config, decoder.Decode(&config)
}

func decodeConfig(t *testing.T, yamlText string) types.CertificateAuthorityType {
	t.Helper()
	config, err := decodeStrictly(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestKeyConfigDecodesStrictly(t *testing.T) {
	for _, test := range []struct {
		yaml string
		want *types.KeyConfigType
	}{
		{"type: rsa\n    size: 4096", &types.KeyConfigType{Type: "rsa", Size: 4096}},
		{"type: ecdsa\n    curve: P-256", &types.KeyConfigType{Type: "ecdsa", Curve: "P-256"}},
		{"type: ecdsa\n    curve: P-256\n    bogus: 1", nil},
		{"type: rsa\n    config:\n        size: 4096", nil},
	} {
		config, err := decodeStrictly("key_config:\n    " + test.yaml)
		if test.want == nil && err == nil {
			t.Errorf("%q: decoded, want an error", test.yaml)
		}
		if test.want != nil && (err != nil || config.KeyConfig != *test.want) {
			t.Errorf("%q: got %+v %v, want %+v", test.yaml, config.KeyConfig, err, *test.want)
		}
	}
}
