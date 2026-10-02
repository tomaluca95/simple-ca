package main

import "testing"

// The sample configuration in the repository parses and validates as shipped.
func TestSampleConfigIsValid(t *testing.T) {
	configFile, err := readConfigFile("config.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := configFile.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := len(configFile.CertificateAuthorities); got != 4 {
		t.Errorf("expected the root and three intermediates, got %d CAs", got)
	}
}
