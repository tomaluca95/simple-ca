package types

import (
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// CertificateAuthorityValidityType is when the CA's own certificate becomes
// valid and when it stops being valid: absolute instants, written as ISO 8601
// timestamps. not_before is optional; when absent the certificate starts at
// creation time minus clock_skew, preserving the original behaviour.
type CertificateAuthorityValidityType struct {
	NotBefore time.Time `yaml:"not_before"`
	NotAfter  time.Time `yaml:"not_after"`
}

// UnmarshalYAML reads validity.not_before and validity.not_after as ISO 8601
// timestamps, and nothing else. The strictness is the point: a lifetime is a
// fact about the CA that an operator has to be able to read back and reason
// about, and a value accepted in several shapes, with an implied zone and a
// resolution nobody wrote down, is not that.
func (validity *CertificateAuthorityValidityType) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("validity must be a mapping with a not_after key")
	}

	*validity = CertificateAuthorityValidityType{}
	for i := 0; i < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		switch keyNode.Value {
		case "not_before":
			notBefore, err := parseValidityTimestamp(valueNode, "not_before")
			if err != nil {
				return err
			}
			validity.NotBefore = notBefore
		case "not_after":
			notAfter, err := parseValidityTimestamp(valueNode, "not_after")
			if err != nil {
				return err
			}
			validity.NotAfter = notAfter
		default:
			return fmt.Errorf("field %s not found in type types.CertificateAuthorityValidityType", keyNode.Value)
		}
	}
	return nil
}

// parseValidityTimestamp accepts an ISO 8601 timestamp whose time zone is
// written out. Formats that leave the offset implied -- a bare date, or a local
// time with no zone -- are refused rather than guessed at: the same config read
// on two machines must name the same instant on both.
func parseValidityTimestamp(node *yaml.Node, field string) (time.Time, error) {
	quoted := node.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	if !quoted && node.Tag != "!!timestamp" {
		return time.Time{}, validityFormatError(field, node.Value)
	}
	parsed, err := time.Parse(time.RFC3339, node.Value)
	if err != nil {
		return time.Time{}, validityFormatError(field, node.Value)
	}
	return parsed, nil
}

func validityFormatError(field, value string) error {
	return fmt.Errorf(
		"validity.%s %q is not an ISO 8601 timestamp with a time zone, for example 2027-10-01T00:00:00Z",
		field, value,
	)
}
