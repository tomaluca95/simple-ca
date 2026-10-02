// Package strict decodes exactly one JSON value or YAML document into a typed target, refusing
// unknown fields and anything after the value: a typo or an appended object is an error, never
// silently ignored.
package strict

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

var (
	ErrTrailingData      = errors.New("trailing data after the JSON value")
	ErrMoreThanADocument = errors.New("more than one YAML document")
)

// JSON decodes data, which must hold exactly one JSON value.
func JSON(data []byte, out any) error {
	return DecodeJSON(bytes.NewReader(data), out)
}

// DecodeJSON reads exactly one JSON value from reader; only whitespace may follow it.
func DecodeJSON(reader io.Reader, out any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrTrailingData
	}
	return nil
}

// YAML decodes data, which must hold exactly one YAML document.
func YAML(data []byte, out any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrMoreThanADocument
	}
	return nil
}
