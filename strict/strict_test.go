package strict_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tomaluca95/simple-ca/strict"
)

type target struct {
	A int `json:"a" yaml:"a"`
}

func TestJSON(t *testing.T) {
	for _, c := range []struct {
		input string
		want  error
	}{
		{` {"a":1} `, nil},
		{`{"a":1}{"a":2}`, strict.ErrTrailingData},
		{`{"a":1} x`, strict.ErrTrailingData},
		{`{"a":1,"b":2}`, errors.New("unknown field")},
		{`{"a":"1"}`, errors.New("cannot unmarshal")},
		{``, errors.New("EOF")},
	} {
		var out target
		err := strict.JSON([]byte(c.input), &out)
		if !matches(err, c.want) {
			t.Errorf("%q: err %v, want %v", c.input, err, c.want)
		}
		if c.want == nil && out.A != 1 {
			t.Errorf("%q decoded %+v", c.input, out)
		}
	}
}

func TestYAML(t *testing.T) {
	for _, c := range []struct {
		input string
		want  error
	}{
		{"a: 1\n", nil},
		{"a: 1\n---\na: 2\n", strict.ErrMoreThanADocument},
		{"a: 1\nb: 2\n", errors.New("field b not found")},
		{"a: x\n", errors.New("cannot unmarshal")},
		{"", errors.New("EOF")},
	} {
		var out target
		err := strict.YAML([]byte(c.input), &out)
		if !matches(err, c.want) {
			t.Errorf("%q: err %v, want %v", c.input, err, c.want)
		}
	}
}

// matches compares a sentinel with errors.Is and anything else by its text.
func matches(err, want error) bool {
	switch {
	case want == nil || err == nil:
		return err == want
	case want == strict.ErrTrailingData || want == strict.ErrMoreThanADocument:
		return errors.Is(err, want)
	default:
		return strings.Contains(err.Error(), want.Error())
	}
}
