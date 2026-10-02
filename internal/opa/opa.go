package opa

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tomaluca95/simple-ca/opaclient"
	"github.com/tomaluca95/simple-ca/strict"
)

// The client has no timeout of its own: every check carries its own budget as
// a context deadline, so a slow policy cannot borrow time from another
// endpoint's configured timeout.
var httpClient = opaclient.NewHTTPClient(0)

// A deny may explain itself with at most maxReasons reasons of at most
// maxReasonBytes each: they reach the caller's response and the log.
const (
	maxReasons     = 32
	maxReasonBytes = 512
)

var ErrNotAuthorized = errors.New("not authorized")

var ErrUnavailable = errors.New("opa unavailable")

// DeniedError is a refusal by the policy, with the reasons it gave (possibly
// none). It matches ErrNotAuthorized.
type DeniedError struct {
	Reasons []string
}

func (denied *DeniedError) Error() string {
	if len(denied.Reasons) == 0 {
		return "not authorized by the policy"
	}
	return "not authorized by the policy: " + strings.Join(denied.Reasons, "; ")
}

func (denied *DeniedError) Is(target error) bool { return target == ErrNotAuthorized }

// Decision is what an allowing policy may add to its verdict. A leaf sign
// decision can name the key usages and extended key usages the leaf gets when
// its CSR asks for none; any other decision must leave both out.
type Decision struct {
	KeyUsage    []string `json:"key_usage"`
	ExtKeyUsage []string `json:"ext_key_usage"`
}

// Decide asks the policy at url whether the request in input is authorized.
// The rule at url must be {"allow": true, "key_usage"?: [...],
// "ext_key_usage"?: [...]} or {"allow": false, "reasons"?: [...]}; anything
// else (a missing allow, an unknown field, a wrong type, trailing data) is a
// policy fault, refused with ErrUnavailable. A deny is a *DeniedError. The
// timeout, required, bounds the whole call.
func Decide(
	ctx context.Context,
	url string,
	timeout time.Duration,
	input map[string]any,
) (Decision, error) {
	if timeout <= 0 {
		return Decision{}, fmt.Errorf("%w: no policy timeout", ErrUnavailable)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := opaclient.Query(ctx, httpClient, url, input)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var object struct {
		Allow   *bool    `json:"allow"`
		Reasons []string `json:"reasons"`
		Decision
	}
	if err := strict.JSON(result, &object); err != nil {
		return Decision{}, fmt.Errorf("%w: invalid OPA decision: %v", ErrUnavailable, err)
	}
	switch {
	case object.Allow == nil:
		return Decision{}, fmt.Errorf("%w: invalid OPA decision: allow is missing", ErrUnavailable)
	case *object.Allow && object.Reasons != nil:
		return Decision{}, fmt.Errorf("%w: invalid OPA decision: an allow carries no reasons", ErrUnavailable)
	case *object.Allow:
		return object.Decision, nil
	case object.KeyUsage != nil || object.ExtKeyUsage != nil:
		return Decision{}, fmt.Errorf("%w: invalid OPA decision: a deny carries no usages", ErrUnavailable)
	case len(object.Reasons) > maxReasons:
		return Decision{}, fmt.Errorf("%w: invalid OPA decision: more than %d reasons", ErrUnavailable, maxReasons)
	}
	for _, reason := range object.Reasons {
		if reason == "" || len(reason) > maxReasonBytes {
			return Decision{}, fmt.Errorf("%w: invalid OPA decision: a reason must be 1 to %d bytes", ErrUnavailable, maxReasonBytes)
		}
	}
	return Decision{}, &DeniedError{Reasons: object.Reasons}
}
