package caissuingprocess_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/types"
)

// allowAll is the policy of the CAs in these tests unless a test gives its
// own: it allows everything and adds nothing.
var allowAll = policyOf(newPolicyServer(func(map[string]any) map[string]any { return allowed }))

var allowed = map[string]any{"allow": true}
var denied = map[string]any{"allow": false, "reasons": []string{"denied by the test policy"}}

// testPolicy is a policy answering each decision with decide's result, as OPA
// would, for the length of the test.
func testPolicy(t *testing.T, decide func(input map[string]any) map[string]any) *types.PolicyType {
	server := newPolicyServer(decide)
	t.Cleanup(server.Close)
	return policyOf(server)
}

func policyOf(server *httptest.Server) *types.PolicyType {
	return &types.PolicyType{Url: server.URL, Timeout: 5 * time.Second}
}

func newPolicyServer(decide func(input map[string]any) map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Input map[string]any `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": decide(request.Input)})
	}))
}

// subjectOf is the subject DN of the CSR or certificate a decision is about.
func subjectOf(input map[string]any) string {
	for _, key := range []string{"csr", "certificate"} {
		if view, ok := input[key].(map[string]any); ok {
			return view["subject"].(map[string]any)["dn"].(string)
		}
	}
	return ""
}

// policyLog remembers what a recordingPolicy was asked.
type policyLog struct {
	mu     sync.Mutex
	inputs []map[string]any
}

// recordingPolicy allows everything and logs every decision it was asked for.
func recordingPolicy(t *testing.T) (*types.PolicyType, *policyLog) {
	log := &policyLog{}
	policy := testPolicy(t, func(input map[string]any) map[string]any {
		log.mu.Lock()
		defer log.mu.Unlock()
		log.inputs = append(log.inputs, input)
		return allowed
	})
	return policy, log
}

// decisions are the inputs of the decisions the policy was asked for action, in
// order.
func (log *policyLog) decisions(action string) []map[string]any {
	log.mu.Lock()
	defer log.mu.Unlock()
	inputs := []map[string]any{}
	for _, input := range log.inputs {
		if input["action"] == action {
			inputs = append(inputs, input)
		}
	}
	return inputs
}

// serials are the serials of the certificates the policy was asked about for
// action, in order.
func (log *policyLog) serials(action string) []string {
	serials := []string{}
	for _, input := range log.decisions(action) {
		serials = append(serials, input["certificate"].(map[string]any)["serial"].(string))
	}
	return serials
}
