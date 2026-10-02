# Tool versions are pinned so every run checks the same thing; `go run pkg@version` fetches them
# on first use. Override a tool with e.g. `make check STATICCHECK=staticcheck`.
STATICCHECK ?= go run honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@v1.9.0
DEADCODE    ?= go run golang.org/x/tools/cmd/deadcode@v0.52.0
REUSE       ?= reuse
OPA         ?= opa

.PHONY: check fmt build vet staticcheck deadcode vulncheck test licenses licenses-check reuse policy-test

## check: formatting (Go and rego), build, static analysis, vulnerabilities, licenses, the
## race-enabled tests and the policy tests (needs opa, see policy-test)
check: fmt build vet staticcheck deadcode vulncheck licenses-check reuse test policy-test

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(OPA) fmt --fail -l examples/opa-policies/

build:
	go build ./...

vet:
	go vet ./...

staticcheck:
	$(STATICCHECK) ./...

## deadcode: no production code that only tests reach (see scripts/deadcode.sh)
deadcode:
	DEADCODE="$(DEADCODE)" scripts/deadcode.sh

vulncheck:
	$(GOVULNCHECK) ./...

test:
	go test -race -count=1 ./...

## licenses: rewrite THIRD_PARTY_LICENSES; licenses-check: fail if it is stale or a license is not allowed
## (GO_LICENSES may name an installed go-licenses binary; see scripts/third-party-licenses.sh)
licenses:
	scripts/third-party-licenses.sh

licenses-check:
	scripts/third-party-licenses.sh --check

reuse:
	$(REUSE) --root . lint

## policy-test: check and test the example OPA policies (needs opa, or e.g.
## OPA="podman run --rm --network none -v $$PWD:/w:ro,Z -w /w docker.io/openpolicyagent/opa:1.21.4-static")
policy-test:
	$(OPA) check --strict examples/opa-policies/
	$(OPA) test examples/opa-policies/
