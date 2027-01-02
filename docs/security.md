# Security model

simple-ca signs what its OPA policy allows. The policy sees the whole request
(`x509view`: every subject attribute, the key, every extension raw and
decoded, every CSR attribute), so every check that is a matter of policy lives
there; Go keeps only what is wrong whatever any policy says.

## Enforced in Go, before the policy

| Check | Why it is not policy |
|---|---|
| The CSR parses and its signature verifies | Without it nothing else is proven. |
| No CA-asserted extension (AKI, CRL DP, freshestCRL, IAN, AIA, ocsp-nocheck, SCTs, poison) and no duplicate | They describe the issuer; a duplicate makes the certificate ambiguous. |
| basicConstraints decodes; `kind` follows it; issued `IsCA` matches | The policy is asked about the kind that is issued. |
| A CA request within the issuer's pathLenConstraint | x509 verification would not catch it at issuance. |
| `not_after` required, in the future and within the CA's (refused, never capped) | Chain validity. |
| The CA's own certificate cannot be revoked; serial and certificate must match | The CRL must name what the policy was asked about. |
| Strict decision object, fail closed; a refusal's `reasons` reach the caller | A typo or a broken policy refuses instead of allowing. |

## Decided by the policy

The example policies document, next to each rule, the risk it closes:

- `examples/opa-policies/generic/simple_ca.rego`: caller tokens, names under
  the CA's domain and DNS-only SANs, subject attribute allowlist, extension
  allowlist, malformed extensions, leaf keyCertSign/cRLSign, extKeyUsage
  allowlist, key minimums (RSA ≥ 2048 with an odd exponent, P-224 refused),
  no leaves at a root, the usages a leaf gets, lifetimes, metadata bounds,
  subordinate pathLen 0, who may revoke and read; every refusal names its
  reasons.
- `examples/opa-policies/acme/acme_csr.rego` (shared with simple-acme-server):
  RSA 2048–8192 with a sane exponent or P-256/P-384, SHA-2 signatures, a
  CN-only subject whose CN is a SAN, no CSR attribute but the extension
  request, only subjectAltName/keyUsage/extKeyUsage (so no basicConstraints
  and no must-staple), no malformed extension, DNS-only SANs, no
  keyCertSign/cRLSign, serverAuth/clientAuth only.
- `examples/opa-policies/acme/simple_ca_acme.rego`: the ACME server's JWT
  (key, alg, issuer, audience, expiry), leaves only, names under the CA's
  suffixes, the lifetime cap, exactly the order and account URLs as metadata,
  the usages a leaf gets, no revoke or read of a CA certificate; a refused
  sign names its reasons (only "no valid token" to an unauthenticated caller).

## CA discovery

`GET /ca/index.json` is served only when `http_server.discovery_policy` is
configured. A request is refused before any CA is read unless the policy
answers `{"allow": true}` for `input.action: "list"`; a broken or unreachable
policy fails closed with `503 policy_unavailable`. The listing carries only
public certificate metadata (id, parent, common name, key type, validity and
relative routes) of active CAs: a CA is omitted when its certificate is outside
its validity window or when it or an ancestor is revoked in a parent's
revocation index. A state read error fails the whole answer with `500` instead
of silently dropping a CA. Discovery grants no sign, revoke or read permission
on any CA: each of those still asks that CA's policy.

A policy that allows everything issues whatever a well-formed CSR asks for
within the checks above: allowlisting is the policy's job.
