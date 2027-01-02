# Simple CA

This tool is a simple CA intended to be executed via cli and http.

Mainly intended for development/testing environments.

## Build executable

```bash
go build
```

The checks CI runs are Makefile targets, with the tool versions pinned there:

```bash
# gofmt, build, vet, staticcheck, deadcode, govulncheck, the third-party
# license check, reuse lint (https://reuse.software) and the -race tests
make check
# the example OPA policies (needs opa on the PATH, or OPA="...")
make policy-test
```

## Download prebuilt binaries

Binaries are built by CI and attached to GitHub releases. Every push and pull
request runs the checks above plus a build of all supported targets, and a
release is published only after they pass.

- **Latest commit** on `main` (rolling release, tag `latest`):

```bash
curl -sSLf -o simple-ca \
    https://github.com/tomaluca95/simple-ca/releases/download/latest/simple-ca-linux-amd64
chmod +x simple-ca
```

The URL addresses the release by its tag (`releases/download/latest`).
GitHub's `releases/latest` form instead means "newest non-prerelease release",
which becomes a versioned release once one exists, so it would stop serving the
latest commit on `main`.

- **Specific version** from a tag (e.g. `1.3.5`):

```bash
curl -sSLf -o simple-ca \
    https://github.com/tomaluca95/simple-ca/releases/download/1.3.5/simple-ca-linux-amd64
chmod +x simple-ca
```

Platforms: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64` (`.exe` suffix).
Checksums are in `simple-ca-checksums.txt` on each release. Each release also
attaches `LICENSE.txt`, `THIRD_PARTY_LICENSES`, and
`simple-ca-source.tar.gz` (Corresponding Source under GPLv3).

## Update `config.yml`

The repository's [`config.yml`](config.yml) is a complete example: a root that
only signs intermediates, a generic intermediate, and two intermediates (RSA and
ECDSA) reserved for an ACME server. Every key is shown below.

```yaml
# debug, info, warn, error (default info)
log_level: debug
data_directory: ./tmp/
http_server:
    # A literal IPv4 or IPv6 address. The wildcards 0.0.0.0 and :: are
    # accepted, but only when written out; an omitted address is refused
    # rather than silently binding every interface.
    listen_address: 127.0.0.1
    # A real port; 0 (an arbitrary port the operator never sees) is refused.
    listen_port: 5000
    # Required: request and shutdown timeout, in (0, 10m].
    timeout: 5s
    # Optional: path prefix every route is served under, so an upstream proxy
    # can forward the full public URI without rewriting it. Routes become
    # <base_context_path>/ca/<ca_id>/... . Starts with '/', no trailing '/'.
    # base_context_path: /pki
    # Optional: authorizes GET <base_context_path>/ca/index.json, the list of
    # active CAs. Unset means the endpoint is not served. See "CA discovery".
    # discovery_policy:
    #     url: http://localhost:8181/v1/data/simple_ca_discovery/decision
    #     timeout: 500ms
    # Optional built-in TLS, see "HTTP server" below.
    tls:
        certificate_file: /etc/simple-ca/server.crt
        private_key_file: /etc/simple-ca/server.key
        # Optional: CAs a client certificate must chain to.
        client_ca_file: /etc/simple-ca/clients.pem
        # Required with tls: none, request or require (require and request
        # need client_ca_file).
        client_auth: require
certificate_authorities:
    # The id is part of every route and of the data directory layout:
    # lower case letters, digits, "_" and "-", starting with a letter.
    root:
        subject:
            common_name: Example Root CA
            country: [IT]
            organization: [Example]
            organizational_unit: []
            locality: []
            province: []
            street_address: []
            postal_code: []
        validity:
            # When this CA's own certificate stops being valid, as an absolute
            # ISO 8601 timestamp with a time zone. See "CA lifetime" below.
            not_after: 2036-01-01T00:00:00Z
        key_config:
            # The key of this CA. See "Certificate keys" below for the
            # minimums this config is held to.
            type: ecdsa
            curve: P-384
        # How long the CRL this CA publishes stays valid. The HTTP server
        # checks it every crl_ttl/4, see "CRL lifetime" below.
        crl_ttl: 168h
        # Backdate notBefore (and CRL thisUpdate) by this window so verifiers
        # whose clock lags the CA do not reject freshly issued certificates.
        # Default: 0s (no backdating). Maximum: 1h.
        clock_skew: 5m
        # Optional basicConstraints pathLenConstraint of this CA's own
        # certificate. Unset: unconstrained for a root, and one less than
        # its parent's for an intermediate whose parent has one.
        path_len: 1
        # Required: the one OPA policy asked about every sign, revoke and
        # read at this CA. See "Authorization with OPA". The example policy
        # refuses leaves at a root, so this root signs intermediates only.
        policy:
            url: http://localhost:8181/v1/data/simple_ca/decision
            # Required: per-call budget, in (0, 1m]. See "Timeouts" below.
            timeout: 500ms
    generic:
        # Signed by "root" when it is first loaded. See "CA hierarchy".
        parent: root
        subject:
            common_name: Example Issuing CA
        validity:
            not_after: 2031-01-01T00:00:00Z
        key_config:
            type: rsa
            size: 3072
        crl_ttl: 12h
        # How long an Idempotency-Key is remembered, default 24h, at most
        # 720h; 0 means the default. See "Idempotent signing".
        idempotency_window: 24h
        # Optional: written into every certificate this CA signs from a CSR,
        # as cRLDistributionPoints and as the caIssuers of
        # authorityInfoAccess. Absolute http:// URLs only (RFC 5280 fetches
        # these without TLS). See "What the CA writes into a certificate".
        crl_distribution_points: [http://pki.example.com/ca/generic/crl]
        issuing_certificate_urls: [http://pki.example.com/ca/generic/ca.crt]
        # Optional nameConstraints of this CA's own certificate.
        name_constraints:
            # Marks the extension critical; needs at least one entry below.
            critical: true
            # Leading-dot form constrains names under example.com only.
            permitted_dns_domains: [example.com]
            excluded_dns_domains: []
            permitted_ip_ranges: [192.168.0.0/16, 10.0.0.0/8]
            excluded_ip_ranges: []
            permitted_email_addresses: []
            excluded_email_addresses: []
            permitted_uri_domains: []
            excluded_uri_domains: []
        policy:
            url: http://localhost:8181/v1/data/simple_ca/decision
            timeout: 500ms
```

## CA hierarchy

Every entry of `certificate_authorities` is a CA. One without `parent` is a
root, with a self-signed certificate; one with `parent` is an intermediate, and
its certificate is signed by that parent the first time it is loaded. Any depth
is allowed. The configuration is checked as a whole before any key is
generated:

- the parent exists, and following parents never loops back;
- an intermediate does not outlive its parent (`validity.not_after`);
- `path_len` is respected: a CA with a `path_len` of `n` has at most `n` CA
  certificates below it, and a child's own `path_len` is smaller than its
  parent's.

Every CA certificate gets a random 128-bit serial, a subject key identifier
(RFC 7093, method 1), an authority key identifier naming its issuer's key, key
usage `keyCertSign` and `cRLSign` (critical), `basicConstraints` with the
configured `path_len`, and the configured name constraints. It carries no
extended key usage. On every load the certificate on disk is compared with the
configuration and checked against the parent's key, so a parent re-created
under the same id is noticed instead of silently breaking the chain.

Signing a configured intermediate is not a request and asks no policy: the
configuration is the authorization. A CSR for a CA certificate that arrives
over HTTP or through the spool is a different thing: it goes to the CA's
policy with `input.kind: "ca"`. Whether a CA (typically the root) signs
leaves at all is the policy's call too: the example policy refuses a leaf when
`input.ca.parent` is empty.

A CA a parent has revoked still loads and keeps publishing its own CRL, so
the certificates it issued stay revocable, but it refuses to sign (`409`).

The CAs are loaded parents first, and one that fails stops the whole load.

### ACME intermediates

An intermediate dedicated to an ACME server is an ordinary intermediate whose
policy is [`examples/opa-policies/acme/`](examples/opa-policies/acme/)
(`/v1/data/simple_ca_acme/decision`): it verifies the JWT simple-acme-server
sends with every request, applies the ACME CSR rules of `acme_csr.rego`
(shared with simple-acme-server's order policy) and requires the order and
account URLs as sign `metadata`. simple-ca has no ACME-specific code or
setting: to simple-ca those URLs are two opaque strings.

## Bootstrap CAs

```bash
./simple-ca
```

The first run creates every CA: keys, root certificates, and intermediates
signed by their parents. The CLI flow then signs the spooled CSRs, and queries
OPA for them (see [Authorization with OPA](#authorization-with-opa)): the
policy must be reachable, or the entry stays in the spool (`runtime: "cli"`,
empty `authorization`).

### Certificate keys

A CA's own key is held to the minimum below, because a CA whose key is weak
undermines every certificate it issues, and every CRL it publishes.

| `key_config` | accepted |
|---|---|
| `type: rsa` with `size` | 2048 to 8192 bits |
| `type: ecdsa` with `curve` | `P-256`, `P-384`, `P-521` |

`key_config` is flat and strict: `size` only for `rsa`, `curve` only for
`ecdsa`, and any other field or type refuses the config. The upper bound on
`size` is there because the key is generated at startup, and its cost grows
steeply with the size. `P-224` is refused: it is 112-bit security, below every
current baseline.

The key is stored in `ca.key.pem` as an unencrypted PKCS#8 `PRIVATE KEY`, the
only format the CA reads. On every load the key must be exactly the one
`key_config` describes (same type, same size or curve), or the CA does not
start. There is no in-place re-key: to move, bootstrap a new CA under a new
`ca_id`, have clients trust it, and retire the old one.

The key in a CSR is the policy's to judge: it receives the key as
`csr.public_key` (algorithm, bits, curve, exponent, SPKI hash). Both example
policies refuse RSA below 2048 bits or with an even exponent, P-224, and any
algorithm they have no minimum for, and say so in their `reasons`.

### Revoking

A certificate is revoked at the CA that issued it, on the strength of the
certificate itself. The one endpoint takes either its serial or the certificate,
and an optional reason:

```bash
# by serial: the certificate stored under that serial
curl -sSLf -H "Content-Type: application/json" \
    -d '{"serial": "12345", "reason": "key_compromise"}' \
    -X POST http://localhost:5000/ca/$CA_ID/revoke

# by certificate: the certificate itself, PEM in a JSON body
jq -Rs '{certificate: ., reason: "superseded"}' ${CERTS_DIR}/www.example.com.crt.pem \
  | curl -sSLf -H "Content-Type: application/json" -d @- \
    -X POST http://localhost:5000/ca/$CA_ID/revoke
```

`reason` is one of `unspecified` (the default), `key_compromise`,
`ca_compromise`, `affiliation_changed`, `superseded`,
`cessation_of_operation` and `privilege_withdrawn`. The policy receives it as
`input.reason`, and the CRL entry carries the matching RFC 5280 reason code
(`unspecified` is written as no reason code, as RFC 5280 recommends).
`certificate_hold`, `remove_from_crl` and `aa_compromise` are refused: a hold
would need un-revoking, which this CA does not do.

An intermediate is revoked like any other certificate, at its parent:
`POST /ca/<parent>/revoke` with the intermediate's certificate or serial. The
parent's CRL then lists it, and the intermediate refuses to sign.

| request | refused with |
|---|---|
| payload that is not the documented JSON, both or neither of `serial` and `certificate`, an unknown reason, a serial that is not a canonical positive decimal number (no sign, no leading zeros, at most 40 digits), or a certificate that does not parse | `400 bad_request` |
| a serial no certificate is stored under | `404 not_found` |
| the CA's own certificate | `409 not_revocable` |
| a certificate this CA did not issue | `409 not_revocable` |
| a serial whose file holds a certificate with a different serial | `409 not_revocable` |
| a policy that does not allow it | `403 not_authorized` |
| a policy that cannot be asked | `503 policy_unavailable` |
| a certificate already revoked, once the policy allows the request (the first revocation and its reason stand) | `409 already_revoked` |

A serial names the file to read, so the serial is checked against the
certificate in it: a copy of a certificate under a second name is refused
rather than revoking the copy's name. That matters because the policy is asked
about the certificate -- without the check a policy could be asked about one
certificate and have the CRL name another.

A CA's own certificate is refused before any policy is asked. `x509.Verify`
accepts a self-signed root as a leaf, because the root is in the trust store it
is verified against, so this is its own check rather than a side effect of
verification; without it a CA could publish a CRL revoking itself while still
serving its certificate.

The CRL index (`crl.yml` in the data directory) is the one record of what the
CA revoked: entries accumulate there and are never removed, and
it is checked on the way into the CRL rather than on the way in, so an entry
added by hand cannot be the CA certificate's serial either. **A data directory
whose `crl.yml` already carries the CA's serial will not start**: the CA refuses
to load rather than publish a CRL revoking itself, and the offending entry is
named in the error. Remove it, or hand it to the CA you actually want revoked.
Entries for serials this CA never issued are left alone -- they match no
certificate, so they cannot mislead anyone into distrusting one.

Every entry also carries `revocation_expires_at`, when the revocation stops
mattering: the `notAfter` of the certificate it names, which issuance already
caps at the CA's `notAfter`. RFC 5280 §3.3 keeps an entry on the list until
one regularly scheduled CRL issued after that instant has carried it, so the
entry stays for `clock_skew` plus `crl_ttl` past it; then it leaves the
published CRL, so the list holds the still-relevant revocations rather than
growing with every certificate the CA has ever revoked. It stays in the index.
An entry added by hand has to carry the field too; one that does not is refused
by name rather than kept forever or guessed at, because only the operator knows
when it should end.

`crl.yml` is read as exactly the one sequence the tool writes. An entry appended
under the empty index, or a second YAML document, is refused by name: a plain
YAML read sees only the first document and silently drops whatever follows, and
a revocation that quietly disappeared -- with the index rewritten without it -- is
the one failure a CRL must not have.

### CRL lifetime

`crl_ttl` (minimum `10m`) is how long the CRL this CA publishes stays valid: it
is the window between the `thisUpdate` and the `nextUpdate` of every CRL it
writes. A CRL is rewritten only when it would change -- a revocation was added,
an entry expired, or the published one is not this CA's -- or when less than
half of `crl_ttl` is left before its `nextUpdate`. While the HTTP server runs
it checks every `crl_ttl/4`, so
the CRL a client fetches from `/ca/<ca_id>/crl.pem` never reaches its
`nextUpdate` and a verifier that honours it keeps accepting the certificates
this CA signed. A refresh that fails is logged and retried on the next tick,
which leaves at least one more attempt before the CRL expires. A CLI run checks
the CRL when it loads the CA and after the spool, under the same rule, so a run
that revokes nothing and finds a fresh CRL adds no commit.

Every CRL carries a CRL number: the current time in milliseconds, or one more
than the number of the CRL this CA last published if that is already higher (a
clock that stepped back), so the sequence always rises. A previous CRL that is
missing, unreadable or not signed by this CA is ignored.

The endpoint answers `204 No Content` when the CRL file is missing -- removed by
hand, or simply absent from a restored data directory. A `200` with an empty
body would read to a client as "nothing is revoked", which is the wrong answer
in the one direction that matters.

Shorter `crl_ttl` means the CRL is rewritten more often, and every rewrite is
one commit in the git repository of the data directory. Ten minutes is the floor
for that reason: a rewrite signs a fresh revocation list, writes it and commits
it, so a `crl_ttl` of a few milliseconds buys no fresher list -- it buys a CA
that signs and commits as fast as the CPU allows while nobody is asking for
anything, measured at 67% of one core for `crl_ttl: 4ms` on an otherwise idle
CA. At ten minutes the rewrite is every 2m30s, finer than any client that polls
a CRL, and a `crl_ttl` below the floor is refused in the config report.

### CA lifetime

`validity.not_after` is when the CA's own certificate stops being valid, written
as an absolute ISO 8601 timestamp with a time zone: `2027-10-01T00:00:00Z`. It
is the only statement the configuration makes about the CA's lifetime, and the
load check compares it against the expiry in the certificate.

It is absolute rather than a distance from the moment the tool runs because a
distance is recomputed on every load, and "one month from now" is a different
length in different months. With a declared instant there is nothing to
recompute, so the same data directory and the same configuration load on any
date.

A configuration that outlives its `not_after` is refused when the CA is created
-- the tool will not sign a certificate that is born expired -- but a CA whose
expiry has passed still loads and still publishes its CRL, because what is left
of its issuance has to stay revocable and a tool that refuses to start cannot
revoke anything.

If the configuration names an instant other than the one the certificate
carries, the load refuses and names both, so the date to paste back is in the
error.

### Clock skew

`clock_skew` (default `0s`, maximum `1h`) backdates the `notBefore` of every
certificate this CA signs and the CRL `thisUpdate`, so a verifier whose clock
lags the CA by a few seconds still accepts a freshly issued certificate.

It does not apply to the CA's own certificate, whose window was fixed when it
was signed, and it is not part of the load check: changing it affects what is
issued from then on and nothing else, so it no longer has to be kept stable for
an existing CA.

### Data directory and git

Everything a CA has is under `<data_directory>/<ca_id>/`:

| path | what |
|---|---|
| `ca.key.pem` | the private key, owner-only (see "Key file permissions") |
| `ca.crl.pem` | the CRL served at `/ca/<ca_id>/crl.pem` |
| `data/ca.crt.pem` | the CA certificate |
| `data/crl.yml` | the revocation index the CRL is built from |
| `data/crt/<serial>.crt.pem` | every certificate this CA issued |
| `data/crt/<serial>.metadata.json` | the metadata given when it was signed, when there was any |
| `data/csr/` | the CSR spool of the CLI flow |
| `data/idempotency/` | one record per `Idempotency-Key` still in its window |
| `data/pending-ca/<child>.crt.pem` | a child CA's certificate this CA issued and the child has not published yet |

`data/` is a git repository that is the CA's audit log: **one commit per
operation**, made of the state that matters.

- Every commit records the CA certificate, the revocation index (`crl.yml`)
  and the certificate that operation issued (with its metadata file, and the
  metadata in the commit message), so `git log` is the record of
  what the CA did and `git show <commit>:crt/<serial>.crt.pem` returns any
  certificate exactly as it was issued. An intermediate's certificate is
  committed by its parent, like any certificate the parent issues, and again
  in the intermediate's own repository as its `ca.crt.pem`.
- The commit tree does **not** re-list every certificate the CA has ever
  issued. A certificate stays reachable through the commit that added it, so
  the repository grows with the number of certificates issued, not with its
  square, and issuing stays flat as the directory fills.
- Certificates, CSRs, idempotency records and pending CA certificates on disk
  are the CA's working set:
  `.gitignore` keeps them out of `git status`, and the working directory is
  what the CA serves and reads.

The whole data directory is locked by the running process, so a CLI run and
the HTTP server never write it at the same time.

### Crash-safe intermediate bootstrap

An intermediate is created in steps that span two CAs: the intermediate
writes its key; the parent records the certificate it signs, first as pending
for that child (`data/pending-ca/<child>.crt.pem`) and then in `data/crt/`, in
one commit; the intermediate publishes it as its `ca.crt.pem` and commits it;
the parent drops the pending record. Every file is written to a temporary file,
fsynced and moved into place. If the process stops between two steps, the next start
settles what was left:

- a pending certificate signed for the key the intermediate holds, matching its
  configuration and not revoked is **adopted**: the intermediate publishes it
  and nothing new is issued;
- a pending certificate that cannot be adopted (the key is gone, or the
  configuration changed in between) is **revoked** at the parent with reason
  `superseded`, and a new one is issued.

A certificate the intermediate already published is never touched, so
deleting an intermediate's key and certificate to bootstrap a new CA leaves the
old certificate as it is.

### Key file permissions

A CA key is created readable by its owner only, and refused on load when it is
not. On Unix that is mode `0600` (no group or other bit). On Windows the key file
gets a protected DACL with a single entry for the user running the CA, written
before the key is, and a key file whose DACL grants access to anyone but its
owner or that user -- or has no DACL at all -- is refused, with the `icacls`
line that fixes it in the error.

## HTTP server

`http_server.base_context_path` (optional) serves every route under a path
prefix: with `/pki` the routes become `/pki/ca/<ca_id>/crl.pem` and friends, so
an upstream proxy can forward the full public URI without rewriting it. It must
start with `/`, must not end with `/` and must not contain `..`; unset serves
the bare `/ca/<ca_id>/...` routes.

Without `http_server.tls` the listener speaks plain HTTP: bearer tokens and
issued PEMs travel in cleartext, so keep `listen_address` on a loopback address
or put TLS termination in front. With it, the server speaks TLS 1.2 or later
with `certificate_file` and `private_key_file` (read once, at startup: restart
after renewing them).

`client_ca_file` and `client_auth` add client certificates. `require` refuses a
client without a certificate that chains to `client_ca_file` during the
handshake; `request` verifies one when it is presented and serves the client
anyway. A verified client certificate reaches every policy as
`input.client_certificate` (an `x509view` certificate), so a policy
can tell an ACME server from an operator by certificate instead of, or as well
as, by bearer token.

The server will bind `0.0.0.0` / `::` if you write those addresses out, but
that is an intentional exposure, not a default.

### Timeouts

`http_server.timeout` (required, at most `10m`) bounds a single request: how long the
server waits for the request headers, for the rest of the request, and for the
response to be written, plus how long a kept-alive connection may stay idle. A
client that opens a connection and then stalls is dropped after the timeout
instead of holding it forever.

`policy.timeout` (required, at most `1m`) bounds each policy call, over HTTP and in
the CLI/spool flow: a call that outruns it fails the request instead of
holding it. `http_server.timeout` applies first, so it must be at least as
large as the policy budget. OPA calls also ignore `HTTP_PROXY` /
`HTTPS_PROXY`: the caller `Authorization` value is sent in the OPA JSON body,
so an environment proxy must not be able to intercept it.

A request that exceeds `http_server.timeout` is cut off while the server keeps
working on it: the certificate may still be issued and written to disk, but the
client is no longer there to receive it.

### Graceful shutdown

`SIGINT` and `SIGTERM` stop the accept loop and wait for the requests still in
flight, so a sign request is never interrupted halfway through writing a
certificate; the server exits `0` once they are done. The wait is bounded by the
same `timeout`, which is exactly the budget a request that is still viable has
left. If a request cannot finish within it, the connections are closed forcibly
and the process exits `2`, logging the failure:

```
level=INFO msg="shutting down the http server" graceful_shutdown_timeout=5s
level=INFO msg="http request" method=POST path=/ca/generic/sign status=200 duration=2.03s request_id=550e8400-e29b-41d4-a716-446655440000
level=INFO msg="http server stopped"
```

## Logging

Logs go to stderr as one `key=value` per field, in a single format for the whole
program. `log_level` in `config.yml` picks the minimum level (`debug`, `info`,
`warn`, `error`; `info` by default): `debug` shows every CSR and CA operation,
while `info` and above keep the CA lifecycle, request outcomes and problems.
Denied requests are logged at `warn`, authorization failures and other internal
errors at `error`.

In HTTP mode every record of one request carries the same `request_id`, so the
whole request can be traced together:

```
level=INFO msg="loaded CA" ca_id=generic issuer="CN=Example Root CA"
level=DEBUG msg="loading CSR" ca_id=generic subject="CN=www.example.com" request_id=550e8400-e29b-41d4-a716-446655440000
level=WARN msg="refused signing a CSR" ca_id=generic err="not authorized by the policy" request_id=550e8400-e29b-41d4-a716-446655440000
level=INFO msg="http request" method=POST path=/ca/generic/sign status=403 duration=12.3ms request_id=550e8400-e29b-41d4-a716-446655440000
```

`request_id` is taken from the `X-Request-ID` request header when it is made
of letters, digits and hyphens (a canonical UUID qualifies) and is at most 36
characters; a longer header is refused with a 400. A missing id, or one with
any other character, is replaced by a generated UUID. Whichever id
a request used is returned in the `X-Request-ID` response header, so the client
can correlate its side of the request with the CA's logs. `ca_id` is bound to
the logger of each CA, so records from different CAs stay distinguishable in
the same stream.

## Local use

### Generate csr using openssl

```bash
openssl req \
    -nodes \
    -subj "/CN=www.example.com" \
     -addext "subjectAltName = DNS:www.example.com , DNS:www2.example.com" \
    -addext "extendedKeyUsage = serverAuth, clientAuth" \
    -addext "keyUsage=keyEncipherment" \
    -newkey rsa:2048 \
    -keyout ${KEYS_DIR}/www.example.com.key.pem \
    -out ${CSRPOOL}/www.example.com.csr.pem


openssl req \
    -in ${CSRPOOL}/www.example.com.csr.pem \
    -noout \
    -text
```

### Sign all CSRs and generate new CRL

```bash
./simple-ca
```

`./simple-ca` signs every CSR found in each CA's `data/csr/` spool and refreshes
the CRL. A spooled certificate is valid for one hour from the run (the policy
sees that `not_after`); for any other lifetime use `POST sign`. An entry that fails in a way a retry will not fix -- a request the
policy refuses, an invalid CSR or lifetime -- is moved to
`data/csr/signature-failed/` with the reason in the log line, so a single bad
entry does not block every later run. Entries that fail transiently stay in the
spool and are retried. Directories and non-PEM files in the spool are skipped
without blocking the run.

## Authorization with OPA

Every sign, revoke and read, over HTTP and in the CLI/spool flow, asks the
CA's one OPA policy (`policy.url`, with a per-call `policy.timeout`; see
[Timeouts](#timeouts)). OPA must answer an object:

```json
{"result": {"allow": true, "key_usage": ["digital_signature"], "ext_key_usage": ["server_auth"]}}
{"result": {"allow": false, "reasons": ["lifetime of 90000s exceeds the maximum of 86400s"]}}
```

`allow` is required; `false` is a refusal (`403 not_authorized`), whose
`detail` carries the `reasons` (optional; at most 32 non-empty strings of at
most 512 bytes) so the caller learns what to fix. `key_usage` /
`ext_key_usage` are optional and only valid on an allowed leaf sign; `reasons`
only on a refusal. Anything else fails closed with `503 policy_unavailable`
and an `error` log line: OPA unreachable or over budget, a status other than
`200`, no `result` (what OPA answers for a URL naming no rule), a bare
boolean, a missing `allow`, an unknown key or usage name.

The policy decides on the CSR, before the CA key is used: the certificate is
the CSR's subject and extensions plus what the CA asserts, so the CSR is all
there is to decide on. Go refuses only what is wrong whatever the policy says;
[docs/security.md](docs/security.md) lists the split and the risks each
example rule closes.

### What the policy receives

Every input has `action` (`sign`, `revoke`, `read`, or `list` for the
server-level discovery policy, which gets no `ca` field), `runtime` (`http`,
or `cli` with an empty `authorization` and no `remote_addr`), `remote_addr`,
`authorization` (the request's header), `ca` (`{"id", "parent"}`, `parent`
empty for a root, on per-CA actions) and, when the client presented a verified
TLS certificate, `client_certificate`. Then, per action:

- `sign`: `kind` (`leaf`, or `ca` when the CSR's basicConstraints says cA),
  `csr`, `not_after` (RFC 3339), `lifetime_seconds` and `metadata` (`{}` when
  none, always for the CLI; see "Sign metadata").
- `revoke`: `certificate` and `reason`.
- `read`: `certificate` and its stored `metadata`.

`csr` and `certificate` are built by the [`x509view`](x509view/) package (also
used by simple-acme-server), so a policy is never blind to a field: the full
subject, the public key, every extension with its raw value, every CSR
attribute. Each OID comes with its official name (`""` when unknown):

```json
{
  "pem": "-----BEGIN CERTIFICATE REQUEST-----\n...",
  "subject": {"dn": "CN=www.example.com",
              "attributes": [{"oid": "2.5.4.3", "name": "commonName", "value": "www.example.com", "rdn": 0}]},
  "public_key": {"algorithm": {"oid": "1.2.840.10045.2.1", "name": "ecPublicKey"}, "bits": 256,
                 "curve": {"oid": "1.2.840.10045.3.1.7", "name": "secp256r1"}, "spki_sha256": "8d14..."},
  "signature_algorithm": {"oid": "1.2.840.10045.4.3.2", "name": "ecdsa-with-SHA256"},
  "extensions": [{"oid": "2.5.29.17", "name": "subjectAltName", "critical": false, "raw": "MBaC...",
                  "value": [{"type": "dNSName", "value": "www.example.com"}]}],
  "attributes": [{"oid": "1.2.840.113549.1.9.14", "name": "extensionRequest", "raw": "MUgw..."}]
}
```

Known extensions are decoded into `value` (key identifiers, keyUsage,
subject/issuer alternative names of all nine kinds, basicConstraints
`{"ca", "path_len"}`, certificatePolicies, extKeyUsage, authorityInfoAccess,
TLS feature); a known one that does not decode carries `"malformed": true` and
no `value`. A certificate has `serial` (decimal string), `not_before`,
`not_after` and `issuer` as well.

### Leaf usages

A leaf whose CSR names no keyUsage, respectively no extendedKeyUsage, gets
the policy's `key_usage` / `ext_key_usage`, and none when the policy returns
none. A usage the CSR names always wins. Neither list accepts `cert_sign`,
`crl_sign` or `any`. Key usage names: `digital_signature`,
`content_commitment`, `key_encipherment`, `data_encipherment`,
`key_agreement`, `encipher_only`, `decipher_only`; extended: `server_auth`,
`client_auth`, `code_signing`, `email_protection`, `time_stamping`,
`ocsp_signing`. The example policies return `digital_signature` (plus
`key_encipherment` for RSA) and `server_auth`.

### Idempotent signing

`POST /ca/<ca_id>/sign` honours an `Idempotency-Key` header (1 to 255 printable
ASCII characters). Within the CA's `idempotency_window` (default `24h`), the
same key with the same CSR, `not_after` and metadata answers with the
certificate already issued instead of signing a second one; the same key with
anything else is refused with `422`. A replay asks the policy again, so it is
refused whenever a fresh request would be, and a CA revoked in the meantime
answers `409`. Requests with the same key are served one at a time.

The records live in the CA's data directory (`data/idempotency/`, one small
JSON file per key, outside git), under the CA's lock: they survive a restart
and are removed once their window has passed.

### Example policies

[`examples/opa-policies/`](examples/opa-policies/) has two tested policies
(`make policy-test`):

- `generic/simple_ca.rego` (`/v1/data/simple_ca/decision`): leaves under
  `*.example.com` for the leaf token, subordinate CAs with `path_len: 0` for
  the officer token, revocation and reads by token. A **demo**: the tokens are
  public placeholders (`CHANGE-ME-...`) and `runtime == "cli"` is trusted with
  no token; change both before any real use.
- `acme/` (`/v1/data/simple_ca_acme/decision`): the policy of an
  ACME-dedicated intermediate, see [ACME intermediates](#acme-intermediates).
  `acme_csr.rego` holds the ACME CSR rules shared with simple-acme-server;
  `data.json` the per-CA settings (JWT keys, names, lifetime).

Serve each with its own OPA, so `acme/data.json` sits at the data root:

```bash
docker container run -p 8181:8181 -v $(pwd)/examples/opa-policies/generic:/policies:ro \
    openpolicyagent/opa run --addr 0.0.0.0:8181 --server /policies
docker container run -p 8182:8181 -v $(pwd)/examples/opa-policies/acme:/policies:ro \
    openpolicyagent/opa run --addr 0.0.0.0:8181 --server /policies
```

### What the CA writes into a certificate

A CSR asking for an extension the CA asserts (`authorityKeyIdentifier`,
`cRLDistributionPoints`, `freshestCRL`, `issuerAltName`,
`authorityInfoAccess`, `id-pkix-ocsp-nocheck`, a CT SCT list or the
precertificate poison), or naming one extension twice, is refused with `400`
before the policy is asked. Every other CSR extension is copied as is, except
`subjectKeyIdentifier`: every certificate gets the CA's own (RFC 7093
method 1), an `authorityKeyIdentifier` naming the CA's key, and the CA's
`crl_distribution_points` / `issuing_certificate_urls` when configured.
Configured intermediates are signed from the configuration, not from a CSR,
and carry their parent's URL lists the same way. **Extension allowlisting is
the policy's job**: a policy that allows everything issues whatever the CSR
asks for, within the CA's name constraints and pathLen.

## HTTP API

### Run

```bash
./simple-ca http
```

### Routes

Every CA has the same routes under `/ca/<ca_id>/`:

| route | answer |
|---|---|
| `GET ca.pem` | this CA's certificate |
| `GET chain.pem` | this CA's certificate and its ancestors', without the root (empty for a root) |
| `GET root.pem` | the root this CA chains to |
| `GET crl.pem` | this CA's CRL (`204` when the file is missing); a parent's CRL lists the intermediates it revoked |
| `POST sign` | JSON `{"csr": "<PEM>", "not_after": "<RFC 3339>", "metadata": {"<key>": "<value>", ...} (optional)}`; answers `application/pem-certificate-chain`: the new certificate followed by `chain.pem` |
| `POST revoke` | JSON `{"serial": "<decimal>"}` or `{"certificate": "<PEM>"}`, plus an optional `"reason"`; `202` once in the CRL |
| `GET certificates/<serial>` | JSON record of one certificate this CA issued, see "Certificate records" |

A server-level route lists the active CAs when `http_server.discovery_policy`
is configured (see "CA discovery"):

| route | answer |
|---|---|
| `GET ca/index.json` | JSON `{"certificate_authorities":[...]}`; `403 not_authorized` or `503 policy_unavailable` when the policy refuses or cannot be asked |

Routing is the standard library's `http.ServeMux`: another method on a route
answers `405` with `Allow`, `HEAD` is answered on the `GET` routes, a path that
is not clean is redirected (`301`) and any other path is `404`. Those answers
are plain text; only the handlers answer JSON. A handler that panics answers
`500`.

`not_after` is required: it must be in the future and no later than the CA's
own `notAfter` (a later value is refused, not capped); the policy sees it as
`input.not_after` and `input.lifetime_seconds`. A client that trusts
`root.pem` verifies the answer of `sign` as is.

Every refusal is JSON `{"error": "<code>", "detail": "<what is wrong>"}`.
`sign` answers `400 bad_request` (payload, missing `csr` or `not_after`,
`Idempotency-Key`), `400 invalid_csr`, `400 invalid_lifetime`,
`400 invalid_metadata`, `403 not_authorized` (with the policy's reasons),
`409 ca_revoked` when the CA was revoked by its parent,
`422 idempotency_key_reused`, `503 policy_unavailable` and
`500 internal_error`.

### CA discovery

`GET /ca/index.json` (under `base_context_path` when configured) lists the CAs
this server can issue with right now. It is served only when
`http_server.discovery_policy` is configured; without the block the route is
`404`. The policy is asked once per request with `action: "list"` and the same
base input as the CA policies (`runtime`, `remote_addr`, `authorization` and,
for a verified TLS client, `client_certificate`); no per-CA input is sent. A
deny is `403 not_authorized` with the policy's reasons, an unreachable or
malformed decision is `503 policy_unavailable`, and a CA state that cannot be
read (for example an unreadable revocation index) is `500 internal_error`.

Only CAs whose own certificate is within its validity window and that are not
revoked by an ancestor are listed (`status: "active"`). Discovery says nothing
about what each CA's policy lets a caller sign, revoke or read: those requests
still ask the CA's own policy. CAs are sorted by `id`; the answer is
`Cache-Control: no-store`.

```json
{
  "certificate_authorities": [
    {
      "id": "generic",
      "parent": "root",
      "status": "active",
      "common_name": "Example Issuing CA",
      "key_type": "rsa",
      "not_before": "2026-12-26T00:00:00Z",
      "not_after": "2031-01-01T00:00:00Z",
      "links": {
        "ca_pem": "generic/ca.pem",
        "chain_pem": "generic/chain.pem",
        "root_pem": "generic/root.pem",
        "crl_pem": "generic/crl.pem"
      }
    }
  ]
}
```

`parent` is `null` for a root. The `links` values are relative to the
discovery document's directory, so resolving them against the discovery URL
gives `<base_context_path>/ca/<id>/...` even behind a proxy that rewrites the
public path prefix.

### Sign metadata

`metadata` is an optional JSON object of string keys and string values that
the caller attaches to the certificate: a ticket, an owner, the request it
came from. simple-ca gives it no meaning. It is:

- **bounded**: at most 16 entries; keys of 1 to 64 characters of
  `[a-z0-9_.-]` starting with a letter or a digit; values of at most 1024
  bytes of UTF-8 text without control characters (empty is allowed); at most
  4096 bytes of keys and values together. A repeated key, a value that is not
  a string, or anything else is refused with `400`, before any policy is asked.
- **shown to the sign policy** as `input.metadata`, so a policy can require a
  key, refuse one, or check a value.
- **stored, not certified**: written next to the certificate as
  `data/crt/<serial>.metadata.json` (before the certificate, atomically, so a
  certificate never lacks its metadata) and committed with it; it is never
  written into the certificate.
- **part of the request for `Idempotency-Key`**: a replay must carry the same
  metadata (in any key order), otherwise it is refused with `422`.

### Certificate records

`GET /ca/<ca_id>/certificates/<serial>` (decimal serial) answers, when the
`read` policy allows it:

```json
{
  "serial": "116148005341474726464640606874966390269",
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "metadata": { "ticket": "OPS-1" },
  "not_before": "2026-09-26T18:30:58Z",
  "not_after": "2026-09-26T19:30:58Z",
  "status": "revoked",
  "revoked_at": "2026-09-26T19:00:00Z",
  "revocation_reason": "key_compromise"
}
```

`status` is `valid`, `expired` or `revoked`; `revoked_at` and
`revocation_reason` are only present for `revoked`. The answer is
`Cache-Control: no-store`. A revoked certificate stays `revoked`, with its
reason, after it expires and leaves the CRL: the index keeps every revocation.

Metadata is whatever callers put there, so the policy decides who may read it
(`action: "read"`).

Answers: `400` for a serial that is not a canonical positive decimal number
(no leading zeros, at most 40 digits), `403` when the policy refuses, `404` for a serial this CA never issued, `503` when the policy cannot
be asked. The `404` comes before the policy, as for a revocation by serial:
serials are random 128-bit numbers, and existence alone says nothing the CRL
does not.

```bash
curl -sSLf -H "Authorization: Bearer CHANGE-ME-reader" \
    http://localhost:5000/ca/$CA_ID/certificates/12345 | jq .
```

**From a serial back to the request.** The record is how a certificate leads
back to whatever the caller put in its metadata. The serial is decimal here;
`openssl x509 -noout -serial` prints it in hex (`python3 -c
'print(int("<HEX>", 16))'` converts it). An intermediate reserved for an ACME
server, for instance, requires the order and account URLs in the metadata
through its policy: `jq -r .metadata.acme_order` on the record then gives
the order (simple-acme-server's README shows the same lookup from its database).

### Requests

```bash
openssl req \
    -nodes \
    -subj "/CN=www.example.com" \
    -addext "subjectAltName = DNS:www.example.com , DNS:www2.example.com" \
    -addext "extendedKeyUsage = serverAuth, clientAuth" \
    -addext "keyUsage=keyEncipherment" \
    -newkey rsa:2048 \
    -keyout ${KEYS_DIR}/www.example.com.key.pem \
    -out ${CSR_DIR}/www.example.com.csr.pem

CA_ID=generic

# The example policies expect a bearer token; your own policies may ignore it.
# Use the officer token instead when the CSR requests a subordinate CA.
OPA_TOKEN="CHANGE-ME-leaf-signer"

# Required: the expiry (RFC 3339) in the not_after body field. It must be in
# the future and within the CA's own expiry (400 invalid_lifetime otherwise),
# and the policy judges it (input.not_after, input.lifetime_seconds).
# `date` takes a different relative-time spelling by system: GNU (Linux) uses
# `-d "+2 hours"` and BSD (macOS) uses `-v+2H`. The line below tries the BSD
# spelling first and falls back to the GNU one, so it works on both.
NOT_AFTER=$(date -u -v+2H '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -d '+2 hours' '+%Y-%m-%dT%H:%M:%SZ')

# Optional: metadata stored next to the certificate (see "Sign metadata").
jq -Rs --arg na "${NOT_AFTER}" '{csr: ., not_after: $na, metadata: {ticket: "OPS-1"}}' \
    ${CSR_DIR}/www.example.com.csr.pem \
  | curl \
    -sSLf \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${OPA_TOKEN}" \
    -H "Idempotency-Key: $(uuidgen)" \
    -d @- \
    -X POST \
    -o ${CERTS_DIR}/www.example.com.chain.pem \
    http://localhost:5000/ca/$CA_ID/sign

# Verify the answer against the root.
curl -sSLf -o root.pem http://localhost:5000/ca/$CA_ID/root.pem
openssl verify -CAfile root.pem -untrusted ${CERTS_DIR}/www.example.com.chain.pem \
    ${CERTS_DIR}/www.example.com.chain.pem

# Revoke by serial, with a reason.
curl \
    -sSLf \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${OPA_TOKEN}" \
    -d '{"serial": "12345", "reason": "superseded"}' \
    -X POST \
    http://localhost:5000/ca/$CA_ID/revoke
```

## Go packages

Three packages are public so that other projects (simple-acme-server) reuse
them instead of copying them: [`x509view`](x509view/) (the JSON view of CSRs
and certificates the policies receive), [`strict`](strict/) (JSON decoding that
refuses unknown fields, repeated keys and trailing data) and
[`opaclient`](opaclient/) (the HTTP transport to the OPA decision API; each
project keeps its own input and decision types).

## License

Copyright (C) 2024-2026 Luca Toma.

This program is free software under the GNU General Public License version 3
(`GPL-3.0-only`); see [LICENSE.txt](LICENSE.txt). Licensing is declared once,
for every file, in [REUSE.toml](REUSE.toml), so `reuse lint` passes without a
header in each file.

[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES) reproduces the license, notice and
author files of every Go module linked into the binary on each release target.
It is generated by `scripts/third-party-licenses.sh`, which also refuses any
dependency licensed outside Apache-2.0, BSD-2-Clause, BSD-3-Clause, MIT, ISC
and MPL-2.0; `make licenses-check` fails when the file is stale. The
originality scans are described in [docs/provenance.md](docs/provenance.md).
