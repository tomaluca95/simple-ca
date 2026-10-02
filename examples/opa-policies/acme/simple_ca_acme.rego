# The policy for an ACME-dedicated intermediate: a simple-ca CA that issues
# only through simple-acme-server. Point the CA's policy.url at
# /v1/data/simple_ca_acme/decision. simple-ca stays a generic CA; everything
# ACME-specific about what it signs is decided here, so the CA does not depend
# on the ACME server being right.
#
# data.simple_ca_acme_cas (see data.json) has one entry per ACME intermediate,
# keyed by its simple-ca id (input.ca.id); a CA with no entry is refused
# everything. Each entry holds:
#   issuer, audience   the jwt.issuer / jwt.audience of the simple-acme-server
#                      backend for that CA
#   keys               one entry per jwt.keys kid of that backend: the JWS alg
#                      and the PEM public key (openssl pkey -pubout). The server
#                      signs with a random kid, so list every kid it holds.
#   max_leaf_lifetime  a Go duration, at least the lifetime the ACME order
#                      policy answers
#   dns_suffixes       the names this CA may certify
#   acme_base_url      the server's external_base_url plus base_context_path
package simple_ca_acme

import rego.v1

import data.acme_csr

default decision := {"allow": false}

# A refused sign carries the reasons, which simple-ca returns to
# simple-acme-server; at most 32 reach it.
decision := {"allow": false, "reasons": array.slice(sort(sign_problems), 0, 32)} if {
	input.action == "sign"
	count(sign_problems) > 0
}

# The usages apply when the CSR names none: digitalSignature for every key,
# keyEncipherment for RSA (TLS key transport), and serverAuth.
decision := {"allow": true, "key_usage": key_usage, "ext_key_usage": ["server_auth"]} if {
	input.action == "sign"
	count(sign_problems) == 0
}

decision := {"allow": true} if {
	input.action in {"revoke", "read"}
	authenticated
	not is_ca(input.certificate)
}

key_usage := ["digital_signature", "key_encipherment"] if input.csr.public_key.algorithm.name == "rsaEncryption"

else := ["digital_signature"]

config := data.simple_ca_acme_cas[input.ca.id]

# Risk: anyone reaching the CA's HTTP API signs, revokes or reads. The only
# caller is simple-acme-server, proven by the JWT it sends as
# "Authorization: Bearer <jwt>"; simple-ca checks nothing itself. decode_verify
# checks the signature with the kid's own key and alg, and iss, aud, exp and
# nbf, so a token minted for another CA, or an expired one, fails. The cli
# runtime (a local operator) gets nothing from this policy.
token := substring(input.authorization, count("Bearer "), -1) if startswith(input.authorization, "Bearer ")

key := config.keys[io.jwt.decode(token)[0].kid]

authenticated if {
	input.runtime == "http"
	io.jwt.decode(token)[0].alg == key.alg
	[true, _, _] = io.jwt.decode_verify(token, {
		"cert": key.public_key,
		"alg": key.alg,
		"iss": config.issuer,
		"aud": config.audience,
	})
}

# An unauthenticated caller learns nothing about its request.
sign_problems := {sprintf("CA %s has no entry in simple_ca_acme_cas", [input.ca.id])} if {
	not data.simple_ca_acme_cas[input.ca.id]
} else := {"the request does not carry a valid simple-acme-server token"} if {
	not authenticated
} else := problems

problems contains "simple-acme-server may request leaf certificates only" if input.kind != "leaf" # Risk: an ACME account minting a CA.

problems contains violation if some violation in acme_csr.violations

# Risk: names outside what this CA is meant to certify.
problems contains sprintf("%s is outside the names this CA certifies (%s)", [name, concat(", ", config.dns_suffixes)]) if {
	some name in acme_csr.dns_names
	not name_allowed(name)
}

name_allowed(name) if {
	some suffix in config.dns_suffixes
	endswith(name, suffix)
}

# Risk: a certificate that outlives what the deployment accepts.
problems contains sprintf("certificate lifetime %ds exceeds max_leaf_lifetime %s", [input.lifetime_seconds, config.max_leaf_lifetime]) if {
	input.lifetime_seconds * 1000000000 > time.parse_duration_ns(config.max_leaf_lifetime)
}

problems contains "the certificate lifetime must be positive" if input.lifetime_seconds <= 0

problems contains "metadata must hold exactly acme_order and acme_account, as URLs under acme_base_url" if not metadata_ok

# Risk: a certificate nobody can trace back. The ACME server sends exactly the
# order and the account, as URLs under acme_base_url naming one id each, and
# simple-ca stores them next to the certificate. No other key is accepted.
metadata_ok if {
	object.keys(input.metadata) == {"acme_order", "acme_account"}
	acme_url_ok(input.metadata.acme_order, "/acme/order/")
	acme_url_ok(input.metadata.acme_account, "/acme/acct/")
}

acme_url_ok(url, path) if {
	prefix := concat("", [trim_right(config.acme_base_url, "/"), path])
	startswith(url, prefix)
	regex.match(`^[A-Za-z0-9_-]{1,64}$`, substring(url, count(prefix), -1))
}

# Risk: the ACME server revoking or reading a subordinate CA certificate.
is_ca(certificate) if {
	some extension in certificate.extensions
	extension.name == "basicConstraints"
	extension.value.ca
}
