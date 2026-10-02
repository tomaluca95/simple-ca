package simple_ca_test

import rego.v1

import data.simple_ca

ext(name, value) := {"oid": "", "name": name, "critical": false, "raw": "", "value": value}

leaf_csr := {
	"subject": {"dn": "CN=www.example.com", "attributes": [{"oid": "2.5.4.3", "name": "commonName", "value": "www.example.com", "rdn": 0}]},
	"public_key": {"algorithm": {"oid": "1.2.840.113549.1.1.1", "name": "rsaEncryption"}, "bits": 2048, "exponent": 65537, "spki_sha256": ""},
	"signature_algorithm": {"oid": "1.2.840.113549.1.1.11", "name": "sha256WithRSAEncryption"},
	"extensions": [
		ext("subjectAltName", [{"type": "dNSName", "value": "www.example.com"}]),
		ext("extKeyUsage", [{"oid": "1.3.6.1.5.5.7.3.1", "name": "serverAuth"}]),
	],
	"attributes": [],
}

ca_csr := json.patch(leaf_csr, [
	{"op": "replace", "path": "/subject/attributes/0/value", "value": "Sub CA"},
	{"op": "replace", "path": "/extensions", "value": [ext("basicConstraints", {"ca": true, "path_len": 0})]},
])

base := {"runtime": "http", "remote_addr": "192.0.2.1:1", "ca": {"id": "generic", "parent": "root"}}

sign(kind, csr, token) := object.union(base, {
	"action": "sign", "kind": kind, "csr": csr, "authorization": concat(" ", ["Bearer", token]),
	"lifetime_seconds": 3600, "not_after": "2030-01-01T00:00:00Z", "metadata": {"ticket": "OPS-1"},
})

leaf_input := sign("leaf", leaf_csr, "CHANGE-ME-leaf-signer")

ca_input := sign("ca", ca_csr, "CHANGE-ME-sub-ca-officer")

allow_with(input_doc, patch) := decision.allow if {
	decision := simple_ca.decision with input as json.patch(input_doc, patch)
}

# A patch that does not apply leaves allow_with undefined, so denied fails
# rather than passing vacuously.
denied(input_doc, patch) if allow_with(input_doc, patch) == false

# A refused sign names what is wrong: one reason contains text.
refused_with(input_doc, patch, text) if {
	decision := simple_ca.decision with input as json.patch(input_doc, patch)
	decision.allow == false
	some reason in decision.reasons
	contains(reason, text)
}

test_leaf_is_allowed_with_the_usages_for_its_key if {
	simple_ca.decision == {"allow": true, "key_usage": ["digital_signature", "key_encipherment"], "ext_key_usage": ["server_auth"]} with input as leaf_input
	ec := json.patch(leaf_input, [{"op": "replace", "path": "/csr/public_key", "value": {"algorithm": {"oid": "1.2.840.10045.2.1", "name": "ecPublicKey"}, "bits": 256, "curve": {"oid": "1.2.840.10045.3.1.7", "name": "secp256r1"}, "spki_sha256": ""}}])
	simple_ca.decision == {"allow": true, "key_usage": ["digital_signature"], "ext_key_usage": ["server_auth"]} with input as ec
}

test_a_root_refuses_a_leaf if refused_with(leaf_input, [{"op": "replace", "path": "/ca/parent", "value": ""}], "signs intermediates only")

# A caller without the token learns only that.
test_leaf_without_the_token_gets_one_reason if {
	decision := simple_ca.decision with input as json.patch(leaf_input, [{"op": "replace", "path": "/authorization", "value": ""}, {"op": "replace", "path": "/lifetime_seconds", "value": 86401}])
	decision == {"allow": false, "reasons": ["the request does not carry a token allowed to sign this kind of certificate"]}
}

test_leaf_from_the_cli_is_allowed if allow_with(leaf_input, [{"op": "replace", "path": "/runtime", "value": "cli"}, {"op": "replace", "path": "/authorization", "value": ""}])

test_leaf_needs_the_leaf_token if refused_with(leaf_input, [{"op": "replace", "path": "/authorization", "value": "Bearer CHANGE-ME-sub-ca-officer"}], "token")

test_leaf_refuses_a_name_outside_the_domain if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/0/value/-", "value": {"type": "dNSName", "value": "evil.example.org"}}], "evil.example.org")

test_leaf_refuses_an_ip_san if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/0/value/-", "value": {"type": "iPAddress", "value": "10.0.0.1"}}], "iPAddress")

test_leaf_refuses_no_san if refused_with(leaf_input, [{"op": "remove", "path": "/csr/extensions/0"}], "no subjectAltName")

test_leaf_refuses_a_cn_outside_the_domain if refused_with(leaf_input, [{"op": "replace", "path": "/csr/subject/attributes/0/value", "value": "evil.example.org"}], "commonName")

test_leaf_refuses_an_email_attribute if refused_with(leaf_input, [{"op": "add", "path": "/csr/subject/attributes/-", "value": {"oid": "1.2.840.113549.1.9.1", "name": "emailAddress", "value": "a@example.com", "rdn": 1}}], "1.2.840.113549.1.9.1")

test_leaf_refuses_an_unknown_extension if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/-", "value": object.union(ext("", null), {"oid": "1.2.3.4"})}], "extension 1.2.3.4")

test_leaf_refuses_a_malformed_extension if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/1/malformed", "value": true}], "could not be decoded")

test_leaf_refuses_cert_sign if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/-", "value": ext("keyUsage", ["digitalSignature", "keyCertSign"])}], "keyCertSign")

test_leaf_refuses_code_signing if refused_with(leaf_input, [{"op": "add", "path": "/csr/extensions/1/value/-", "value": {"oid": "1.3.6.1.5.5.7.3.3", "name": "codeSigning"}}], "1.3.6.1.5.5.7.3.3")

test_leaf_refuses_an_even_rsa_exponent if refused_with(leaf_input, [{"op": "replace", "path": "/csr/public_key/exponent", "value": 65536}], "odd exponent")

test_leaf_refuses_p224 if refused_with(leaf_input, [{"op": "replace", "path": "/csr/public_key", "value": {"algorithm": {"oid": "1.2.840.10045.2.1", "name": "ecPublicKey"}, "bits": 224, "spki_sha256": ""}}], "below the minimum of 256")

test_leaf_refuses_a_weak_key if refused_with(leaf_input, [{"op": "replace", "path": "/csr/public_key/bits", "value": 1024}], "below the minimum of 2048")

test_leaf_refuses_an_unknown_key_algorithm if refused_with(leaf_input, [{"op": "replace", "path": "/csr/public_key/algorithm/name", "value": ""}], "not accepted")

test_leaf_refuses_a_long_lifetime if refused_with(leaf_input, [{"op": "replace", "path": "/lifetime_seconds", "value": 86401}], "lifetime of 86401s exceeds the maximum of 86400s")

test_leaf_refuses_too_much_metadata if refused_with(leaf_input, [{"op": "replace", "path": "/metadata", "value": {sprintf("k%d", [i]): "v" | some i in numbers.range(1, 9)}}], "at most 8")

test_ca_is_allowed if simple_ca.decision == {"allow": true} with input as ca_input

test_ca_needs_the_officer_token if denied(ca_input, [{"op": "replace", "path": "/authorization", "value": "Bearer CHANGE-ME-leaf-signer"}])

test_ca_needs_path_len_zero if {
	refused_with(ca_input, [{"op": "replace", "path": "/csr/extensions/0/value/path_len", "value": 1}], "pathLen 0")
	denied(ca_input, [{"op": "replace", "path": "/csr/extensions/0/value/path_len", "value": null}])
}

test_ca_refuses_a_long_lifetime if denied(ca_input, [{"op": "replace", "path": "/lifetime_seconds", "value": (91 * 24) * 3600}])

leaf_certificate := {"serial": "1", "extensions": []}

ca_certificate := {"serial": "2", "extensions": [ext("basicConstraints", {"ca": true, "path_len": 0})]}

other(action, certificate, token) := object.union(base, {"action": action, "certificate": certificate, "authorization": concat(" ", ["Bearer", token]), "reason": "unspecified", "metadata": {}})

test_revoke if {
	allow_with(other("revoke", leaf_certificate, "CHANGE-ME-leaf-signer"), [])
	allow_with(other("revoke", ca_certificate, "CHANGE-ME-sub-ca-officer"), [])
	denied(other("revoke", ca_certificate, "CHANGE-ME-leaf-signer"), [])
	denied(other("revoke", leaf_certificate, "CHANGE-ME-reader"), [])
}

test_read if {
	allow_with(other("read", leaf_certificate, "CHANGE-ME-reader"), [])
	denied(other("read", leaf_certificate, "CHANGE-ME-leaf-signer"), [])
}

test_an_unknown_action_is_refused if denied(other("delete", leaf_certificate, "CHANGE-ME-sub-ca-officer"), [])
