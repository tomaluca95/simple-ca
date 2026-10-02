# good_csr is the x509view of a real P-256 CSR for www.internal.example with
# keyUsage digitalSignature and extKeyUsage serverAuth (pem and raw values
# trimmed); simple_ca_acme_test and simple-acme-server's tests reuse it.
package acme_csr_test

import rego.v1

import data.acme_csr

good_csr := {
	"subject": {"dn": "CN=www.internal.example", "attributes": [{"oid": "2.5.4.3", "name": "commonName", "value": "www.internal.example", "rdn": 0}]},
	"public_key": {"algorithm": {"oid": "1.2.840.10045.2.1", "name": "ecPublicKey"}, "bits": 256, "curve": {"oid": "1.2.840.10045.3.1.7", "name": "secp256r1"}, "spki_sha256": "8d14"},
	"signature_algorithm": {"oid": "1.2.840.10045.4.3.2", "name": "ecdsa-with-SHA256"},
	"extensions": [
		{"oid": "2.5.29.17", "name": "subjectAltName", "critical": false, "raw": "", "value": [{"type": "dNSName", "value": "www.internal.example"}]},
		{"oid": "2.5.29.15", "name": "keyUsage", "critical": true, "raw": "", "value": ["digitalSignature"]},
		{"oid": "2.5.29.37", "name": "extKeyUsage", "critical": false, "raw": "", "value": [{"oid": "1.3.6.1.5.5.7.3.1", "name": "serverAuth"}]},
	],
	"attributes": [{"oid": "1.2.840.113549.1.9.14", "name": "extensionRequest", "raw": ""}],
}

violations(patch) := found if {
	found := acme_csr.violations with input as {"csr": json.patch(good_csr, patch)}
}

refused(patch) if count(violations(patch)) > 0

rsa_key(bits, exponent) := [{"op": "replace", "path": "/public_key", "value": {"algorithm": {"oid": "1.2.840.113549.1.1.1", "name": "rsaEncryption"}, "bits": bits, "exponent": exponent, "spki_sha256": ""}}]

add_extension(name, value) := [{"op": "add", "path": "/extensions/-", "value": {"oid": "1.2.3", "name": name, "critical": false, "raw": "", "value": value}}]

test_a_good_csr_passes if count(violations([])) == 0

test_an_empty_subject_passes if count(violations([{"op": "replace", "path": "/subject/attributes", "value": []}])) == 0

test_rsa_2048_passes if count(violations(rsa_key(2048, 65537))) == 0

test_short_rsa_is_refused if refused(rsa_key(1024, 65537))

test_huge_rsa_is_refused if refused(rsa_key(16384, 65537))

test_even_exponent_is_refused if refused(rsa_key(2048, 65536))

test_p521_is_refused if refused([{"op": "replace", "path": "/public_key/curve", "value": {"oid": "1.3.132.0.35", "name": "secp521r1"}}])

test_missing_curve_is_refused if refused([{"op": "remove", "path": "/public_key/curve"}])

test_ed25519_is_refused if refused([{"op": "replace", "path": "/public_key/algorithm", "value": {"oid": "1.3.101.112", "name": "Ed25519"}}])

test_sha1_signature_is_refused if refused([{"op": "replace", "path": "/signature_algorithm", "value": {"oid": "1.2.840.10045.4.1", "name": "ecdsa-with-SHA1"}}])

test_an_organization_is_refused if refused([{"op": "add", "path": "/subject/attributes/-", "value": {"oid": "2.5.4.10", "name": "organizationName", "value": "Evil", "rdn": 1}}])

test_an_unknown_attribute_is_refused if refused([{"op": "add", "path": "/subject/attributes/-", "value": {"oid": "1.2.3.4", "name": "", "value": "x", "rdn": 1}}])

test_two_common_names_are_refused if refused([{"op": "add", "path": "/subject/attributes/-", "value": {"oid": "2.5.4.3", "name": "commonName", "value": "www.internal.example", "rdn": 1}}])

test_a_common_name_outside_the_sans_is_refused if refused([{"op": "replace", "path": "/subject/attributes/0/value", "value": "other.internal.example"}])

test_a_challenge_password_is_refused if refused([{"op": "add", "path": "/attributes/-", "value": {"oid": "1.2.840.113549.1.9.7", "name": "challengePassword", "raw": ""}}])

test_basic_constraints_is_refused if refused(add_extension("basicConstraints", {"ca": false, "path_len": null}))

test_must_staple_is_refused if refused(add_extension("tlsfeature", [{"value": 5, "name": "status_request"}]))

test_an_unknown_extension_is_refused if refused(add_extension("", null))

test_a_malformed_extension_is_refused if refused([{"op": "add", "path": "/extensions/1/malformed", "value": true}])

test_an_ip_san_is_refused if refused([{"op": "add", "path": "/extensions/0/value/-", "value": {"type": "iPAddress", "value": "10.0.0.1"}}])

test_an_other_name_san_is_refused if refused([{"op": "add", "path": "/extensions/0/value/-", "value": {"type": "otherName", "value": "admin@corp", "oid": {"oid": "1.3.6.1.4.1.311.20.2.3", "name": "szOID_NT_PRINCIPAL_NAME"}}}])

test_no_dns_name_is_refused if refused([{"op": "remove", "path": "/extensions/0"}, {"op": "replace", "path": "/subject/attributes", "value": []}])

test_key_cert_sign_is_refused if refused([{"op": "add", "path": "/extensions/1/value/-", "value": "keyCertSign"}])

test_code_signing_is_refused if refused([{"op": "add", "path": "/extensions/2/value/-", "value": {"oid": "1.3.6.1.5.5.7.3.3", "name": "codeSigning"}}])

test_an_unnamed_purpose_is_refused if refused([{"op": "add", "path": "/extensions/2/value/-", "value": {"oid": "1.2.3.4", "name": ""}}])
