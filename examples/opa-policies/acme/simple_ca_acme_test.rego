# The two P-256 keys below are throwaway keys generated for these tests only.
package simple_ca_acme_test

import rego.v1

import data.acme_csr_test.good_csr
import data.simple_ca_acme

server_jwk := {"kty": "EC", "crv": "P-256", "x": "VSKVtjRPBmKmhaw7oOIbokfynE2-JK0TF9J24eW2ZVc", "y": "-lC0F_k4UHhAsJWe_5DWCy6Sg_oWVWG_wXdzloCrk48", "d": "xqbTv2IbBsHw1zxCugdvuutjjJCNnSrbsIrram0C8mM"}

stranger_jwk := {"kty": "EC", "crv": "P-256", "x": "HjKM9w9jcR2GhNvUYfh4kchvc4AZC7rKPF9PQyyCdYQ", "y": "Ja5P5RERFfb9OqFZLnAt5cmh0f7zFzxXSBorwjKxvkU", "d": "wL3ucCRYzNTJoR9UfPbwUkA0xdJXVrveRIn50UEF2CQ"}

fixture_config := {
	"issuer": "simple-acme-server",
	"audience": "simple-ca/acme_ecdsa",
	"keys": {"kid-1": {"alg": "ES256", "public_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVSKVtjRPBmKmhaw7oOIbokfynE2+\nJK0TF9J24eW2ZVf6ULQX+ThQeECwlZ7/kNYLLpKD+hZVYb/Bd3OWgKuTjw==\n-----END PUBLIC KEY-----\n"}},
	"max_leaf_lifetime": "336h",
	"dns_suffixes": [".internal.example"],
	"acme_base_url": "https://acme.example.com/",
}

# acme_ecdsa is the CA under test; acme_rsa is another ACME intermediate.
fixture_cas := {
	"acme_ecdsa": fixture_config,
	"acme_rsa": object.union(fixture_config, {"audience": "simple-ca/acme_rsa"}),
}

now_s := time.now_ns() / 1000000000

claims := {"iss": "simple-acme-server", "aud": "simple-ca/acme_ecdsa", "iat": now_s - 30, "nbf": now_s - 30, "exp": now_s + 90}

bearer(payload, jwk, kid) := concat(" ", ["Bearer", io.jwt.encode_sign({"alg": "ES256", "kid": kid, "typ": "JWT"}, payload, jwk)])

good_auth := bearer(claims, server_jwk, "kid-1")

sign_input := {
	"action": "sign",
	"runtime": "http",
	"remote_addr": "127.0.0.1:1",
	"authorization": good_auth,
	"ca": {"id": "acme_ecdsa", "parent": "root"},
	"kind": "leaf",
	"csr": good_csr,
	"lifetime_seconds": 335 * 3600,
	"metadata": {
		"acme_order": "https://acme.example.com/acme/order/Ab3_-x9QzLmN0pR2sT4uVw",
		"acme_account": "https://acme.example.com/acme/acct/Zy8_-w7PxKjM1oQ3rS5tUv",
	},
}

sign_decision(patch) := decision if {
	decision := simple_ca_acme.decision with input as json.patch(sign_input, patch) with data.simple_ca_acme_cas as fixture_cas
}

allowed(patch) if sign_decision(patch).allow == true

# A refused sign names what is wrong: one reason contains text.
denied(patch, text) if {
	decision := sign_decision(patch)
	decision.allow == false
	some reason in decision.reasons
	contains(reason, text)
}

no_token := "the request does not carry a valid simple-acme-server token"

auth(token) := [{"op": "replace", "path": "/authorization", "value": token}]

test_sign_allows_a_leaf_from_the_server if {
	sign_decision([]) == {"allow": true, "key_usage": ["digital_signature"], "ext_key_usage": ["server_auth"]}
}

# A caller without a valid token learns only that, whatever else is wrong.
test_sign_without_a_token_gets_one_reason if {
	sign_decision(array.concat(auth(""), [{"op": "replace", "path": "/lifetime_seconds", "value": 999 * 3600}])) == {"allow": false, "reasons": [no_token]}
}

test_sign_refuses_without_a_token if denied(auth(""), no_token)

test_sign_refuses_another_key if denied(auth(bearer(claims, stranger_jwk, "kid-1")), no_token)

test_sign_refuses_an_unknown_kid if denied(auth(bearer(claims, server_jwk, "kid-2")), no_token)

test_sign_refuses_the_other_acme_ca if denied(auth(bearer(object.union(claims, {"aud": "simple-ca/acme_rsa"}), server_jwk, "kid-1")), no_token)

test_sign_refuses_another_issuer if denied(auth(bearer(object.union(claims, {"iss": "someone"}), server_jwk, "kid-1")), no_token)

test_sign_refuses_an_expired_token if denied(auth(bearer(object.union(claims, {"exp": now_s - 5}), server_jwk, "kid-1")), no_token)

test_sign_refuses_a_ca_without_an_entry if denied([{"op": "replace", "path": "/ca/id", "value": "generic"}], "CA generic has no entry in simple_ca_acme_cas")

test_sign_refuses_the_cli_runtime if denied([{"op": "replace", "path": "/runtime", "value": "cli"}], no_token)

test_sign_refuses_a_ca_certificate if denied([{"op": "replace", "path": "/kind", "value": "ca"}], "leaf certificates only")

test_sign_refuses_a_csr_violation if denied([{"op": "add", "path": "/csr/extensions/2/value/-", "value": {"oid": "1.3.6.1.5.5.7.3.3", "name": "codeSigning"}}], "extKeyUsage 1.3.6.1.5.5.7.3.3")

test_sign_refuses_a_name_outside_the_suffixes if denied([{"op": "add", "path": "/csr/extensions/0/value/-", "value": {"type": "dNSName", "value": "evil.example.org"}}], "evil.example.org is outside the names this CA certifies (.internal.example)")

test_sign_refuses_a_lifetime_over_the_cap if denied([{"op": "replace", "path": "/lifetime_seconds", "value": 337 * 3600}], "certificate lifetime 1213200s exceeds max_leaf_lifetime 336h")

test_sign_refuses_missing_metadata if denied([{"op": "remove", "path": "/metadata/acme_account"}], "metadata must hold")

test_sign_refuses_extra_metadata if denied([{"op": "add", "path": "/metadata/note", "value": "x"}], "metadata must hold")

test_sign_refuses_an_order_of_another_server if denied([{"op": "replace", "path": "/metadata/acme_order", "value": "https://evil.example/acme/order/x"}], "metadata must hold")

test_sign_refuses_an_order_url_with_a_path if denied([{"op": "replace", "path": "/metadata/acme_order", "value": "https://acme.example.com/acme/order/a/b"}], "metadata must hold")

leaf_certificate := {"serial": "1", "extensions": []}

ca_certificate := {"serial": "2", "extensions": [{"oid": "2.5.29.19", "name": "basicConstraints", "critical": true, "raw": "", "value": {"ca": true, "path_len": 0}}]}

other_input(action, certificate) := {"action": action, "runtime": "http", "authorization": good_auth, "ca": {"id": "acme_ecdsa", "parent": "root"}, "certificate": certificate, "reason": "key_compromise", "metadata": {}}

decides(action, certificate, token) := decision if {
	decision := simple_ca_acme.decision with input as object.union(other_input(action, certificate), {"authorization": token})
		with data.simple_ca_acme_cas as fixture_cas
}

test_revoke_and_read_a_leaf if {
	decides("revoke", leaf_certificate, good_auth) == {"allow": true}
	decides("read", leaf_certificate, good_auth) == {"allow": true}
}

test_revoke_and_read_refuse_a_ca_certificate if {
	decides("revoke", ca_certificate, good_auth) == {"allow": false}
	decides("read", ca_certificate, good_auth) == {"allow": false}
}

test_revoke_refuses_a_stranger if decides("revoke", leaf_certificate, bearer(claims, stranger_jwk, "kid-1")) == {"allow": false}

test_an_unknown_action_is_refused if decides("delete", leaf_certificate, good_auth) == {"allow": false}
