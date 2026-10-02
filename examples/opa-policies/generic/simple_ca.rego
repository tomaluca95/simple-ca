# A generic policy for every simple-ca CA that is not ACME-dedicated: point
# each CA's policy.url at /v1/data/simple_ca/decision. simple-ca asks it about
# every sign (input.kind "leaf" or "ca"), revoke and read (input.action), and
# refuses unless the answer is {"allow": true, ...}. A refused sign carries
# "reasons", which simple-ca returns to the caller. The input is described in
# README.md, "OPA policy".
#
# simple-ca itself refuses only what is wrong whatever the policy: a CSR that
# does not parse or whose signature fails, an extension the CA asserts
# (authorityKeyIdentifier, CRL/AIA locations, CT markers) or one that appears
# twice, a CA request beyond its pathLen, a not_after past the CA's own.
# Everything else, key strength and the usages a leaf gets included, is
# decided here.
package simple_ca

import rego.v1

default decision := {"allow": false}

decision := sign_decision if input.action == "sign"

decision := {"allow": true} if {
	input.action == "revoke"
	revoke_allowed
}

decision := {"allow": true} if {
	input.action == "read"
	bearer(reader_token)
}

# At most 32 reasons reach simple-ca, which refuses an answer with more.
sign_decision := {"allow": false, "reasons": array.slice(sort(sign_problems), 0, 32)} if count(sign_problems) > 0

# The usages apply to a leaf whose CSR names none: digitalSignature for every
# key, keyEncipherment for RSA (TLS key transport), and serverAuth.
sign_decision := {"allow": true, "key_usage": leaf_key_usage, "ext_key_usage": ["server_auth"]} if {
	count(sign_problems) == 0
	input.kind == "leaf"
}

sign_decision := {"allow": true} if {
	count(sign_problems) == 0
	input.kind == "ca"
}

leaf_key_usage := ["digital_signature", "key_encipherment"] if csr.public_key.algorithm.name == "rsaEncryption"

else := ["digital_signature"]

# A caller without the right token learns nothing about its request.
sign_problems := {"the request does not carry a token allowed to sign this kind of certificate"} if {
	not signer_for(input.kind)
} else := leaf_problems if {
	input.kind == "leaf"
} else := ca_problems if {
	input.kind == "ca"
}

signer_for("leaf") if leaf_signer

signer_for("ca") if officer

# Demo placeholders: change them before any real deployment.
leaf_token := "CHANGE-ME-leaf-signer"

officer_token := "CHANGE-ME-sub-ca-officer"

reader_token := "CHANGE-ME-reader"

bearer(token) if {
	input.runtime == "http"
	input.authorization == concat(" ", ["Bearer", token])
}

# Demo only: the cli/spool path is a trusted local operator. Remove the cli
# rules (or require a token for "cli" too) on a shared host.
leaf_signer if input.runtime == "cli"

leaf_signer if bearer(leaf_token)

officer if input.runtime == "cli"

officer if bearer(officer_token)

csr := input.csr

extension(name) := [e | some e in csr.extensions; e.name == name]

# Risk, both kinds: an extension nobody reviewed, or one Go could not decode,
# copied into the certificate as is.
extension_problems(allowed) := {sprintf("extension %s is not allowed", [e.oid]) | some e in csr.extensions; not e.name in allowed} | {sprintf("extension %s could not be decoded", [e.oid]) | some e in csr.extensions; e.malformed}

# Risk, both kinds: a weak key. An algorithm missing from the table has no
# minimum and is refused; P-224 (224 bits) falls below the EC minimum.
min_key_bits := {"rsaEncryption": 2048, "ecPublicKey": 256, "Ed25519": 256}

key_problems contains sprintf("key algorithm %s is not accepted", [csr.public_key.algorithm.oid]) if {
	not min_key_bits[csr.public_key.algorithm.name]
}

key_problems contains sprintf("a %s key of %d bits is below the minimum of %d", [csr.public_key.algorithm.name, csr.public_key.bits, minimum]) if {
	minimum := min_key_bits[csr.public_key.algorithm.name]
	csr.public_key.bits < minimum
}

key_problems contains "RSA keys must be at most 8192 bits with an odd exponent of at least 3" if {
	csr.public_key.algorithm.name == "rsaEncryption"
	not rsa_shape_ok
}

rsa_shape_ok if {
	csr.public_key.bits <= 8192
	csr.public_key.exponent >= 3
	csr.public_key.exponent % 2 == 1
}

# Risk, leaves: a certificate that outlives its use.
max_leaf_seconds := 24 * 3600

leaf_problems := ((((((extension_problems({"subjectAltName", "keyUsage", "extKeyUsage", "basicConstraints"}) | key_problems) | leaf_subject_problems) | leaf_name_problems) | leaf_usage_problems) | metadata_problems) | lifetime_problems(max_leaf_seconds)) | root_problems

# Risk: a root signing leaves, which keeps its key online for everyday work.
root_problems contains "this CA is a root and signs intermediates only" if input.ca.parent == ""

lifetime_problems(max_seconds) := {sprintf("lifetime of %ds exceeds the maximum of %ds", [input.lifetime_seconds, max_seconds])} if {
	input.lifetime_seconds > max_seconds
} else := set()

# Risk: subject attributes (emailAddress, serialNumber, ...) nobody validated.
leaf_subject_attributes := {"commonName", "countryName", "localityName", "stateOrProvinceName", "organizationName", "organizationalUnitName"}

leaf_subject_problems contains sprintf("subject attribute %s is not allowed", [attribute.oid]) if {
	some attribute in csr.subject.attributes
	not attribute.name in leaf_subject_attributes
}

leaf_subject_problems contains sprintf("commonName %q is outside *.example.com", [attribute.value]) if {
	some attribute in csr.subject.attributes
	attribute.name == "commonName"
	not dns_name_allowed(attribute.value)
}

# Risk: names outside the domain this CA is for, and SAN kinds (IP, e-mail,
# URI, otherName, directoryName) a DNS check cannot see. An empty name list
# must not pass vacuously.
dns_name_allowed(name) if glob.match("*.example.com", ["."], name)

sans := [name | some e in extension("subjectAltName"); some name in e.value]

leaf_name_problems contains "the CSR names no subjectAltName" if count(sans) == 0

leaf_name_problems contains sprintf("subjectAltName %s %q is not allowed (dNSName under *.example.com only)", [name.type, name.value]) if {
	some name in sans
	not san_allowed(name)
}

san_allowed(name) if {
	name.type == "dNSName"
	dns_name_allowed(name.value)
}

# Risk: a leaf that signs certificates or CRLs, or a purpose nobody approved.
leaf_usage_problems contains sprintf("keyUsage %s is not allowed on a leaf", [usage]) if {
	some e in extension("keyUsage")
	some usage in e.value
	usage in {"keyCertSign", "cRLSign"}
}

leaf_usage_problems contains sprintf("extKeyUsage %s is not allowed (serverAuth or clientAuth only)", [usage.oid]) if {
	some e in extension("extKeyUsage")
	some usage in e.value
	not usage.name in {"serverAuth", "clientAuth"}
}

# Risk: unbounded caller data stored beside the certificate. simple-ca already
# bounds it (16 entries, keys of [a-z0-9_.-], values of 1024 bytes); this
# example is tighter. A dedicated CA can require keys instead.
metadata_problems contains "at most 8 metadata entries are allowed" if count(input.metadata) > 8

metadata_problems contains sprintf("metadata %s is longer than 256 bytes", [key]) if {
	some key, value in input.metadata
	count(value) > 256
}

# Risk, subordinate CAs: a CA that can mint further CAs or lives too long.
max_ca_seconds := (90 * 24) * 3600

ca_problems := ((extension_problems({"basicConstraints", "keyUsage", "subjectAltName", "nameConstraints", "extKeyUsage"}) | key_problems) | path_len_problems) | lifetime_problems(max_ca_seconds)

path_len_problems contains "a subordinate CA must have basicConstraints pathLen 0" if {
	not extension("basicConstraints")[0].value.path_len == 0
}

# Risk: anyone revoking. A leaf may be revoked by either token, a CA
# certificate only by an officer.
is_ca(certificate) if {
	some e in certificate.extensions
	e.name == "basicConstraints"
	e.value.ca
}

revoke_allowed if officer

revoke_allowed if {
	leaf_signer
	not is_ca(input.certificate)
}
