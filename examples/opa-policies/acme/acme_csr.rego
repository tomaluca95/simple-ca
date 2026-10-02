# The CSR rules for an ACME leaf, shared by simple-ca's ACME policy
# (simple_ca_acme.rego) and simple-acme-server's order policy, which both get
# the CSR as input.csr in the same shape (simple-ca's x509view package).
#
# An ACME order proves control of DNS names and nothing else, and the CA copies
# the CSR's subject and extensions into the certificate verbatim. So the CSR may
# ask for those names and nothing more: every rule below closes one way of
# getting something unvalidated into a certificate. violations holds one
# message per broken rule; simple-acme-server returns them as badCSR.
#
# Go still checks what is not policy: the CSR parses, its signature is valid,
# no extension appears twice or is CA-asserted (simple-ca), and the dNSNames
# are exactly the order's identifiers (simple-acme-server).
package acme_csr

import rego.v1

csr := input.csr

# Risk: a weak or exotic key (factorable RSA, a curve clients reject, an RSA
# modulus so large it is a denial of service for whoever verifies with it).
violations contains "RSA keys must be 2048 to 8192 bits with an odd exponent of at least 3" if {
	csr.public_key.algorithm.name == "rsaEncryption"
	not rsa_key_ok
}

rsa_key_ok if {
	csr.public_key.bits >= 2048
	csr.public_key.bits <= 8192
	csr.public_key.exponent >= 3
	csr.public_key.exponent % 2 == 1
}

violations contains "EC keys must be on P-256 or P-384" if {
	csr.public_key.algorithm.name == "ecPublicKey"
	not ec_curve_ok
}

ec_curve_ok if csr.public_key.curve.name in {"secp256r1", "secp384r1"}

violations contains sprintf("key algorithm %s is not accepted (RSA or EC only)", [csr.public_key.algorithm.oid]) if {
	not csr.public_key.algorithm.name in {"rsaEncryption", "ecPublicKey"}
}

# Risk: a CSR signed with a broken hash (SHA-1, MD5) proves possession less
# than it claims.
signature_algorithms := {
	"sha256WithRSAEncryption", "sha384WithRSAEncryption", "sha512WithRSAEncryption",
	"ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512",
}

violations contains sprintf("signature algorithm %s is not accepted", [csr.signature_algorithm.oid]) if {
	not csr.signature_algorithm.name in signature_algorithms
}

# Risk: subject attributes (O, OU, emailAddress, serialNumber, ...) that ACME
# never validated would be copied into the certificate and trusted by readers.
violations contains sprintf("subject attribute %s is not accepted (common name only)", [attribute.oid]) if {
	some attribute in csr.subject.attributes
	attribute.name != "commonName"
}

violations contains "the subject must hold at most one common name" if {
	count(csr.subject.attributes) > 1
}

# Risk: a common name that is not one of the validated names.
violations contains "the common name must be one of the subjectAltName DNS names" if {
	some attribute in csr.subject.attributes
	attribute.name == "commonName"
	not attribute.value in dns_names
}

dns_names contains name.value if {
	some extension in csr.extensions
	extension.name == "subjectAltName"
	some name in extension.value
	name.type == "dNSName"
}

# Risk: CSR attributes other than the extension request (challengePassword,
# unstructuredName, ...) carry data no part of the issuance looks at.
violations contains sprintf("CSR attribute %s is not accepted", [attribute.oid]) if {
	some attribute in csr.attributes
	attribute.name != "extensionRequest"
}

# Risk: an extension that was never reviewed is copied as is. Only these three
# may be requested; basicConstraints (any value: only leaves are issued) and
# the TLS feature (OCSP must-staple: there is no OCSP responder to staple) are
# refused with the rest.
extension_names := {"subjectAltName", "keyUsage", "extKeyUsage"}

violations contains sprintf("extension %s is not accepted (allowed: subjectAltName, keyUsage, extKeyUsage)", [extension.oid]) if {
	some extension in csr.extensions
	not extension.name in extension_names
}

# Risk: a known extension Go could not decode is copied without anyone knowing
# what it says.
violations contains sprintf("extension %s is malformed", [extension.oid]) if {
	some extension in csr.extensions
	extension.malformed
}

# Risk: names of kinds the order never validated (IP, e-mail, URI, otherName
# such as a UPN for smart-card logon, directoryName, ...).
violations contains sprintf("subjectAltName may hold only DNS names, found %s", [name.type]) if {
	some extension in csr.extensions
	extension.name == "subjectAltName"
	some name in extension.value
	name.type != "dNSName"
}

violations contains "a subjectAltName with at least one DNS name is required" if {
	count(dns_names) == 0
}

# Risk: keyCertSign or cRLSign make the leaf a CA in all but name.
violations contains sprintf("keyUsage %s is not accepted on a leaf", [usage]) if {
	some extension in csr.extensions
	extension.name == "keyUsage"
	some usage in extension.value
	usage in {"keyCertSign", "cRLSign"}
}

# Risk: a purpose that was never validated (code signing, e-mail protection,
# time stamping, smart-card logon, anyExtendedKeyUsage, ...).
violations contains sprintf("extKeyUsage %s is not accepted (allowed: serverAuth, clientAuth)", [usage.oid]) if {
	some extension in csr.extensions
	extension.name == "extKeyUsage"
	some usage in extension.value
	not usage.name in {"serverAuth", "clientAuth"}
}
