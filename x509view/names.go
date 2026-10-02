package x509view

import "strconv"

// names maps a dotted OID to its official name: the ASN.1 descriptor of the
// RFC or registry that defines it, without the "id-xx-" prefix. One table
// serves subject attributes, CSR attributes, extensions, extended key
// usages, otherName types, access methods, policies, key and signature
// algorithms and curves, because an OID names one thing only. An OID that is
// not here gets an empty name: it is still shown, by number.
var names = func() map[string]string {
	table := map[string]string{}
	for _, arc := range nameArcs {
		for leaf, name := range arc.leaves {
			table[arc.prefix+"."+strconv.Itoa(leaf)] = name
		}
	}
	return table
}()

// nameArcs lists the names under each arc, keyed by the last OID component.
var nameArcs = []struct {
	prefix string
	leaves map[int]string
}{
	// Attribute types of X.520, RFC 4519 and RFC 5280 (subject and issuer).
	{"2.5.4", map[int]string{
		3: "commonName", 4: "surname", 5: "serialNumber", 6: "countryName",
		7: "localityName", 8: "stateOrProvinceName", 9: "streetAddress",
		10: "organizationName", 11: "organizationalUnitName", 12: "title",
		13: "description", 15: "businessCategory", 17: "postalCode", 41: "name",
		42: "givenName", 43: "initials", 44: "generationQualifier",
		45: "x500UniqueIdentifier", 46: "dnQualifier", 65: "pseudonym",
		97: "organizationIdentifier",
	}},
	{"0.9.2342.19200300.100.1", map[int]string{1: "uid", 25: "domainComponent"}},
	// EV jurisdiction attributes (CA/Browser Forum, Microsoft arc).
	{"1.3.6.1.4.1.311.60.2.1", map[int]string{
		1: "jurisdictionLocalityName", 2: "jurisdictionStateOrProvinceName", 3: "jurisdictionCountryName",
	}},
	// PKCS #9 (RFC 2985): the emailAddress attribute and the CSR attributes.
	{"1.2.840.113549.1.9", map[int]string{
		1: "emailAddress", 2: "unstructuredName", 7: "challengePassword",
		8: "unstructuredAddress", 14: "extensionRequest",
	}},

	// Certificate extensions of RFC 5280 (id-ce).
	{"2.5.29", map[int]string{
		9: "subjectDirectoryAttributes", 14: "subjectKeyIdentifier", 15: "keyUsage",
		16: "privateKeyUsagePeriod", 17: "subjectAltName", 18: "issuerAltName",
		19: "basicConstraints", 30: "nameConstraints", 31: "cRLDistributionPoints",
		32: "certificatePolicies", 33: "policyMappings", 35: "authorityKeyIdentifier",
		36: "policyConstraints", 37: "extKeyUsage", 46: "freshestCRL", 54: "inhibitAnyPolicy",
	}},
	// Private extensions (id-pe) of RFC 5280, RFC 3739 and RFC 7633.
	{"1.3.6.1.5.5.7.1", map[int]string{
		1: "authorityInfoAccess", 3: "qcStatements", 11: "subjectInfoAccess", 24: "tlsfeature",
	}},
	// Certificate Transparency (RFC 6962).
	{"1.3.6.1.4.1.11129.2.4", map[int]string{
		2: "signedCertificateTimestampList", 3: "precertificatePoison", 4: "precertificateSigning",
	}},
	// Vendor extensions seen in the wild.
	{"2.16.840.1.113730.1", map[int]string{1: "netscape-cert-type"}},
	{"1.3.6.1.4.1.311.21", map[int]string{
		7: "szOID_CERTIFICATE_TEMPLATE", 10: "szOID_APPLICATION_CERT_POLICIES",
	}},

	// Extended key usages (id-kp) of RFC 5280 and RFC 4945.
	{"2.5.29.37", map[int]string{0: "anyExtendedKeyUsage"}},
	{"1.3.6.1.5.5.7.3", map[int]string{
		1: "serverAuth", 2: "clientAuth", 3: "codeSigning", 4: "emailProtection",
		5: "ipsecEndSystem", 6: "ipsecTunnel", 7: "ipsecUser", 8: "timeStamping",
		9: "OCSPSigning", 17: "ipsecIKE",
	}},
	// Kerberos PKINIT (RFC 4556): the otherName type and two key usages.
	{"1.3.6.1.5.2", map[int]string{2: "pkinit-san"}},
	{"1.3.6.1.5.2.3", map[int]string{4: "pkinit-KPClientAuth", 5: "pkinit-KPKdc"}},
	// Microsoft: the enrollment type extension, smart card logon key usage
	// and principal name otherName.
	{"1.3.6.1.4.1.311.20.2", map[int]string{
		2: "szOID_KP_SMARTCARD_LOGON", 3: "szOID_NT_PRINCIPAL_NAME",
	}},
	{"1.3.6.1.4.1.311.20", map[int]string{2: "szOID_ENROLL_CERTTYPE_EXTENSION"}},
	{"1.3.6.1.4.1.311.10.3", map[int]string{4: "szOID_EFS_CRYPTO"}},

	// otherName types (id-on) of RFC 6120, RFC 4043, RFC 4985 and RFC 8398.
	{"1.3.6.1.5.5.7.8", map[int]string{
		3: "xmppAddr", 4: "permanentIdentifier", 7: "dnsSRV", 9: "SmtpUTF8Mailbox",
	}},
	// Access methods (id-ad) of RFC 5280, and OCSP no-check (RFC 6960).
	{"1.3.6.1.5.5.7.48", map[int]string{1: "ocsp", 2: "caIssuers"}},
	{"1.3.6.1.5.5.7.48.1", map[int]string{5: "ocsp-nocheck"}},

	// Certificate policies of RFC 5280 and the CA/Browser Forum.
	{"2.5.29.32", map[int]string{0: "anyPolicy"}},
	{"2.23.140.1", map[int]string{1: "ev-guidelines"}},
	{"2.23.140.1.2", map[int]string{1: "domain-validated", 2: "organization-validated", 3: "individual-validated"}},

	// Public key and signature algorithms (RFC 3279, RFC 4055, RFC 5480,
	// RFC 5758, RFC 8410, RFC 9881) and named curves (SEC 2).
	{"1.2.840.113549.1.1", map[int]string{
		1: "rsaEncryption", 4: "md5WithRSAEncryption", 5: "sha1WithRSAEncryption",
		10: "RSASSA-PSS", 11: "sha256WithRSAEncryption", 12: "sha384WithRSAEncryption",
		13: "sha512WithRSAEncryption", 14: "sha224WithRSAEncryption",
	}},
	{"1.2.840.10040.4", map[int]string{1: "dsa", 3: "dsa-with-sha1"}},
	{"1.2.840.10045.2", map[int]string{1: "ecPublicKey"}},
	{"1.2.840.10045.4", map[int]string{1: "ecdsa-with-SHA1"}},
	{"1.2.840.10045.4.3", map[int]string{
		1: "ecdsa-with-SHA224", 2: "ecdsa-with-SHA256", 3: "ecdsa-with-SHA384", 4: "ecdsa-with-SHA512",
	}},
	{"1.3.101", map[int]string{110: "X25519", 111: "X448", 112: "Ed25519", 113: "Ed448"}},
	{"2.16.840.1.101.3.4.3", map[int]string{
		2: "dsa-with-sha256", 17: "ml-dsa-44", 18: "ml-dsa-65", 19: "ml-dsa-87",
	}},
	{"1.2.840.10045.3.1", map[int]string{1: "secp192r1", 7: "secp256r1"}},
	{"1.3.132.0", map[int]string{10: "secp256k1", 33: "secp224r1", 34: "secp384r1", 35: "secp521r1"}},
}
