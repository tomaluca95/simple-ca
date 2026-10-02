// Package x509view turns a CSR or a certificate into the document an OPA
// policy reads. Nothing is left out: every subject attribute, every
// extension (with its raw DER, decoded too when it is a known one), every
// CSR attribute, the key and both algorithms. Every OID is given by number
// and by its official name (empty when unknown), so a policy can match
// either and an unexpected one is never invisible.
package x509view

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"time"
)

// OID is an object identifier by number and by official name.
type OID struct {
	OID  string `json:"oid"`
	Name string `json:"name"`
}

func oid(id asn1.ObjectIdentifier) OID {
	return OID{OID: id.String(), Name: names[id.String()]}
}

// Attribute is one attribute of a distinguished name. RDN is the index of
// the relative distinguished name it belongs to, so a multi-valued RDN shows
// as several attributes with the same index.
type Attribute struct {
	OID
	Value string `json:"value"`
	RDN   int    `json:"rdn"`
}

// Name is a distinguished name: its RFC 4514 string and every attribute.
type Name struct {
	DN         string      `json:"dn"`
	Attributes []Attribute `json:"attributes"`
}

// PublicKey is the subject public key. Bits is the RSA modulus or the curve
// size; Curve is set for EC keys, Exponent for RSA keys.
type PublicKey struct {
	Algorithm OID    `json:"algorithm"`
	Bits      int    `json:"bits"`
	Curve     *OID   `json:"curve,omitempty"`
	Exponent  int    `json:"exponent,omitempty"`
	SHA256    string `json:"spki_sha256"`
}

// Extension is one extension. Raw is its DER value in base64. Value is the
// decoded value of a known extension (see decoders); Malformed is true when
// a known extension does not decode, and a policy must then refuse.
type Extension struct {
	OID
	Critical  bool   `json:"critical"`
	Raw       string `json:"raw"`
	Value     any    `json:"value,omitempty"`
	Malformed bool   `json:"malformed,omitempty"`
}

// RequestAttribute is one attribute of a CSR (RFC 2986), with the DER of its
// SET OF values in base64. extensionRequest is the one that carries the
// extensions, which are shown decoded under extensions.
type RequestAttribute struct {
	OID
	Raw string `json:"raw"`
}

// CSR is the view of a certificate signing request.
type CSR struct {
	PEM                string             `json:"pem"`
	Subject            Name               `json:"subject"`
	PublicKey          PublicKey          `json:"public_key"`
	SignatureAlgorithm OID                `json:"signature_algorithm"`
	Extensions         []Extension        `json:"extensions"`
	Attributes         []RequestAttribute `json:"attributes"`
}

// Certificate is the view of a certificate.
type Certificate struct {
	PEM                string      `json:"pem"`
	Serial             string      `json:"serial"`
	NotBefore          time.Time   `json:"not_before"`
	NotAfter           time.Time   `json:"not_after"`
	Issuer             Name        `json:"issuer"`
	Subject            Name        `json:"subject"`
	PublicKey          PublicKey   `json:"public_key"`
	SignatureAlgorithm OID         `json:"signature_algorithm"`
	Extensions         []Extension `json:"extensions"`
}

// signed is the outer shape shared by a CSR and a certificate.
type signed struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

// FromCSR returns the view of a CSR parsed by crypto/x509.
func FromCSR(csr *x509.CertificateRequest) CSR {
	view := CSR{
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})),
		Subject:            name(csr.RawSubject),
		PublicKey:          publicKey(csr.RawSubjectPublicKeyInfo, csr.PublicKey),
		SignatureAlgorithm: signatureAlgorithm(csr.Raw),
		Extensions:         extensions(csr.Extensions),
		Attributes:         []RequestAttribute{},
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		SPKI       asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if _, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info); err == nil {
		for _, raw := range info.Attributes {
			var attribute struct {
				Type   asn1.ObjectIdentifier
				Values asn1.RawValue
			}
			if _, err := asn1.Unmarshal(raw.FullBytes, &attribute); err == nil {
				view.Attributes = append(view.Attributes, RequestAttribute{OID: oid(attribute.Type), Raw: b64(attribute.Values.FullBytes)})
			}
		}
	}
	return view
}

// FromCertificate returns the view of a certificate.
func FromCertificate(certificate *x509.Certificate) Certificate {
	return Certificate{
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})),
		Serial:             certificate.SerialNumber.String(),
		NotBefore:          certificate.NotBefore.UTC(),
		NotAfter:           certificate.NotAfter.UTC(),
		Issuer:             name(certificate.RawIssuer),
		Subject:            name(certificate.RawSubject),
		PublicKey:          publicKey(certificate.RawSubjectPublicKeyInfo, certificate.PublicKey),
		SignatureAlgorithm: signatureAlgorithm(certificate.Raw),
		Extensions:         extensions(certificate.Extensions),
	}
}

func b64(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

func name(raw []byte) Name {
	view := Name{Attributes: []Attribute{}}
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdns); err != nil {
		return view
	}
	view.DN = rdns.String()
	for index, rdn := range rdns {
		for _, attribute := range rdn {
			view.Attributes = append(view.Attributes, Attribute{OID: oid(attribute.Type), Value: fmt.Sprint(attribute.Value), RDN: index})
		}
	}
	return view
}

func publicKey(rawSPKI []byte, key any) PublicKey {
	sum := sha256.Sum256(rawSPKI)
	view := PublicKey{SHA256: hex.EncodeToString(sum[:])}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err != nil {
		return view
	}
	view.Algorithm = oid(spki.Algorithm.Algorithm)
	var curve asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
		curveOID := oid(curve)
		view.Curve = &curveOID
	}
	switch key := key.(type) {
	case *rsa.PublicKey:
		view.Bits, view.Exponent = key.N.BitLen(), key.E
	case *ecdsa.PublicKey:
		view.Bits = key.Curve.Params().BitSize
	case ed25519.PublicKey:
		view.Bits = 256
	}
	return view
}

func signatureAlgorithm(raw []byte) OID {
	var outer signed
	if _, err := asn1.Unmarshal(raw, &outer); err != nil {
		return OID{}
	}
	return oid(outer.SignatureAlgorithm.Algorithm)
}

func extensions(all []pkix.Extension) []Extension {
	views := []Extension{}
	for _, extension := range all {
		view := Extension{OID: oid(extension.Id), Critical: extension.Critical, Raw: b64(extension.Value)}
		if decode, known := decoders[view.OID.OID]; known {
			value, err := decode(extension.Value)
			view.Value, view.Malformed = value, err != nil
			if err != nil {
				view.Value = nil
			}
		}
		views = append(views, view)
	}
	return views
}

// decoders are the extensions shown decoded, by OID.
var decoders = map[string]func([]byte) (any, error){
	"2.5.29.14":          decodeKeyIdentifier,
	"2.5.29.15":          decodeKeyUsage,
	"2.5.29.17":          decodeGeneralNames,
	"2.5.29.18":          decodeGeneralNames,
	"2.5.29.19":          decodeBasicConstraints,
	"2.5.29.32":          decodePolicies,
	"2.5.29.35":          decodeAuthorityKeyIdentifier,
	"2.5.29.37":          decodeExtKeyUsage,
	"1.3.6.1.5.5.7.1.1":  decodeAccessDescriptions,
	"1.3.6.1.5.5.7.1.24": decodeTLSFeature,
}

// unmarshalAll is asn1.Unmarshal that also refuses trailing bytes.
func unmarshalAll(der []byte, out any, params ...string) error {
	var rest []byte
	var err error
	if len(params) > 0 {
		rest, err = asn1.UnmarshalWithParams(der, out, params[0])
	} else {
		rest, err = asn1.Unmarshal(der, out)
	}
	if err == nil && len(rest) > 0 {
		err = fmt.Errorf("trailing data")
	}
	return err
}

func decodeKeyIdentifier(der []byte) (any, error) {
	var keyID []byte
	err := unmarshalAll(der, &keyID)
	return hex.EncodeToString(keyID), err
}

func decodeAuthorityKeyIdentifier(der []byte) (any, error) {
	var aki struct {
		KeyID []byte        `asn1:"optional,tag:0"`
		Rest  asn1.RawValue `asn1:"optional"`
	}
	err := unmarshalAll(der, &aki)
	return map[string]string{"key_id": hex.EncodeToString(aki.KeyID)}, err
}

// keyUsageNames are the RFC 5280 KeyUsage bits, in bit order.
var keyUsageNames = []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}

func decodeKeyUsage(der []byte) (any, error) {
	var bits asn1.BitString
	if err := unmarshalAll(der, &bits); err != nil {
		return nil, err
	}
	usages := []string{}
	for bit := 0; bit < bits.BitLength; bit++ {
		if bits.At(bit) == 0 {
			continue
		}
		if bit >= len(keyUsageNames) {
			return nil, fmt.Errorf("unknown key usage bit %d", bit)
		}
		usages = append(usages, keyUsageNames[bit])
	}
	return usages, nil
}

func decodeExtKeyUsage(der []byte) (any, error) {
	var ids []asn1.ObjectIdentifier
	if err := unmarshalAll(der, &ids); err != nil {
		return nil, err
	}
	usages := []OID{}
	for _, id := range ids {
		usages = append(usages, oid(id))
	}
	return usages, nil
}

func decodePolicies(der []byte) (any, error) {
	var policies []struct {
		Policy     asn1.ObjectIdentifier
		Qualifiers asn1.RawValue `asn1:"optional"`
	}
	if err := unmarshalAll(der, &policies); err != nil {
		return nil, err
	}
	ids := []OID{}
	for _, policy := range policies {
		ids = append(ids, oid(policy.Policy))
	}
	return ids, nil
}

// BasicConstraints is the decoded basicConstraints; PathLen is nil when
// absent.
type BasicConstraints struct {
	CA      bool `json:"ca"`
	PathLen *int `json:"path_len"`
}

func decodeBasicConstraints(der []byte) (any, error) {
	var constraints struct {
		CA      bool `asn1:"optional"`
		PathLen int  `asn1:"optional,default:-1"`
	}
	if err := unmarshalAll(der, &constraints); err != nil {
		return nil, err
	}
	view := BasicConstraints{CA: constraints.CA}
	if constraints.PathLen >= 0 {
		view.PathLen = &constraints.PathLen
	}
	return view, nil
}

// TLSFeature is one RFC 7633 feature: 5 is status_request (must-staple).
type TLSFeature struct {
	Value int    `json:"value"`
	Name  string `json:"name"`
}

var tlsFeatureNames = map[int]string{5: "status_request", 17: "status_request_v2"}

func decodeTLSFeature(der []byte) (any, error) {
	var features []int
	if err := unmarshalAll(der, &features); err != nil {
		return nil, err
	}
	views := []TLSFeature{}
	for _, feature := range features {
		views = append(views, TLSFeature{Value: feature, Name: tlsFeatureNames[feature]})
	}
	return views, nil
}

// AccessDescription is one entry of authorityInfoAccess.
type AccessDescription struct {
	Method   OID         `json:"method"`
	Location GeneralName `json:"location"`
}

func decodeAccessDescriptions(der []byte) (any, error) {
	var descriptions []struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}
	if err := unmarshalAll(der, &descriptions); err != nil {
		return nil, err
	}
	views := []AccessDescription{}
	for _, description := range descriptions {
		location, err := generalName(description.Location)
		if err != nil {
			return nil, err
		}
		views = append(views, AccessDescription{Method: oid(description.Method), Location: location})
	}
	return views, nil
}

// GeneralName is one RFC 5280 GeneralName. Type is its CHOICE name.
// Value is the name as text: the string for rfc822Name, dNSName and
// uniformResourceIdentifier, the address for iPAddress (hex when it is not
// 4 or 16 bytes), the RFC 4514 string for directoryName, the dotted OID for
// registeredID, the value (text when it is a string, else DER in base64) for
// otherName, and the DER in base64 for x400Address and ediPartyName. OID is
// the otherName type-id or the registeredID.
type GeneralName struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	OID   *OID   `json:"oid,omitempty"`
}

var generalNameTypes = []string{"otherName", "rfc822Name", "dNSName", "x400Address", "directoryName", "ediPartyName", "uniformResourceIdentifier", "iPAddress", "registeredID"}

func decodeGeneralNames(der []byte) (any, error) {
	var raws []asn1.RawValue
	if err := unmarshalAll(der, &raws); err != nil {
		return nil, err
	}
	views := []GeneralName{}
	for _, raw := range raws {
		view, err := generalName(raw)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

func generalName(raw asn1.RawValue) (GeneralName, error) {
	if raw.Class != asn1.ClassContextSpecific || raw.Tag >= len(generalNameTypes) {
		return GeneralName{}, fmt.Errorf("not a GeneralName")
	}
	view := GeneralName{Type: generalNameTypes[raw.Tag]}
	switch raw.Tag {
	case 1, 2, 6:
		view.Value = string(raw.Bytes)
	case 7:
		view.Value = hex.EncodeToString(raw.Bytes)
		if len(raw.Bytes) == net.IPv4len || len(raw.Bytes) == net.IPv6len {
			view.Value = net.IP(raw.Bytes).String()
		}
	case 4:
		var rdns pkix.RDNSequence
		if err := unmarshalAll(raw.Bytes, &rdns); err != nil {
			return view, err
		}
		view.Value = rdns.String()
	case 8:
		var id asn1.ObjectIdentifier
		if err := unmarshalAll(raw.FullBytes, &id, "tag:8"); err != nil {
			return view, err
		}
		registered := oid(id)
		view.Value, view.OID = registered.OID, &registered
	case 0:
		return otherName(view, raw)
	default:
		view.Value = b64(raw.FullBytes)
	}
	return view, nil
}

// otherName fills an otherName (tag 0): its type OID and its value, as text when it is a
// string, base64 DER otherwise.
func otherName(view GeneralName, raw asn1.RawValue) (GeneralName, error) {
	var other struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if err := unmarshalAll(raw.FullBytes, &other, "tag:0"); err != nil {
		return view, err
	}
	typeID := oid(other.TypeID)
	view.OID = &typeID
	var text string
	if unmarshalAll(other.Value.Bytes, &text) == nil {
		view.Value = text
	} else {
		view.Value = b64(other.Value.Bytes)
	}
	return view, nil
}
