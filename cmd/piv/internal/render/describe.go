package render

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
)

func parseDottedOID(s string) (asn1.ObjectIdentifier, bool) {
	parts := strings.Split(s, ".")
	oid := make(asn1.ObjectIdentifier, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		oid = append(oid, n)
	}
	return oid, len(oid) > 0
}

func trimPIV(err error) string {
	return strings.TrimPrefix(err.Error(), "piv: ")
}

// DescribeFASCN breaks a FASC-N down into its fields, TIG SCEPACS §6.
func DescribeFASCN(label string, b []byte) Node {
	if IsZero(b) {
		return Leaf(label, "none")
	}
	f, err := piv.ParseFASCN(b)
	if err != nil {
		return Leaf(label, fmt.Sprintf("%s (%s)", HexOf(b), trimPIV(err)))
	}
	agency := f.AgencyCode + " (AC): the agency that issued the card, as SP 800-87 codes it"
	identifier := f.Identifier() + ": agency, system and credential, which together name the card, part 1 §3.1.2"
	if f.NonFederal() {
		agency = f.AgencyCode + " (AC): with system code 9999 and credential number 999999, a non-federal issuer's, PIV-I"
		identifier = f.Identifier() + ": PIV-I's, the same on every such card; the Card UUID names this one"
	}
	issue := f.CredentialIssue + " (ICI): the credential's issue, raised each time the card is replaced"
	if f.CredentialIssue == "1" {
		issue = f.CredentialIssue + " (ICI): the credential's first issue, not a replacement"
	}
	return Node{Label: label, Value: f.String(), Children: Details(
		Leaf("agency code", agency),
		Leaf("system code", f.SystemCode+" (SC): the agency's system that issued it"),
		Leaf("credential number", f.CredentialNumber+" (CN): the credential, within the system"),
		Leaf("FASC-N identifier", identifier),
		Leaf("credential series", unused(f.CredentialSeries, " (CS): the series, raised with a major change to the system")),
		Leaf("individual credential issue", issue),
		Leaf("person identifier", unused(f.PersonIdentifier, " (PI): the person, within the agency; not a Social Security number, part 1 §3.1.2")),
		Leaf("organizational category", named(f.OrgCategory, " (OC)", f.OrganizationalCategory())),
		Leaf("organizational identifier", organization(f)),
		Leaf("person/organization association", named(f.Association, " (POA)", f.PersonAssociation())),
		describeFASCNEncoding(b, f),
	)}
}

func unused(v, what string) string {
	if strings.Trim(v, "0") == "" {
		return v + strings.SplitN(what, ":", 2)[0] + ": not used"
	}
	return v + what
}

func named(v, abbreviation, name string) string {
	switch {
	case strings.Trim(v, "0") == "":
		return v + abbreviation + ": not used"
	case name == "":
		return v + abbreviation + ": a value TIG SCEPACS does not define"
	}
	return v + abbreviation + ": " + name
}

func organization(f piv.FASCN) string {
	if strings.Trim(f.OrgIdentifier, "0") == "" {
		return f.OrgIdentifier + " (OI): not used"
	}
	var whose string
	switch f.OrgCategory {
	case "1":
		whose = "the agency's code, SP 800-87"
	case "2":
		whose = "the state's code"
	case "3":
		whose = "the company's code"
	case "4":
		whose = "the country's numeric code"
	default:
		whose = "the organization"
	}
	return f.OrgIdentifier + " (OI): " + whose
}

func describeFASCNEncoding(b []byte, f piv.FASCN) Node {
	chars, err := f.Characters()
	if err != nil {
		return Leaf("encoding", HexOf(b))
	}
	var layout strings.Builder
	for i, c := range chars[:len(chars)-1] {
		var name string
		switch c {
		case 0x0B:
			name = "SS"
		case 0x0D:
			name = "FS"
		case 0x0F:
			name = "ES"
		}
		if name != "" {
			if i > 0 {
				layout.WriteByte(' ')
			}
			layout.WriteString(name)
			if c != 0x0F {
				layout.WriteByte(' ')
			}
			continue
		}
		layout.WriteByte('0' + c)
		if i == 31 || i == 32 || i == 36 {
			layout.WriteByte(' ')
		}
	}
	lrc := chars[len(chars)-1]
	fmt.Fprintf(&layout, " LRC %X", lrc)
	return Node{Label: "encoding", Value: fmt.Sprintf("%d bytes: %s", len(b), HexOf(b)), Children: []Node{
		Leaf("characters", "40 of 5 bits each: a 4-bit binary-coded decimal, least significant bit first, and a bit of odd parity, every one checked"),
		Leaf("layout", layout.String()),
		Leaf("start sentinel", "SS, B: the fields begin"),
		Leaf("field separator", "FS, D: between agency, system, credential, series and issue; PI, OC, OI and POA run on"),
		Leaf("end sentinel", "ES, F: the fields end"),
		Leaf("longitudinal redundancy", fmt.Sprintf("%X: the exclusive or of the 39 characters before it, which matches", lrc)),
	}}
}

// DescribeSignedData breaks a CMS SignedData down without verifying it.
func DescribeSignedData(label string, der []byte) Node {
	if len(der) == 0 {
		return Leaf(label, "none: not signed")
	}
	sd, err := cms.Parse(der)
	if err != nil {
		return Leaf(label, fmt.Sprintf("%d bytes that are not a CMS SignedData: %v", len(der), err))
	}
	content := fmt.Sprintf("%d bytes, encapsulated", len(sd.Content))
	if sd.Content == nil {
		content = "detached: the object itself"
	}
	n := Node{Label: label, Value: "signed", Children: Details(
		Leaf("format", fmt.Sprintf("CMS SignedData, version %d", sd.Version)),
		Leaf("content type", OIDName(sd.ContentType)),
		Leaf("content", content),
	)}
	if len(sd.Signers) > 0 {
		s := sd.Signers[0]
		n.Value = ShortOIDName(s.SignatureAlgorithm.Algorithm)
		if a, ok := s.Attribute(piv.OIDSignerDN); ok {
			if name, ok := SignerName(a); ok {
				n.Value += ", by " + name
			}
		}
	}
	for i, s := range sd.Signers {
		signer := Node{Label: "signer", Value: fmt.Sprintf("%s, with %s", OIDName(s.SignatureAlgorithm.Algorithm), OIDName(s.DigestAlgorithm.Algorithm))}
		if len(sd.Signers) > 1 {
			signer.Label = fmt.Sprintf("signer %d", i+1)
		}
		if s.Issuer != nil {
			var issuer pkix.RDNSequence
			if _, err := asn1.Unmarshal(s.Issuer, &issuer); err == nil {
				var name pkix.Name
				name.FillFromRDNSequence(&issuer)
				signer.Children = append(signer.Children, Leaf("certificate", fmt.Sprintf("serial %s, issued by %s", s.SerialNumber.Text(16), name)))
			}
		} else {
			signer.Children = append(signer.Children, Leaf("certificate", "subject key identifier "+HexOf(s.SubjectKeyID)))
		}
		for _, a := range s.SignedAttributes {
			signer.Children = append(signer.Children, describeAttribute(a))
		}
		n.Children = append(n.Children, Detailed(signer))
	}
	if len(sd.Certificates) == 0 {
		n.Children = append(n.Children, Detailed(Leaf("certificates", "none: the signer's is elsewhere, such as in the CHUID")))
	} else {
		for _, c := range sd.Certificates {
			n.Children = append(n.Children, DescribeCertificate("certificate", c))
		}
	}
	return n
}

func describeAttribute(a cms.Attribute) Node {
	name := OIDName(a.Type)
	switch {
	case a.Type.Equal(cms.OIDContentType):
		var oid asn1.ObjectIdentifier
		if a.Unmarshal(&oid) == nil {
			return Leaf(name, OIDName(oid))
		}
	case a.Type.Equal(cms.OIDMessageDigest):
		if b, ok := Octets(a); ok {
			return Leaf(name, HexOf(b))
		}
	case a.Type.Equal(cms.OIDSigningTime):
		if t, ok := SigningTime(a); ok {
			return Leaf(name, t.UTC().Format(time.DateTime+" MST"))
		}
	case a.Type.Equal(piv.OIDSignerDN):
		if n, ok := SignerName(a); ok {
			return Leaf(name, n)
		}
	case a.Type.Equal(piv.OIDFASCN):
		if b, ok := Octets(a); ok {
			return DescribeFASCN(name, b)
		}
	case a.Type.Equal(piv.OIDEntryUUID):
		if id, ok := EntryUUID(a); ok {
			return Leaf(name, id.String()+" (the card UUID)")
		}
	}
	return Leaf(name, fmt.Sprintf("%d values", len(a.Values)))
}

// Octets decodes an OCTET STRING CMS attribute.
func Octets(a cms.Attribute) ([]byte, bool) {
	var b []byte
	return b, a.Unmarshal(&b) == nil
}

// SigningTime decodes a CMS signingTime attribute.
func SigningTime(a cms.Attribute) (time.Time, bool) {
	var t time.Time
	return t, a.Unmarshal(&t) == nil
}

// SignerName decodes a pivSigner-DN CMS attribute.
func SignerName(a cms.Attribute) (string, bool) {
	var rdn pkix.RDNSequence
	if a.Unmarshal(&rdn) != nil {
		return "", false
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return n.String(), true
}

// EntryUUID decodes an entryUUID CMS attribute.
func EntryUUID(a cms.Attribute) (uuid.UUID, bool) {
	b, ok := Octets(a)
	if !ok || len(b) != len(uuid.UUID{}) {
		return uuid.UUID{}, false
	}
	return uuid.UUID(b), true
}

// DescribeCertificate breaks an X.509 certificate down into tree nodes.
func DescribeCertificate(label string, c *x509.Certificate) Node {
	validity := DateOf(c.NotBefore) + " to " + DateOf(c.NotAfter)
	switch now := time.Now(); {
	case now.Before(c.NotBefore):
		validity += ", not yet valid"
	case ExpiresSoon(c.NotAfter, now) != "":
		validity += ", " + ExpiresSoon(c.NotAfter, now)
	}
	n := Node{Label: label, Value: c.Subject.String(), Children: []Node{
		Leaf("issuer", c.Issuer.String()),
		Leaf("validity", validity),
		Leaf("key", PublicKeyName(c.PublicKey)),
		Detailed(Leaf("signed with", c.SignatureAlgorithm.String())),
		Detailed(Leaf("serial", strings.ToUpper(c.SerialNumber.Text(16)))),
	}}
	if usages := keyUsages(c.KeyUsage); usages != "" {
		n.Children = append(n.Children, Leaf("key usage", usages))
	}
	ekus := make([]string, 0, len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage))
	for _, u := range c.ExtKeyUsage {
		ekus = append(ekus, extKeyUsageName(u))
	}
	for _, u := range c.UnknownExtKeyUsage {
		ekus = append(ekus, OIDName(u))
	}
	if len(ekus) > 0 {
		n.Children = append(n.Children, Leaf("extended key usage", strings.Join(ekus, ", ")))
	}
	for _, p := range c.Policies {
		policy := p.String()
		if oid, ok := parseDottedOID(policy); ok {
			policy = OIDName(oid)
		}
		n.Children = append(n.Children, Detailed(Leaf("policy", policy)))
	}
	n.Children = append(n.Children, subjectAltNames(c)...)
	for _, u := range c.OCSPServer {
		n.Children = append(n.Children, Detailed(Leaf("OCSP", u)))
	}
	for _, u := range c.CRLDistributionPoints {
		n.Children = append(n.Children, Detailed(Leaf("CRL", u)))
	}
	return n
}

// PublicKeyName describes a public key's type and size/curve.
func PublicKeyName(k any) string {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return "ECC " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	}
	return fmt.Sprintf("%T", k)
}

func keyUsages(u x509.KeyUsage) string {
	names := []string{
		"digital signature", "non-repudiation", "key encipherment", "data encipherment",
		"key agreement", "certificate signing", "CRL signing", "encipher only", "decipher only",
	}
	var out []string
	for i, name := range names {
		if u&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

func extKeyUsageName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageAny:
		return "any"
	case x509.ExtKeyUsageServerAuth:
		return "server authentication"
	case x509.ExtKeyUsageClientAuth:
		return "client authentication"
	case x509.ExtKeyUsageCodeSigning:
		return "code signing"
	case x509.ExtKeyUsageEmailProtection:
		return "email protection"
	case x509.ExtKeyUsageTimeStamping:
		return "time stamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSP signing"
	}
	return ""
}

func subjectAltNames(c *x509.Certificate) []Node {
	var out []Node
	for _, e := range c.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			continue
		}
		for _, gn := range names {
			if gn.Class == asn1.ClassContextSpecific && gn.Tag == 0 {
				if n, ok := otherName(gn.Bytes); ok {
					out = append(out, n)
				}
			}
		}
	}
	for _, u := range c.URIs {
		out = append(out, Leaf("", "URI "+u.String()))
	}
	for _, m := range c.EmailAddresses {
		out = append(out, Leaf("", "email "+m))
	}
	for _, d := range c.DNSNames {
		out = append(out, Leaf("", "DNS "+d))
	}
	if len(out) > 0 {
		out[0].Label = "names"
	}
	return out
}

func otherName(b []byte) (Node, bool) {
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(b, &oid)
	if err != nil {
		return Node{}, false
	}
	var wrapper asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &wrapper); err != nil || wrapper.Tag != 0 {
		return Node{}, false
	}
	switch oid.String() {
	case "2.16.840.1.101.3.6.6":
		var fascn []byte
		if _, err := asn1.Unmarshal(wrapper.Bytes, &fascn); err == nil {
			n := DescribeFASCN("", fascn)
			n.Value = "FASC-N " + n.Value
			return n, true
		}
	case "1.3.6.1.4.1.311.20.2.3":
		var upn string
		if _, err := asn1.UnmarshalWithParams(wrapper.Bytes, &upn, "utf8"); err == nil {
			return Leaf("", "UPN "+upn), true
		}
	}
	return Leaf("", OIDName(oid)+" "+HexOf(wrapper.Bytes)), true
}

// DescribeCVC breaks a Card Verifiable Certificate down, SP 800-73-5 part 2
// tables 19 and 20.
func DescribeCVC(label string, c *piv.CVC) Node {
	role := fmt.Sprintf("%02X", c.Role)
	switch c.Role {
	case piv.CVCRoleCard:
		role += ": the card's secure messaging key, CICC (table 19)"
	case piv.CVCRoleRoot:
		role += ": an intermediate CVC, whose key signs CICC (table 20)"
	}
	subject := HexOf(c.SubjectID)
	if c.Role == piv.CVCRoleCard && len(c.SubjectID) == 16 {
		subject = uuid.UUID(c.SubjectID).String() + " (the Card UUID)"
	} else if c.Role == piv.CVCRoleRoot {
		subject += " (the leftmost 8 bytes of SHA-1 of its key)"
	}
	curve := "P-256, cipher suite 2"
	if c.PublicKey.Curve() == ecdh.P384() {
		curve = "P-384, cipher suite 7"
	}
	return Node{Label: label, Value: fmt.Sprintf("%d bytes", len(c.Raw)), Children: []Node{
		Leaf("profile", "80"),
		Leaf("issuer", HexOf(c.IssuerID[:])+" (its signer's: a subjectKeyIdentifier's first 8 bytes, or an intermediate CVC's subject)"),
		Leaf("subject", subject),
		{Label: "public key", Value: "ECDH " + curve, Children: []Node{Leaf("point", HexOf(c.PublicKey.Bytes()))}},
		Leaf("role", role),
		{Label: "signature", Value: OIDName(c.SignatureAlgorithm), Children: []Node{Leaf("value", HexOf(c.Signature))}},
	}}
}

// DescribeIntermediateCVC describes the Secure Messaging Certificate Signer's
// intermediate CVC (tag 7F21 value).
func DescribeIntermediateCVC(value []byte, signer *x509.Certificate) Node {
	if len(value) == 0 {
		return Leaf("intermediate CVC", "none: the certificate's key signs the card's CVC")
	}
	c, err := piv.ParseCVC(tlv.Append(nil, 0x7F21, value))
	if err != nil {
		return Leaf("intermediate CVC", fmt.Sprintf("%d bytes: %s", len(value), trimPIV(err)))
	}
	n := DescribeCVC("intermediate CVC", c)
	check := "verifies with the content signing certificate's key"
	if signer == nil {
		check = "not checked: no certificate"
	} else if err := c.CheckSignatureFrom(signer.PublicKey); err != nil {
		check = trimPIV(err)
	}
	n.Children = append(n.Children, Leaf("checked", check))
	return n
}
