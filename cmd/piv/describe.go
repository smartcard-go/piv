package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"uuid"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv"
)

// node is a line of a breakdown: a label, a value, and what it holds,
// indented below it. A detail is shown only with --verbose: what someone
// checking the card's encoding wants, and someone reading it does not.
type node struct {
	label, value string
	children     []node
	detail       bool
}

func leaf(label, value string) node { return node{label: label, value: value} }

// detailed is n as a detail.
func detailed(n node) node {
	n.detail = true
	return n
}

// writeTree writes nodes as a table, each level indented two spaces more:
// with verbose, the details too, and else a line saying how many it left
// out.
func writeTree(w io.Writer, nodes []node, verbose bool) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	hidden := 0
	var count func(n node) int
	count = func(n node) int {
		c := 1
		for _, child := range n.children {
			c += count(child)
		}
		return c
	}
	var walk func(ns []node, depth int)
	walk = func(ns []node, depth int) {
		for _, n := range ns {
			if n.detail && !verbose {
				hidden += count(n)
				continue
			}
			_, _ = fmt.Fprintf(tw, "%s%s\t%s\n", strings.Repeat("  ", depth), n.label, n.value)
			walk(n.children, depth+1)
		}
	}
	walk(nodes, 0)
	if err := tw.Flush(); err != nil {
		return err
	}
	if hidden > 0 {
		_, err := fmt.Fprintf(w, "\n--verbose shows %d more lines\n", hidden)
		return err
	}
	return nil
}

func hexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func dateOf(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.DateOnly)
}

// oidNames are the object identifiers the PIV documents use, by name: FIPS
// 201-3 Appendix B, RFC 5652 and RFC 4530, NIST's algorithms, ICAO 9303, and
// the Federal PKI's policies.
var oidNames = map[string]string{
	"2.16.840.1.101.3.6.1":  "id-PIV-CHUIDSecurityObject",
	"2.16.840.1.101.3.6.2":  "id-PIV-biometricObject",
	"2.16.840.1.101.3.6.3":  "pivCardholder-Name",
	"2.16.840.1.101.3.6.4":  "pivCardholder-DN",
	"2.16.840.1.101.3.6.5":  "pivSigner-DN",
	"2.16.840.1.101.3.6.6":  "pivFASC-N",
	"2.16.840.1.101.3.6.7":  "id-PIV-content-signing",
	"2.16.840.1.101.3.6.8":  "id-PIV-cardAuth",
	"2.23.136.1.1.1":        "LDS Security Object (ICAO 9303)",
	"1.3.27.1.1.1":          "LDS Security Object (ICAO 9303, the 1.3.27 arc)",
	"2.16.840.1.101.3.8.7":  "id-fpki-pivi-content-signing",
	"1.2.840.113549.1.7.1":  "id-data",
	"1.2.840.113549.1.9.3":  "content type",
	"1.2.840.113549.1.9.4":  "message digest",
	"1.2.840.113549.1.9.5":  "signing time",
	"1.3.6.1.1.16.4":        "entryUUID",
	"1.2.840.113549.1.9.15": "S/MIME capabilities",

	"2.16.840.1.101.3.4.2.1": "SHA-256",
	"2.16.840.1.101.3.4.2.2": "SHA-384",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
	"1.2.840.10045.4.3.2":    "ECDSA with SHA-256",
	"1.2.840.10045.4.3.3":    "ECDSA with SHA-384",
	"1.2.840.10045.4.3.4":    "ECDSA with SHA-512",
	"1.2.840.10045.2.1":      "ECDSA",
	"1.2.840.113549.1.1.1":   "RSA (PKCS #1 v1.5)",
	"1.2.840.113549.1.1.11":  "RSA with SHA-256",
	"1.2.840.113549.1.1.12":  "RSA with SHA-384",
	"1.2.840.113549.1.1.13":  "RSA with SHA-512",
	"1.2.840.113549.1.1.10":  "RSASSA-PSS",

	"1.3.6.1.5.5.7.3.2":      "client authentication",
	"1.3.6.1.5.5.7.3.4":      "email protection",
	"1.3.6.1.4.1.311.20.2.2": "smart card logon",
	"1.3.6.1.5.2.3.4":        "PKINIT client authentication",
	"2.5.29.37.0":            "any",
	"1.3.6.1.4.1.311.20.2.3": "user principal name",

	"2.16.840.1.101.3.2.1.3.7":  "id-fpki-common-hardware",
	"2.16.840.1.101.3.2.1.3.13": "id-fpki-common-authentication",
	"2.16.840.1.101.3.2.1.3.17": "id-fpki-common-cardAuth",
	"2.16.840.1.101.3.2.1.3.18": "id-fpki-certpcy-pivi-hardware",
	"2.16.840.1.101.3.2.1.3.19": "id-fpki-certpcy-pivi-cardAuth",
	"2.16.840.1.101.3.2.1.3.20": "id-fpki-certpcy-pivi-contentSigning",
	"2.16.840.1.101.3.2.1.3.39": "id-fpki-common-piv-contentSigning",
}

// oidName is oid by name, with its number.
// shortOIDName is oid's name alone, where it has one.
func shortOIDName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return name
	}
	return oid.String()
}

func oidName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return fmt.Sprintf("%s (%s)", name, oid)
	}
	return oid.String()
}

// describeFASCN breaks a FASC-N down into its fields, TIG SCEPACS §6.
func describeFASCN(label string, b []byte) node {
	if len(b) == 0 || slices.Equal(b, make([]byte, len(b))) {
		return leaf(label, "none")
	}
	f, err := piv.ParseFASCN(b)
	if err != nil {
		return leaf(label, fmt.Sprintf("%s (%s)", hexOf(b), reason(err)))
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
	return node{label: label, value: f.String(), children: details(
		leaf("agency code", agency),
		leaf("system code", f.SystemCode+" (SC): the agency's system that issued it"),
		leaf("credential number", f.CredentialNumber+" (CN): the credential, within the system"),
		leaf("FASC-N identifier", identifier),
		leaf("credential series", unused(f.CredentialSeries, " (CS): the series, raised with a major change to the system")),
		leaf("individual credential issue", issue),
		leaf("person identifier", unused(f.PersonIdentifier, " (PI): the person, within the agency; not a Social Security number, part 1 §3.1.2")),
		leaf("organizational category", named(f.OrgCategory, " (OC)", f.OrganizationalCategory())),
		leaf("organizational identifier", organization(f)),
		leaf("person/organization association", named(f.Association, " (POA)", f.PersonAssociation())),
		describeFASCNEncoding(b, f),
	)}
}

// details are ns, each a detail.
func details(ns ...node) []node {
	for i := range ns {
		ns[i].detail = true
	}
	return ns
}

// unused is a FASC-N field and what it holds, or that it is unused where it
// is all zeros, as part 1 §3.1.2 lets it be.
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

// organization is the OI in words: whose code it is follows from the OC, TIG
// SCEPACS §6.
func organization(f piv.FASCN) string {
	if strings.Trim(f.OrgIdentifier, "0") == "" {
		return f.OrgIdentifier + " (OI): not used"
	}
	whose := map[string]string{
		"1": "the agency's code, SP 800-87",
		"2": "the state's code",
		"3": "the company's code",
		"4": "the country's numeric code",
	}[f.OrgCategory]
	if whose == "" {
		whose = "the organization"
	}
	return f.OrgIdentifier + " (OI): " + whose
}

// describeFASCNEncoding is how the 25 bytes hold the fields: 40 characters
// of 5 bits, TIG SCEPACS §6.
func describeFASCNEncoding(b []byte, f piv.FASCN) node {
	chars, err := f.Characters()
	if err != nil {
		return leaf("encoding", hexOf(b))
	}
	var layout strings.Builder
	names := map[byte]string{0x0B: "SS", 0x0D: "FS", 0x0F: "ES"}
	for i, c := range chars[:len(chars)-1] {
		name, sep := names[c]
		switch {
		case sep:
			if i > 0 {
				layout.WriteByte(' ')
			}
			layout.WriteString(name)
			if c != 0x0F {
				layout.WriteByte(' ')
			}
		default:
			layout.WriteByte('0' + c)
			if i == 31 || i == 32 || i == 36 { // PI, OC and OI run on without separators
				layout.WriteByte(' ')
			}
		}
	}
	lrc := chars[len(chars)-1]
	fmt.Fprintf(&layout, " LRC %X", lrc)
	return node{label: "encoding", value: fmt.Sprintf("%d bytes: %s", len(b), hexOf(b)), children: []node{
		leaf("characters", "40 of 5 bits each: a 4-bit binary-coded decimal, least significant bit first, and a bit of odd parity, every one checked"),
		leaf("layout", layout.String()),
		leaf("start sentinel", "SS, B: the fields begin"),
		leaf("field separator", "FS, D: between agency, system, credential, series and issue; PI, OC, OI and POA run on"),
		leaf("end sentinel", "ES, F: the fields end"),
		leaf("longitudinal redundancy", fmt.Sprintf("%X: the exclusive or of the 39 characters before it, which matches", lrc)),
	}}
}

// describeSignedData breaks a CMS SignedData down: what it signs, how, by
// whom, and its signed attributes. It checks nothing: the verify commands do.
func describeSignedData(label string, der []byte) node {
	if len(der) == 0 {
		return leaf(label, "none: not signed")
	}
	sd, err := cms.Parse(der)
	if err != nil {
		return leaf(label, fmt.Sprintf("%d bytes that are not a CMS SignedData: %v", len(der), err))
	}
	content := fmt.Sprintf("%d bytes, encapsulated", len(sd.Content))
	if sd.Content == nil {
		content = "detached: the object itself"
	}
	// What it says at a glance is who signed, and how; the rest of the
	// SignedData is detail.
	n := node{label: label, value: "signed", children: details(
		leaf("format", fmt.Sprintf("CMS SignedData, version %d", sd.Version)),
		leaf("content type", oidName(sd.ContentType)),
		leaf("content", content),
	)}
	if len(sd.Signers) > 0 {
		s := sd.Signers[0]
		n.value = shortOIDName(s.SignatureAlgorithm.Algorithm)
		if a, ok := s.Attribute(piv.OIDSignerDN); ok {
			if name, ok := signerName(a); ok {
				n.value += ", by " + name
			}
		}
	}
	for i, s := range sd.Signers {
		signer := node{label: "signer", value: fmt.Sprintf("%s, with %s", oidName(s.SignatureAlgorithm.Algorithm), oidName(s.DigestAlgorithm.Algorithm))}
		if len(sd.Signers) > 1 {
			signer.label = fmt.Sprintf("signer %d", i+1)
		}
		if s.Issuer != nil {
			var issuer pkix.RDNSequence
			if _, err := asn1.Unmarshal(s.Issuer, &issuer); err == nil {
				var name pkix.Name
				name.FillFromRDNSequence(&issuer)
				signer.children = append(signer.children, leaf("certificate", fmt.Sprintf("serial %s, issued by %s", s.SerialNumber.Text(16), name)))
			}
		} else {
			signer.children = append(signer.children, leaf("certificate", "subject key identifier "+hexOf(s.SubjectKeyID)))
		}
		for _, a := range s.SignedAttributes {
			signer.children = append(signer.children, describeAttribute(a))
		}
		n.children = append(n.children, detailed(signer))
	}
	switch len(sd.Certificates) {
	case 0:
		n.children = append(n.children, detailed(leaf("certificates", "none: the signer's is elsewhere, such as in the CHUID")))
	default:
		for _, c := range sd.Certificates {
			n.children = append(n.children, describeCertificate("certificate", c))
		}
	}
	return n
}

// describeAttribute is a signed attribute, its value read as its type has it.
func describeAttribute(a cms.Attribute) node {
	name := oidName(a.Type)
	switch {
	case a.Type.Equal(cms.OIDContentType):
		var oid asn1.ObjectIdentifier
		if a.Unmarshal(&oid) == nil {
			return leaf(name, oidName(oid))
		}
	case a.Type.Equal(cms.OIDMessageDigest):
		if b, ok := octets(a); ok {
			return leaf(name, hexOf(b))
		}
	case a.Type.Equal(cms.OIDSigningTime):
		if t, ok := signingTime(a); ok {
			return leaf(name, t.UTC().Format(time.DateTime+" MST"))
		}
	case a.Type.Equal(piv.OIDSignerDN):
		if n, ok := signerName(a); ok {
			return leaf(name, n)
		}
	case a.Type.Equal(piv.OIDFASCN):
		if b, ok := octets(a); ok {
			return describeFASCN(name, b)
		}
	case a.Type.Equal(piv.OIDEntryUUID):
		if id, ok := entryUUID(a); ok {
			return leaf(name, id.String()+" (the card UUID)")
		}
	}
	return leaf(name, fmt.Sprintf("%d values", len(a.Values)))
}

// octets is an attribute's OCTET STRING: a message digest, a pivFASC-N.
func octets(a cms.Attribute) ([]byte, bool) {
	var b []byte
	return b, a.Unmarshal(&b) == nil
}

// signingTime is a signing time attribute's.
func signingTime(a cms.Attribute) (time.Time, bool) {
	var t time.Time
	return t, a.Unmarshal(&t) == nil
}

// signerName is a pivSigner-DN attribute's name.
func signerName(a cms.Attribute) (string, bool) {
	var rdn pkix.RDNSequence
	if a.Unmarshal(&rdn) != nil {
		return "", false
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return n.String(), true
}

// entryUUID is an entryUUID attribute's UUID.
func entryUUID(a cms.Attribute) (uuid.UUID, bool) {
	b, ok := octets(a)
	if !ok || len(b) != len(uuid.UUID{}) {
		return uuid.UUID{}, false
	}
	return uuid.UUID(b), true
}

// describeCertificate breaks a certificate down as a relying party reads it.
func describeCertificate(label string, c *x509.Certificate) node {
	validity := dateOf(c.NotBefore) + " to " + dateOf(c.NotAfter)
	switch now := time.Now(); {
	case now.Before(c.NotBefore):
		validity += ", not yet valid"
	case expiresSoon(c.NotAfter, now) != "":
		validity += ", " + expiresSoon(c.NotAfter, now)
	}
	n := node{label: label, value: c.Subject.String(), children: []node{
		leaf("issuer", c.Issuer.String()),
		leaf("validity", validity),
		leaf("key", publicKeyName(c.PublicKey)),
		detailed(leaf("signed with", c.SignatureAlgorithm.String())),
		detailed(leaf("serial", strings.ToUpper(c.SerialNumber.Text(16)))),
	}}
	if usages := keyUsages(c.KeyUsage); usages != "" {
		n.children = append(n.children, leaf("key usage", usages))
	}
	ekus := make([]string, 0, len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage))
	for _, u := range c.ExtKeyUsage {
		ekus = append(ekus, extKeyUsageName(u))
	}
	for _, u := range c.UnknownExtKeyUsage {
		ekus = append(ekus, oidName(u))
	}
	if len(ekus) > 0 {
		n.children = append(n.children, leaf("extended key usage", strings.Join(ekus, ", ")))
	}
	for _, p := range c.Policies {
		policy := p.String()
		if name, ok := oidNames[policy]; ok {
			policy = fmt.Sprintf("%s (%s)", name, policy)
		}
		n.children = append(n.children, detailed(leaf("policy", policy)))
	}
	n.children = append(n.children, subjectAltNames(c)...)
	for _, u := range c.OCSPServer {
		n.children = append(n.children, detailed(leaf("OCSP", u)))
	}
	for _, u := range c.CRLDistributionPoints {
		n.children = append(n.children, detailed(leaf("CRL", u)))
	}
	return n
}

func publicKeyName(k any) string {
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
	return map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "server authentication",
		x509.ExtKeyUsageClientAuth: "client authentication", x509.ExtKeyUsageCodeSigning: "code signing",
		x509.ExtKeyUsageEmailProtection: "email protection", x509.ExtKeyUsageTimeStamping: "time stamping",
		x509.ExtKeyUsageOCSPSigning: "OCSP signing",
	}[u]
}

// subjectAltNames are the certificate's alternative names, the otherNames
// that FIPS 201-3 puts there included: the pivFASC-N and the user principal
// name.
func subjectAltNames(c *x509.Certificate) []node {
	var out []node
	for _, e := range c.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			continue
		}
		for _, gn := range names {
			if gn.Class == asn1.ClassContextSpecific && gn.Tag == 0 { // otherName
				if n, ok := otherName(gn.Bytes); ok {
					out = append(out, n)
				}
			}
		}
	}
	for _, u := range c.URIs {
		out = append(out, leaf("", "URI "+u.String()))
	}
	for _, m := range c.EmailAddresses {
		out = append(out, leaf("", "email "+m))
	}
	for _, d := range c.DNSNames {
		out = append(out, leaf("", "DNS "+d))
	}
	if len(out) > 0 {
		out[0].label = "names" // the rest below it, unlabeled
	}
	return out
}

// otherName reads an otherName's contents, RFC 5280 §4.2.1.6: type-id
// OBJECT IDENTIFIER, then value [0] EXPLICIT ANY.
func otherName(b []byte) (node, bool) {
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(b, &oid)
	if err != nil {
		return node{}, false
	}
	var wrapper asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &wrapper); err != nil || wrapper.Tag != 0 {
		return node{}, false
	}
	switch oid.String() {
	case "2.16.840.1.101.3.6.6": // pivFASC-N
		var fascn []byte
		if _, err := asn1.Unmarshal(wrapper.Bytes, &fascn); err == nil {
			n := describeFASCN("", fascn)
			n.value = "FASC-N " + n.value
			return n, true
		}
	case "1.3.6.1.4.1.311.20.2.3": // user principal name
		var upn string
		if _, err := asn1.UnmarshalWithParams(wrapper.Bytes, &upn, "utf8"); err == nil {
			return leaf("", "UPN "+upn), true
		}
	}
	return leaf("", oidName(oid)+" "+hexOf(wrapper.Bytes)), true
}
