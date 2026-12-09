package render

import (
	"crypto/x509"
	"fmt"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// ObjectName returns the CLI name of the PIV data object tagged t, or its hex
// tag if unknown.
func ObjectName(t tlv.Tag) string {
	switch t {
	case piv.ObjectCapability:
		return "capability"
	case piv.ObjectCHUID:
		return "chuid"
	case piv.ObjectFingerprints:
		return "fingerprints"
	case piv.ObjectSecurityObject:
		return "security-object"
	case piv.ObjectFacialImage:
		return "facial-image"
	case piv.ObjectPrintedInformation:
		return "printed-information"
	case piv.ObjectDiscovery:
		return "discovery"
	case piv.ObjectKeyHistory:
		return "key-history"
	case piv.ObjectIrisImages:
		return "iris-images"
	case piv.ObjectBiometricGroup:
		return "biometric-group"
	case piv.ObjectSecureMessagingSigner:
		return "sm-signer"
	case piv.ObjectPairingCode:
		return "pairing-code"
	}
	return t.String()
}

// DescribeObject breaks one of package piv's typed data objects into tree nodes.
func DescribeObject(v any) []Node {
	switch o := v.(type) {
	case *piv.CHUID:
		return describeCHUID(o)
	case *piv.Discovery:
		return describeDiscovery(o)
	case *piv.CapabilityContainer:
		return describeCapability(o)
	case *piv.PrintedInformation:
		return describePrinted(o)
	case *piv.KeyHistory:
		return describeKeyHistory(o)
	case *piv.SecurityObject:
		return describeSecurityObject(o)
	case *piv.BiometricGroup:
		return describeBITGroup(o)
	case *piv.SecureMessagingSigner:
		return describeSMSigner(o)
	case *piv.PairingCode:
		return []Node{Leaf("pairing code", o.Code+" (eight digits, which pair a client with the virtual contact interface)")}
	}
	return nil
}

func describeCHUID(c *piv.CHUID) []Node {
	exp := DateOf(c.Expiry)
	if !c.Expiry.IsZero() && time.Now().After(c.Expiry) {
		exp += ", expired"
	}
	holder := "none"
	if c.CardholderUUID != (uuid.UUID{}) {
		holder = c.CardholderUUID.String()
	}
	return []Node{
		DescribeFASCN("FASC-N", c.FASCN),
		Leaf("card UUID", c.CardUUID.String()+" (the GUID: names the card)"),
		Leaf("cardholder UUID", holder),
		Leaf("expiration date", exp),
		DescribeSignedData("issuer signature", c.Signature),
	}
}

func describeDiscovery(d *piv.Discovery) []Node {
	aid := HexOf(d.AID)
	if n := len(d.AID); n >= 2 {
		aid += fmt.Sprintf(" (version %d.%d)", d.AID[n-2], d.AID[n-1])
	}
	used := func(set, first bool) string {
		switch {
		case !set:
			return "not used"
		case first:
			return "used, asked for first"
		}
		return "used"
	}
	globalFirst := d.GlobalPIN && d.GlobalPINPrimary
	finger := "not used"
	if d.OnCardComparison {
		finger = "used: a finger matched on the card stands in for the PIN"
	}
	nfc := "no virtual contact interface"
	switch {
	case d.VCI && d.VCIWithoutPairingCode:
		nfc = "through the virtual contact interface, with --secure: secure messaging alone"
	case d.VCI:
		nfc = "through the virtual contact interface, with --pair: secure messaging and the pairing code"
	}
	return []Node{
		Leaf("PIV application", aid),
		Leaf("application PIN", used(d.ApplicationPIN, !globalFirst)),
		Leaf("Global PIN", used(d.GlobalPIN, globalFirst)),
		Leaf("on-card fingerprint", finger),
		Leaf("PIN and keys over NFC", nfc),
	}
}

func describeCapability(c *piv.CapabilityContainer) []Node {
	id := Leaf("card identifier", HexOf(c.CardIdentifier))
	if len(c.CardIdentifier) == 21 {
		id = Node{Label: "card identifier", Value: HexOf(c.CardIdentifier), Children: []Node{
			Leaf("GSC-RID", HexOf(c.CardIdentifier[:5])),
			Leaf("manufacturer ID", HexOf(c.CardIdentifier[5:6])),
			Leaf("card type", HexOf(c.CardIdentifier[6:7])),
			Leaf("card ID", HexOf(c.CardIdentifier[7:])),
		}}
	}
	model := fmt.Sprintf("%02X", c.DataModel)
	if c.DataModel == piv.DataModelPIV {
		model += " (PIV)"
	}
	return []Node{
		id,
		Leaf("container version", HexOf(c.ContainerVersion)),
		Leaf("grammar version", HexOf(c.GrammarVersion)),
		Leaf("applications CardURL", HexOf(c.ApplicationsCardURL)),
		Leaf("PKCS#15", HexOf(c.PKCS15)),
		Leaf("data model", model),
		Leaf("access control rule table", HexOf(c.AccessControlRuleTable)),
	}
}

func describePrinted(p *piv.PrintedInformation) []Node {
	or := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	return []Node{
		Leaf("name", or(p.Name)),
		Leaf("employee affiliation", or(p.EmployeeAffiliation)),
		Leaf("expiration date", DateOf(p.Expiry)),
		Leaf("agency card serial number", or(p.AgencyCardSerialNumber)),
		Leaf("issuer identification", or(p.IssuerIdentification)),
		Leaf("organization affiliation", or(strings.TrimSpace(p.OrganizationAffiliation1+" "+p.OrganizationAffiliation2))),
	}
}

func describeKeyHistory(k *piv.KeyHistory) []Node {
	onCard := strconv.Itoa(k.OnCardCerts)
	switch last, _ := piv.RetiredSlot(k.OnCardCerts); {
	case k.OnCardCerts == 1:
		onCard += ": retired slot 82 holds its certificate"
	case k.OnCardCerts > 1:
		onCard += fmt.Sprintf(": retired slots 82 to %02X hold their certificates", byte(last))
	}
	url := k.OffCardCertURL
	if url == "" {
		url = "-"
	}
	return []Node{
		Leaf("keys with certificates on the card", onCard),
		Leaf("keys with certificates elsewhere", strconv.Itoa(k.OffCardCerts)),
		Leaf("where those are", url),
	}
}

func describeSecurityObject(s *piv.SecurityObject) []Node {
	h, hashes, err := s.Contents()
	byObject := make(map[tlv.Tag][]byte, len(hashes))
	for _, oh := range hashes {
		byObject[oh.Object] = oh.Hash
	}
	vouches := fmt.Sprintf("the %d objects it vouches for", len(s.Mapping))
	if len(s.Mapping) == 1 {
		vouches = "the object it vouches for"
	}
	groups := Node{Label: "data groups", Value: vouches}
	for _, g := range s.Mapping {
		object, ok := piv.ContainerObject(g.Container)
		what := fmt.Sprintf("container %04X", g.Container)
		if ok {
			what += fmt.Sprintf(", %s (%v)", ObjectName(object), object)
		}
		n := Node{Label: fmt.Sprintf("data group %d", g.Number), Value: what}
		if hash, ok := byObject[object]; ok {
			n.Children = []Node{Leaf(h.String(), HexOf(hash))}
		}
		groups.Children = append(groups.Children, n)
	}
	out := []Node{groups}
	if err != nil {
		out = append(out, Leaf("LDS Security Object", err.Error()))
	}
	return append(out, DescribeSignedData("signature", s.SignedData))
}

func describeBITGroup(g *piv.BiometricGroup) []Node {
	out := make([]Node, 0, 1+len(g.BITs))
	out = append(out, Leaf("fingers", strconv.Itoa(int(g.Fingers))))
	for i, b := range g.BITs {
		out = append(out, Leaf(fmt.Sprintf("BIT %d", i+1), BITLine(b)))
	}
	return out
}

func describeSMSigner(s *piv.SecureMessagingSigner) []Node {
	return []Node{
		DescribeCertificate("content signing certificate", s.Certificate),
		DescribeIntermediateCVC(s.IntermediateCVC, s.Certificate),
	}
}

// DescribeCertificateObject breaks a stored certificate object down into tree nodes.
func DescribeCertificateObject(s piv.Slot, w *piv.StoredCertificate, cert *x509.Certificate, certErr error) []Node {
	out := []Node{Leaf("slot", s.String())}
	if certErr != nil {
		return append(out, Leaf("certificate", certErr.Error()))
	}
	c := DescribeCertificate("subject", cert)
	out = append(out, Leaf(c.Label, c.Value))
	out = append(out, c.Children...)
	stored := Detailed(Leaf("stored", "uncompressed"))
	if w.Compressed {
		stored = Leaf("stored", fmt.Sprintf("gzip-compressed, %d bytes", len(w.Data)))
	}
	out = append(out, stored)
	if len(w.MSCUID) > 0 {
		out = append(out, Detailed(Leaf("MSCUID", HexOf(w.MSCUID))))
	}
	return out
}

// BITLine summarizes one Biometric Information Template, SP 800-76-2 table 7.
func BITLine(b []byte) string {
	bit, err := biometric.ParseBIT(b)
	if err != nil {
		return HexOf(b)
	}
	s := fmt.Sprintf("reference %02X, finger %d, format %04X:%04X", bit.Reference, bit.Header.Subtype, bit.Header.FormatOwner, bit.Header.FormatType)
	if p := bit.Header.Parameters; p != nil {
		s += fmt.Sprintf(", %d to %d minutiae", p.Minutiae[0], p.Minutiae[1])
	}
	return s
}
