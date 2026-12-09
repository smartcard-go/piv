package main

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/biometric"

	"github.com/smartcard-go/piv"
)

// describeObject breaks one of package piv's objects down, every element in
// words: SP 800-73-5 part 1 tables 9 to 44.
func describeObject(v any) []node {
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
		return []node{leaf("pairing code", o.Code+" (eight digits, which pair a client with the virtual contact interface)")}
	}
	return nil
}

func describeCHUID(c *piv.CHUID) []node {
	expiry := dateOf(c.Expiry)
	if !c.Expiry.IsZero() && time.Now().After(c.Expiry) {
		expiry += ", expired"
	}
	holder := "none"
	if c.CardholderUUID != (uuid.UUID{}) {
		holder = c.CardholderUUID.String()
	}
	return []node{
		describeFASCN("FASC-N", c.FASCN),
		leaf("card UUID", c.CardUUID.String()+" (the GUID: names the card)"),
		leaf("cardholder UUID", holder),
		leaf("expiration date", expiry),
		describeSignedData("issuer signature", c.Signature),
	}
}

func describeDiscovery(d *piv.Discovery) []node {
	var who []string
	for _, p := range []struct {
		set  bool
		name string
	}{
		{d.ApplicationPIN, "the application PIN"},
		{d.GlobalPIN, "the Global PIN"},
		{d.OnCardComparison, "on-card biometric comparison"},
	} {
		if p.set {
			who = append(who, p.name)
		}
	}
	first := "the application PIN"
	if d.GlobalPIN && d.GlobalPINPrimary {
		first = "the Global PIN"
	}
	vci := "no"
	switch {
	case d.VCI && d.VCIWithoutPairingCode:
		vci = "yes, under secure messaging alone: no pairing code needed (bit 3)"
	case d.VCI:
		vci = "yes: under secure messaging, once the pairing code is verified (piv --pair)"
	}
	return []node{
		leaf("AID", hexOf(d.AID)+" (the PIV application, with its version)"),
		{label: "PIN usage policy", value: "SP 800-73-5 part 1 §3.3.2", children: []node{
			leaf("access rules satisfied by", strings.Join(who, ", ")),
			leaf("asked for first", first),
			leaf("virtual contact interface", vci),
		}},
	}
}

func describeCapability(c *piv.CapabilityContainer) []node {
	id := leaf("card identifier", hexOf(c.CardIdentifier))
	if len(c.CardIdentifier) == 21 {
		id = node{label: "card identifier", value: hexOf(c.CardIdentifier), children: []node{
			leaf("GSC-RID", hexOf(c.CardIdentifier[:5])),
			leaf("manufacturer ID", hexOf(c.CardIdentifier[5:6])),
			leaf("card type", hexOf(c.CardIdentifier[6:7])),
			leaf("card ID", hexOf(c.CardIdentifier[7:])),
		}}
	}
	model := fmt.Sprintf("%02X", c.DataModel)
	if c.DataModel == piv.DataModelPIV {
		model += " (PIV)"
	}
	return []node{
		id,
		leaf("container version", hexOf(c.ContainerVersion)),
		leaf("grammar version", hexOf(c.GrammarVersion)),
		leaf("applications CardURL", hexOf(c.ApplicationsCardURL)),
		leaf("PKCS#15", hexOf(c.PKCS15)),
		leaf("data model", model),
		leaf("access control rule table", hexOf(c.AccessControlRuleTable)),
	}
}

func describePrinted(p *piv.PrintedInformation) []node {
	or := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	return []node{
		leaf("name", or(p.Name)),
		leaf("employee affiliation", or(p.EmployeeAffiliation)),
		leaf("expiration date", dateOf(p.Expiry)),
		leaf("agency card serial number", or(p.AgencyCardSerialNumber)),
		leaf("issuer identification", or(p.IssuerIdentification)),
		leaf("organization affiliation", or(strings.TrimSpace(p.OrganizationAffiliation1+" "+p.OrganizationAffiliation2))),
	}
}

func describeKeyHistory(k *piv.KeyHistory) []node {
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
	return []node{
		leaf("keys with certificates on the card", onCard),
		leaf("keys with certificates elsewhere", strconv.Itoa(k.OffCardCerts)),
		leaf("where those are", url),
	}
}

func describeSecurityObject(s *piv.SecurityObject) []node {
	h, hashes, err := s.Contents()
	byObject := make(map[tlv.Tag][]byte, len(hashes))
	for _, oh := range hashes {
		byObject[oh.Object] = oh.Hash
	}
	groups := node{label: "data groups", value: fmt.Sprintf("%d objects it vouches for", len(s.Mapping))}
	for _, g := range s.Mapping {
		object, ok := piv.ContainerObject(g.Container)
		what := fmt.Sprintf("container %04X", g.Container)
		if ok {
			what += fmt.Sprintf(", %s (%v)", objectName(object), object)
		}
		n := node{label: fmt.Sprintf("data group %d", g.Number), value: what}
		if hash, ok := byObject[object]; ok {
			n.children = []node{leaf(h.String(), hexOf(hash))}
		}
		groups.children = append(groups.children, n)
	}
	out := []node{groups}
	if err != nil {
		out = append(out, leaf("LDS Security Object", err.Error()))
	}
	return append(out, describeSignedData("signature", s.SignedData))
}

func describeBITGroup(g *piv.BiometricGroup) []node {
	out := make([]node, 0, 1+len(g.BITs))
	out = append(out, leaf("fingers", strconv.Itoa(int(g.Fingers))))
	for i, b := range g.BITs {
		out = append(out, leaf(fmt.Sprintf("BIT %d", i+1), bitLine(b)))
	}
	return out
}

func describeSMSigner(s *piv.SecureMessagingSigner) []node {
	return []node{describeCertificate("content signing certificate", s.Certificate), describeIntermediateCVC(s.IntermediateCVC, s.Certificate)}
}

// certificateObjects are the 24 certificate objects, by the names object
// takes: cert-9a, cert-authentication, cert-retired-1...
func certificateObjects() map[string]tlv.Tag {
	out := make(map[string]tlv.Tag)
	for s := range piv.Slots() {
		tag, _ := s.CertificateObject()
		ref, _ := s.MarshalText()
		out["cert-"+strings.ToLower(string(ref))] = tag
	}
	for name, s := range map[string]piv.Slot{
		"authentication": piv.SlotAuthentication, "signature": piv.SlotSignature,
		"key-management": piv.SlotKeyManagement, "card-authentication": piv.SlotCardAuthentication,
	} {
		tag, _ := s.CertificateObject()
		out["cert-"+name] = tag
	}
	for n := 1; n <= 20; n++ {
		s, _ := piv.RetiredSlot(n)
		tag, _ := s.CertificateObject()
		out[fmt.Sprintf("cert-retired-%d", n)] = tag
	}
	return out
}

// slotOfObject is the slot whose certificate object tag is.
func slotOfObject(tag tlv.Tag) (piv.Slot, bool) {
	for s := range piv.Slots() {
		if t, _ := s.CertificateObject(); t == tag {
			return s, true
		}
	}
	return 0, false
}

// describeCertificateObject breaks a certificate object down: the
// certificate, and how the card holds it.
func describeCertificateObject(s piv.Slot, value []byte, cert *x509.Certificate, certErr error) []node {
	w, err := piv.ParseStoredCertificate(value)
	if err != nil {
		return []node{leaf("certificate object", err.Error())}
	}
	stored := "uncompressed"
	if w.Compressed {
		stored = fmt.Sprintf("gzip-compressed, %d bytes", len(w.Data))
	}
	out := []node{leaf("slot", s.String()), leaf("stored", stored)}
	if len(w.MSCUID) > 0 {
		out = append(out, leaf("MSCUID", hexOf(w.MSCUID)))
	}
	if certErr != nil {
		return append(out, leaf("certificate", certErr.Error()))
	}
	return append(out, describeCertificate("certificate", cert))
}

// bitLine is a BIT of on-card comparison, as SP 800-76-2 table 7 has it.
func bitLine(b []byte) string {
	bit, err := biometric.ParseBIT(b)
	if err != nil {
		return strings.ToUpper(hex.EncodeToString(b))
	}
	s := fmt.Sprintf("reference %02X, finger %d, format %04X:%04X", bit.Reference, bit.Header.Subtype, bit.Header.FormatOwner, bit.Header.FormatType)
	if p := bit.Header.Parameters; p != nil {
		s += fmt.Sprintf(", %d to %d minutiae", p.Minutiae[0], p.Minutiae[1])
	}
	return s
}
