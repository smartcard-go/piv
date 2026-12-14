package piv_test

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// issuer is a PIV issuer: a CA, and a content signing certificate it
// issued, with its key.
type issuer struct {
	roots  *x509.CertPool
	ca     *x509.Certificate
	caKey  crypto.Signer
	cert   *x509.Certificate
	key    crypto.Signer
	verify x509.VerifyOptions
}

func newIssuer(t *testing.T, ekus ...asn1.ObjectIdentifier) issuer {
	t.Helper()
	ca, caKey := authority(t)
	is := issuer{ca: ca, caKey: caKey, roots: x509.NewCertPool()}
	is.roots.AddCert(ca)
	is.verify = x509.VerifyOptions{Roots: is.roots}
	is.cert, is.key = is.contentSigner(t, ekus...)
	return is
}

// contentSigner is a new content signing certificate the issuer's CA
// issued, and its key.
func (is issuer) contentSigner(t *testing.T, ekus ...asn1.ObjectIdentifier) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := ecKey(t, elliptic.P256())
	if ekus == nil {
		ekus = []asn1.ObjectIdentifier{piv.OIDContentSigning}
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{CommonName: "content signer", Organization: []string{"Agency"}},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, is.ca, key.Public(), is.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newCHUID() piv.CHUID {
	ch := piv.CHUID{FASCN: make([]byte, 25), Expiry: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)}
	ch.CardUUID[0] = 0x42
	return ch
}

func TestASignedCHUIDVerifies(t *testing.T) {
	is := newIssuer(t)
	ch := newCHUID()
	ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card := pivtest.NewCard()
	card.SetCHUID(ch)
	got, err := selected(t, card).CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	signer, chains, err := got.VerifySignature(is.verify)
	if err != nil {
		t.Fatal(err)
	}
	if !signer.Equal(is.cert) || len(chains) != 1 {
		t.Errorf("signed by %v, %d chains", signer.Subject, len(chains))
	}
}

// The signature is over the CHUID; a CHUID that changed after it no longer
// verifies.
func TestATamperedCHUIDFails(t *testing.T) {
	is := newIssuer(t)
	ch := newCHUID()
	ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	ch.Expiry = ch.Expiry.AddDate(10, 0, 0)
	card := pivtest.NewCard()
	card.SetCHUID(ch)
	got, err := selected(t, card).CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := got.VerifySignature(is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySignature = %v, want ErrSignature", err)
	}
}

func TestAnUnsignedCHUID(t *testing.T) {
	ch := newCHUID()
	if _, _, err := ch.VerifySignature(x509.VerifyOptions{}); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySignature = %v, want ErrSignature", err)
	}
}

// Part 1 §3.1.2.1 and FIPS 201-3 §4.2.1: the content signing certificate
// asserts id-PIV-content-signing, chains to the roots, and is named in
// pivSigner-DN.
func TestTheCHUIDSignerIsChecked(t *testing.T) {
	t.Run("no id-PIV-content-signing", func(t *testing.T) {
		is := newIssuer(t, piv.OIDCardAuth)
		ch := newCHUID()
		ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ch.VerifySignature(is.verify); !errors.Is(err, piv.ErrSignature) {
			t.Errorf("VerifySignature = %v", err)
		}
	})
	t.Run("another PKI", func(t *testing.T) {
		is, other := newIssuer(t), newIssuer(t)
		ch := newCHUID()
		ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ch.VerifySignature(other.verify); !errors.Is(err, piv.ErrSignature) {
			t.Errorf("VerifySignature = %v", err)
		}
	})
	t.Run("a pivSigner-DN that is not the signer", func(t *testing.T) {
		is := newIssuer(t)
		ch := newCHUID()
		content := chuidContent(t, ch, 0x3E)
		dn, err := cms.NewAttribute(piv.OIDSignerDN, pkix.Name{CommonName: "someone else"}.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		ch.Signature, err = cms.Sign(content, is.cert, is.key, cms.SignOptions{
			ContentType: piv.OIDCHUIDSecurityObject, Detached: true, Attributes: []cms.Attribute{dn},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ch.VerifySignature(is.verify); !errors.Is(err, piv.ErrSignature) {
			t.Errorf("VerifySignature = %v", err)
		}
	})
}

// chuidContent is ch's elements without those tagged drop, as an issuer
// signs them.
func chuidContent(t *testing.T, ch piv.CHUID, drop ...tlv.Tag) []byte {
	t.Helper()
	value, err := ch.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var content []byte
	for obj, err := range tlv.All(value) {
		if err != nil {
			t.Fatal(err)
		}
		skip := false
		for _, d := range drop {
			skip = skip || obj.Tag == d
		}
		if !skip {
			content = tlv.Append(content, obj.Tag, obj.Value)
		}
	}
	return content
}

// FIPS 201-3 table B-1 leaves open whether the error detection code, after
// the signature, is signed: an issuer that leaves it out verifies too.
func TestACHUIDSignedWithoutItsErrorDetectionCode(t *testing.T) {
	is := newIssuer(t)
	ch := newCHUID()
	content := chuidContent(t, ch, 0x3E, 0xFE)
	dn, err := cms.NewAttribute(piv.OIDSignerDN, asn1.RawValue{FullBytes: is.cert.RawSubject})
	if err != nil {
		t.Fatal(err)
	}
	ch.Signature, err = cms.Sign(content, is.cert, is.key, cms.SignOptions{
		ContentType: piv.OIDCHUIDSecurityObject, Detached: true, Attributes: []cms.Attribute{dn},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.VerifySignature(is.verify); err != nil {
		t.Error(err)
	}
}

// issuedCardWith is a card holding chuid and the objects.
func issuedCardWith(t *testing.T, chuid piv.CHUID, objects ...piv.DataObject) *pivtest.Card {
	t.Helper()
	card := pivtest.NewCard()
	card.SetCHUID(chuid)
	for _, o := range objects {
		card.Set(o)
	}
	return card
}

// issued is a card whose CHUID the issuer signed, with printed information
// and key history, and a Security Object over those three.
func issuedCard(t *testing.T, is issuer) (*pivtest.Card, map[tlv.Tag][]byte) {
	t.Helper()
	card := pivtest.NewCard()
	ch := newCHUID()
	ch, err := ch.Signed(is.cert, is.key, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	objects := make(map[tlv.Tag][]byte)
	for _, v := range []piv.DataObject{
		ch,
		piv.PrintedInformation{Name: "A. Person", Expiry: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)},
		piv.KeyHistory{OnCardCerts: 1},
	} {
		value, err := v.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		objects[v.Tag()] = value
		card.SetObject(v.Tag(), value)
	}
	so, err := piv.NewSecurityObject(objects, is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(so)
	return card, objects
}

func TestTheSecurityObjectVouchesForTheObjects(t *testing.T) {
	is := newIssuer(t)
	card, _ := issuedCard(t, is)
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	checked, err := c.VerifySecurityObject(t.Context(), is.verify)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked) != 3 {
		t.Errorf("checked %v", checked)
	}
}

// A Printed Information spliced in from another card is caught.
func TestASplicedObjectIsCaught(t *testing.T) {
	is := newIssuer(t)
	card, _ := issuedCard(t, is)
	card.Set(piv.PrintedInformation{Name: "Someone Else", Expiry: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)})
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifySecurityObject(t.Context(), is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySecurityObject = %v, want ErrSignature", err)
	}
}

func TestASecurityObjectSignedByAnotherKey(t *testing.T) {
	is, other := newIssuer(t), newIssuer(t)
	card, objects := issuedCard(t, is)
	so, err := piv.NewSecurityObject(objects, other.cert, other.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(so)
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifySecurityObject(t.Context(), is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySecurityObject = %v, want ErrSignature", err)
	}
}

// The Security Object hashes an object's value; one that hashed the value
// in its 53, as the standards might also be read, is taken too.
func TestAHashOfTheWrappedObjectIsTaken(t *testing.T) {
	is := newIssuer(t)
	card, objects := issuedCard(t, is)
	wrapped := make(map[tlv.Tag][]byte)
	for tag, value := range objects {
		wrapped[tag] = tlv.Append(nil, 0x53, value)
	}
	so, err := piv.NewSecurityObject(wrapped, is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(so)
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifySecurityObject(t.Context(), is.verify); err != nil {
		t.Error(err)
	}
}

// The PIV-I profile's content signing usage is taken as FIPS 201-3's is.
func TestAPIVIContentSignerVerifies(t *testing.T) {
	is := newIssuer(t, piv.OIDPIVIContentSigning)
	ch := newCHUID()
	ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.VerifySignature(is.verify); err != nil {
		t.Error(err)
	}
}

// A Security Object of content type 1.3.27.1.1.1, as issuers write it, is
// read and verified as one of 2.23.136.1.1.1.
func TestASecurityObjectUnderThe1327Arc(t *testing.T) {
	is := newIssuer(t)
	card, objects := issuedCard(t, is)
	lds, _, err := mustContents(t, objects, is)
	if err != nil {
		t.Fatal(err)
	}
	der, err := cms.Sign(lds, is.cert, is.key, cms.SignOptions{ContentType: piv.OIDLDSSecurityObjectArc1327, OmitCertificates: true})
	if err != nil {
		t.Fatal(err)
	}
	so, err := piv.NewSecurityObject(objects, is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	so.SignedData = der
	card.Set(so)
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifySecurityObject(t.Context(), is.verify); err != nil {
		t.Error(err)
	}
}

// mustContents is the LDS Security Object a Security Object of objects
// encapsulates.
func mustContents(t *testing.T, objects map[tlv.Tag][]byte, is issuer) ([]byte, int, error) {
	t.Helper()
	so, err := piv.NewSecurityObject(objects, is.cert, is.key, crypto.SHA256)
	if err != nil {
		return nil, 0, err
	}
	sd, err := cms.Parse(so.SignedData)
	if err != nil {
		return nil, 0, err
	}
	return sd.Content, len(sd.Content), nil
}

// The signature vouches for Raw: fields changed after the CHUID was read are
// not what it signed, and fail.
func TestACHUIDChangedAfterItWasReadFails(t *testing.T) {
	is := newIssuer(t)
	ch, err := newCHUID().Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card := pivtest.NewCard()
	card.SetCHUID(ch)
	got, err := selected(t, card).CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Raw == nil {
		t.Fatal("no Raw value read")
	}
	if _, _, err := got.VerifySignature(is.verify); err != nil {
		t.Fatal(err)
	}
	got.Expiry = got.Expiry.AddDate(10, 0, 0)
	if _, _, err := got.VerifySignature(is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySignature of a changed CHUID = %v, want ErrSignature", err)
	}
	got.Raw = nil // the fields alone, as MarshalBinary writes them
	if _, _, err := got.VerifySignature(is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifySignature of the changed fields = %v, want ErrSignature", err)
	}
}
