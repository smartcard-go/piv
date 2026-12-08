package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // facial images in JPEG
	"os"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// The flags of the content signer, who signs what an issuer writes: the
// CHUID, the Security Object and the biometrics.
var signerFlags = []cli.Flag{
	&cli.StringFlag{Name: "signer-cert", Required: true, Usage: "the content signing certificate, PEM in `FILE`"},
	&cli.StringFlag{Name: "signer-key", Required: true, Usage: "its private key, PEM in `FILE`: PKCS #8, or an EC or RSA key"},
	&cli.StringFlag{Name: "digest", Value: "sha256", Usage: "the signature's `HASH`: sha256, sha384 or sha512"},
}

// contentSigner is the signer the flags name.
type contentSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
	hash crypto.Hash
}

func signerOf(cmd *cli.Command) (contentSigner, error) {
	digest := cmd.String("digest")
	if digest == "" { // a command whose signature's hash is the suite's
		digest = "sha256"
	}
	h, ok := map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}[digest]
	if !ok {
		return contentSigner{}, usage("--digest %q: sha256, sha384 or sha512", cmd.String("digest"))
	}
	b, err := os.ReadFile(cmd.String("signer-cert"))
	if err != nil {
		return contentSigner{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return contentSigner{}, usage("--signer-cert %s holds no PEM certificate", cmd.String("signer-cert"))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return contentSigner{}, err
	}
	key, err := readPrivateKey(cmd.String("signer-key"))
	if err != nil {
		return contentSigner{}, err
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return contentSigner{}, usage("--signer-key is not the key of --signer-cert")
	}
	return contentSigner{cert: cert, key: key, hash: h}, nil
}

// readPrivateKey reads a PEM private key: PKCS #8, SEC 1 or PKCS #1.
func readPrivateKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, usage("%s holds no PEM", path)
	}
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, usage("%s holds a %s, not a private key (an encrypted one is not taken)", path, block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, usage("%s holds a key of type %T, which does not sign", path, key)
	}
	return signer, nil
}

func issueCommand() *cli.Command {
	management := " The card's management key is read, in hex, from PIV_MANAGEMENT_KEY or asked for."
	return &cli.Command{
		Name:  "issue",
		Usage: "write and sign what an issuer puts on a card: the CHUID, the Security Object, the biometrics",
		Commands: []*cli.Command{
			issueCVCCommand(),
			{
				Name:  "chuid",
				Usage: "write a CHUID, signed by the content signer, SP 800-73-5 part 1 §3.1.2",
				Description: "The card UUID is new and random unless --card-uuid names it; the FASC-N is all zeros unless " +
					"--fascn gives it. A CHUID is not to change after issuance, so replacing one asks first." + management,
				Flags: append([]cli.Flag{
					&cli.StringFlag{Name: "expiry", Required: true, Usage: "the card's expiration `DATE`, YYYY-MM-DD, as printed on it"},
					&cli.StringFlag{Name: "fascn", Usage: "the FASC-N, 25 bytes in `HEX`"},
					&cli.StringFlag{Name: "card-uuid", Usage: "the card's `UUID`"},
					&cli.StringFlag{Name: "cardholder-uuid", Usage: "the cardholder's `UUID`"},
					forceFlag,
				}, append(signerFlags, administrationFlags...)...),
				Action: issueCHUID,
			},
			{
				Name:  "security-object",
				Usage: "write a Security Object over the card's objects, signed by the CHUID's content signer",
				Description: "Its hashes are of every object the card holds but the certificates and the secure messaging " +
					"signer, as SP 800-73-5 part 1 §3.1.7 recommends, or of those --objects names. The objects the PIN " +
					"guards are read with it, asked for or read from PIV_PIN." + management,
				Flags: append([]cli.Flag{
					&cli.StringSliceFlag{Name: "objects", Usage: "the `OBJECT`s to hash, by name: chuid, printed-information, ..."},
					forceFlag,
				}, append(signerFlags, administrationFlags...)...),
				Action: issueSecurityObject,
			},
			{
				Name:      "bio",
				Usage:     "write a biometric record, signed by the content signer, SP 800-76-2: a facial or iris image, or minutiae",
				ArgsUsage: "fingerprints|face|iris FILE",
				Description: "FILE is a JPEG or JPEG 2000 image for the face, a JPEG 2000 image for an iris (SP 800-76-2 " +
					"table 9's type 7, cropped and masked), and an INCITS 378 minutiae record for the fingerprints. The " +
					"record carries the CHUID's FASC-N and card UUID, so the CHUID is issued first." + management,
				Arguments:     []cli.Argument{&cli.StringArg{Name: "modality"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(modalityNames, files),
				Flags: append([]cli.Flag{
					&cli.StringFlag{Name: "eye", Value: "left", Usage: "the iris's `EYE`: left or right"},
					&cli.StringFlag{Name: "creator", Value: "piv", Usage: "the record's creator, up to 17 ASCII `CHARACTERS`"},
					&cli.StringFlag{Name: "valid-until", Usage: "the end of the record's validity period, `YYYY-MM-DD`; the CHUID's expiry by default"},
					forceFlag,
				}, append(signerFlags, administrationFlags...)...),
				Action: issueBio,
			},
		},
	}
}

func issueCHUID(ctx context.Context, cmd *cli.Command) error {
	expiry, err := time.Parse(time.DateOnly, cmd.String("expiry"))
	if err != nil {
		return usage("--expiry %q: YYYY-MM-DD", cmd.String("expiry"))
	}
	ch := piv.CHUID{Expiry: expiry}
	if s := cmd.String("fascn"); s != "" {
		if ch.FASCN, err = hex.DecodeString(s); err != nil || len(ch.FASCN) != 25 {
			return usage("--fascn: 25 bytes in hex")
		}
	}
	if s := cmd.String("card-uuid"); s != "" {
		if ch.CardUUID, err = uuid.Parse(s); err != nil {
			return usage("--card-uuid %q: %v", s, err)
		}
	} else if ch.CardUUID, err = randomUUID(); err != nil {
		return err
	}
	if s := cmd.String("cardholder-uuid"); s != "" {
		if ch.CardholderUUID, err = uuid.Parse(s); err != nil {
			return usage("--cardholder-uuid %q: %v", s, err)
		}
	}
	signer, err := signerOf(cmd)
	if err != nil {
		return err
	}
	if ch, err = ch.Signed(signer.cert, signer.key, signer.hash); err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if old, err := c.CHUID(ctx); err == nil {
			if err := confirm(cmd, fmt.Sprintf("replace the CHUID of card %s, which is not to change after issuance?", old.CardUUID)); err != nil {
				return err
			}
		}
		if err := c.Put(ctx, ch); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "CHUID: card %s, expires %s, signed by %s\n", ch.CardUUID, ch.Expiry.Format(time.DateOnly), signer.cert.Subject)
		return err
	})
}

// readObjects reads the objects wanted, verifying the PIN for those it
// guards. One the card does not hold is passed over, unless named.
func readObjects(ctx context.Context, c *piv.Card, wanted []tlv.Tag, named bool, prompt *pinPrompt) (map[tlv.Tag][]byte, error) {
	values := make(map[tlv.Tag][]byte)
	for _, t := range wanted {
		value, err := c.Object(ctx, t)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) && !prompt.asked {
			if err = verifyPrimary(ctx, c, prompt); err == nil {
				value, err = c.Object(ctx, t)
			}
		}
		switch {
		case errors.Is(err, iso7816.ErrFileNotFound) && !named:
			continue // not on this card
		case err != nil:
			return nil, fmt.Errorf("%s: %w", objectName(t), prompt.explain(err))
		}
		values[t] = value
	}
	return values, nil
}

// randomUUID is a new version 4 UUID, RFC 9562.
func randomUUID() (uuid.UUID, error) {
	var u uuid.UUID
	if _, err := rand.Read(u[:]); err != nil {
		return u, err
	}
	u[6] = u[6]&0x0F | 0x40 // version 4
	u[8] = u[8]&0x3F | 0x80 // the RFC's variant
	return u, nil
}

func issueSecurityObject(ctx context.Context, cmd *cli.Command) error {
	signer, err := signerOf(cmd)
	if err != nil {
		return err
	}
	var wanted []tlv.Tag
	for _, name := range cmd.StringSlice("objects") {
		t, ok := objects[strings.ToLower(name)]
		if !ok {
			return usage("--objects: %q is not an object: one of %s", name, names(objects))
		}
		wanted = append(wanted, t)
	}
	if wanted == nil {
		for name, t := range objects {
			if name != "security-object" && name != "sm-signer" {
				wanted = append(wanted, t)
			}
		}
	}
	var prompt pinPrompt
	return administered(ctx, cmd, func(c *piv.Card) error {
		values, err := readObjects(ctx, c, wanted, len(cmd.StringSlice("objects")) > 0, &prompt)
		if err != nil {
			return err
		}
		if len(values) == 0 {
			return explained{msg: "the card holds none of the objects to hash", err: iso7816.ErrFileNotFound}
		}
		so, err := piv.NewSecurityObject(values, signer.cert, signer.key, signer.hash)
		if err != nil {
			return err
		}
		if _, err := c.Get[piv.SecurityObject](ctx); err == nil {
			if err := confirm(cmd, "replace the card's Security Object?"); err != nil {
				return err
			}
		}
		if err := c.Put(ctx, so); err != nil {
			return err
		}
		hashed := make([]string, 0, len(so.Mapping))
		for _, t := range wanted {
			if _, ok := values[t]; ok {
				hashed = append(hashed, objectName(t))
			}
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "Security Object: hashes %s, signed by %s\n", strings.Join(hashed, ", "), signer.cert.Subject)
		return err
	})
}

func issueBio(ctx context.Context, cmd *cli.Command) error {
	m, err := modalityArg(cmd)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(cmd.StringArg("file"))
	if err != nil {
		return err
	}
	if len(cmd.String("creator")) > 17 {
		return usage("--creator: at most 17 characters, SP 800-76-2 table 14 note 6")
	}
	signer, err := signerOf(cmd)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	r, err := biometricRecord(m.name, file, cmd.String("eye"), now)
	if err != nil {
		return err
	}
	r.Header.Created, r.Header.ValidFrom, r.Header.Creator = now, now, cmd.String("creator")
	if s := cmd.String("valid-until"); s != "" {
		if r.Header.ValidUntil, err = time.Parse(time.DateOnly, s); err != nil {
			return usage("--valid-until %q: YYYY-MM-DD", s)
		}
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if err != nil {
			return fmt.Errorf("the CHUID, which the record is bound to: %w", err)
		}
		if r.Header.ValidUntil.IsZero() {
			r.Header.ValidUntil = chuid.Expiry
		}
		if err := piv.SignBiometric(r, *chuid, signer.cert, signer.key, signer.hash); err != nil {
			return err
		}
		raw, err := r.MarshalBinary()
		if err != nil {
			return err
		}
		var obj piv.DataObject
		switch m.name {
		case "fingerprints":
			obj = piv.Fingerprints{Record: raw}
		case "face":
			obj = piv.FacialImage{Record: raw}
		default:
			obj = piv.IrisImages{Record: raw}
		}
		if err := confirmObject(ctx, cmd, c, obj.Tag()); err != nil {
			return err
		}
		if err := c.Put(ctx, obj); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%s: a record of %d bytes, signed by %s\n", m.name, len(raw), signer.cert.Subject)
		return err
	})
}

// biometricRecord wraps file in the record of its modality, as SP 800-76-2
// profiles it, with the header table 15 gives that modality.
func biometricRecord(modality string, file []byte, eye string, now time.Time) (*biometric.Record, error) {
	switch modality {
	case "fingerprints":
		m, err := biometric.ParseMinutiae(file)
		if err != nil {
			return nil, usage("the fingerprints: %v", err)
		}
		var quality byte
		for _, v := range m.Views {
			quality = max(quality, v.Quality)
		}
		return &biometric.Record{Header: biometric.Header{
			FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatMinutiae,
			Type: biometric.TypeFingerprint, DataType: dataProcessed, Quality: int8(min(quality, 100)),
		}, Data: file}, nil

	case "face":
		w, h, kind, err := imageSize(file)
		if err != nil {
			return nil, usage("the facial image: %v", err)
		}
		dataType := byte(biometric.ImageJPEG)
		if kind == "jpeg2000" {
			dataType = biometric.ImageJPEG2000
		}
		data, err := (&biometric.Facial{Images: []biometric.FacialImage{{
			Expression: expressionNeutral, ImageType: faceFullFrontal, DataType: dataType,
			Width: w, Height: h, ColorSpace: colorSpaceSRGB, SourceType: sourceDigitalStill, Image: file,
		}}}).MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &biometric.Record{Header: biometric.Header{
			FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatFacial,
			Type: biometric.TypeFacial, DataType: dataRaw, Quality: qualityNotComputed,
		}, Data: data}, nil

	case "iris":
		w, h, kind, err := imageSize(file)
		if err != nil || kind != "jpeg2000" {
			return nil, usage("the iris image: JPEG 2000, SP 800-76-2 table 9")
		}
		label, ok := map[string]byte{"left": eyeLeft, "right": eyeRight}[eye]
		if !ok {
			return nil, usage("--eye %q: left or right", eye)
		}
		data, err := (&biometric.Iris{Eyes: 1, Images: []biometric.IrisImage{{
			Captured: now, Number: 1, EyeLabel: label,
			ImageType: irisCroppedAndMasked, ImageFormat: biometric.ImageFormatJPEG2000, Properties: irisProperties,
			Width: w, Height: h, BitDepth: 8,
			CenterXLow: w / 2, CenterXHigh: w/2 + (w+1)%2, CenterYLow: h / 2, CenterYHigh: h/2 + (h+1)%2,
			Image: file,
		}}}).MarshalBinary()
		if err != nil {
			return nil, err
		}
		return &biometric.Record{Header: biometric.Header{
			FormatOwner: biometric.OwnerSC37, FormatType: biometric.FormatIris,
			Type: biometric.TypeIris, DataType: dataIntermediate, Quality: qualityNotComputed,
		}, Data: data}, nil
	}
	return nil, usage("%q is not a biometric", modality)
}

// The values SP 800-76-2 tables 9, 12 and 15 give the records' fields.
const (
	dataRaw          = 0b00100000 // CBEFF biometric data type: raw
	dataIntermediate = 0b01000000 // intermediate
	dataProcessed    = 0b10000000 // processed

	qualityNotComputed = -2

	expressionNeutral  = 1
	faceFullFrontal    = 1
	colorSpaceSRGB     = 1
	sourceDigitalStill = 2

	eyeLeft              = 1
	eyeRight             = 2
	irisCroppedAndMasked = 7
	irisProperties       = 0b01010101 // orientations given, progressive scan, no compression history
)

// imageSize is the width and height of a JPEG or JPEG 2000 image, and which
// it is.
func imageSize(b []byte) (width, height uint16, kind string, err error) {
	if w, h, ok := jpeg2000Size(b); ok {
		return w, h, "jpeg2000", nil
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, "", fmt.Errorf("neither JPEG nor JPEG 2000: %w", err)
	}
	if cfg.Width > 0xFFFF || cfg.Height > 0xFFFF {
		return 0, 0, "", fmt.Errorf("an image of %dx%d", cfg.Width, cfg.Height)
	}
	return uint16(cfg.Width), uint16(cfg.Height), format, nil //nolint:gosec // checked above
}

// jpeg2000Size reads the size of a JPEG 2000 image: from the image header box
// of a JP2 file, ISO/IEC 15444-1 Annex I, or the SIZ marker of a codestream,
// Annex A.
func jpeg2000Size(b []byte) (width, height uint16, ok bool) {
	jp2 := []byte{0x00, 0x00, 0x00, 0x0C, 'j', 'P', ' ', ' ', 0x0D, 0x0A, 0x87, 0x0A}
	codestream := []byte{0xFF, 0x4F, 0xFF, 0x51} // SOC, then SIZ
	switch {
	case bytes.HasPrefix(b, codestream) && len(b) >= 16:
		// SIZ: length 2, Rsiz 2, Xsiz 4, Ysiz 4.
		w, h := binary.BigEndian.Uint32(b[8:]), binary.BigEndian.Uint32(b[12:])
		return uint16(w), uint16(h), w <= 0xFFFF && h <= 0xFFFF //nolint:gosec // checked
	case bytes.HasPrefix(b, jp2):
		i := bytes.Index(b, []byte("ihdr"))
		if i < 0 || len(b) < i+12 {
			return 0, 0, false
		}
		h, w := binary.BigEndian.Uint32(b[i+4:]), binary.BigEndian.Uint32(b[i+8:])
		return uint16(w), uint16(h), w <= 0xFFFF && h <= 0xFFFF //nolint:gosec // checked
	}
	return 0, 0, false
}
