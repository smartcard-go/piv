package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // a facial image in JPEG, for --png
	"image/png"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/smartcard-go/iso7816"
	_ "github.com/smartcard-go/jpeg2000" // a facial or iris image in JPEG 2000, for --png
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// modality is a biometric object, as bio names it.
type modality struct {
	name   string
	read   func(context.Context, *piv.Card) ([]byte, error)
	verify func(record []byte, chuid piv.CHUID, opts x509.VerifyOptions) (*x509.Certificate, error)
}

var modalities = []modality{
	{
		name: "fingerprints",
		read: func(ctx context.Context, c *piv.Card) ([]byte, error) {
			f, err := c.Get[piv.Fingerprints](ctx)
			if err != nil {
				return nil, err
			}
			return f.Record, nil
		},
		verify: func(r []byte, ch piv.CHUID, o x509.VerifyOptions) (*x509.Certificate, error) {
			return piv.Fingerprints{Record: r}.VerifySignature(ch, o)
		},
	},
	{
		name: "face",
		read: func(ctx context.Context, c *piv.Card) ([]byte, error) {
			f, err := c.Get[piv.FacialImage](ctx)
			if err != nil {
				return nil, err
			}
			return f.Record, nil
		},
		verify: func(r []byte, ch piv.CHUID, o x509.VerifyOptions) (*x509.Certificate, error) {
			return piv.FacialImage{Record: r}.VerifySignature(ch, o)
		},
	},
	{
		name: "iris",
		read: func(ctx context.Context, c *piv.Card) ([]byte, error) {
			i, err := c.Get[piv.IrisImages](ctx)
			if err != nil {
				return nil, err
			}
			return i.Record, nil
		},
		verify: func(r []byte, ch piv.CHUID, o x509.VerifyOptions) (*x509.Certificate, error) {
			return piv.IrisImages{Record: r}.VerifySignature(ch, o)
		},
	},
}

func modalityArg(cmd *cli.Command) (modality, error) {
	for _, m := range modalities {
		if strings.EqualFold(cmd.StringArg("modality"), m.name) {
			return m, nil
		}
	}
	return modality{}, usage("%q is not a biometric: fingerprints, face or iris", cmd.StringArg("modality"))
}

func bioCommand() *cli.Command {
	pinNote := " The card releases the biometrics only after the PIN, which is asked for, or read from PIV_PIN."
	return &cli.Command{
		Name:  "bio",
		Usage: "the cardholder's biometrics, as SP 800-76-2 records them: show, export and verify",
		Commands: []*cli.Command{
			{
				Name:          "show",
				Usage:         "show a biometric record: its CBEFF header, and what it holds",
				ArgsUsage:     "fingerprints|face|iris",
				Description:   "The fingerprints are minutiae, the face and iris images." + pinNote,
				Arguments:     []cli.Argument{&cli.StringArg{Name: "modality"}},
				ShellComplete: completeArgs(modalityNames),
				Action:        bioShow,
			},
			{
				Name:      "export",
				Usage:     "write a facial or iris image, as the card holds it (JPEG or JPEG 2000), or the fingerprint minutiae record",
				ArgsUsage: "fingerprints|face|iris",
				Description: "--index picks among the images of a record that holds more than one; the image is " +
					"binary, so it goes to --out or a redirect. --png writes the image decoded, as PNG, JPEG 2000 " +
					"included, for a viewer that reads no JPEG 2000." + pinNote,
				Arguments:     []cli.Argument{&cli.StringArg{Name: "modality"}},
				ShellComplete: completeArgs(modalityNames),
				Flags: []cli.Flag{
					outFlag(),
					&cli.IntFlag{Name: "index", Usage: "the image's `INDEX`, from 0"},
					&cli.BoolFlag{Name: "png", Usage: "decode the image and write it as PNG"},
				},
				Action: bioExport,
			},
			{
				Name:        "verify",
				Usage:       "check each biometric record's signature against the CHUID, as SP 800-76-2 §9.3 has it",
				Description: "The CHUID's content signing certificate is validated against --roots." + pinNote,
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "roots", Required: true, Usage: "the trust anchors, as PEM certificates in `FILE`"},
				},
				Action: bioVerify,
			},
		},
	}
}

// readBiometricRaw reads m's record, verifying the PIN the card guards it
// with.
func readBiometricRaw(ctx context.Context, c *piv.Card, m modality, prompt *pinPrompt) ([]byte, error) {
	raw, err := m.read(ctx, c)
	if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		if err = verifyPrimary(ctx, c, prompt); err == nil {
			raw, err = m.read(ctx, c)
		}
	}
	if err != nil {
		return nil, prompt.explain(err)
	}
	return raw, nil
}

// readBiometric reads m's record, parsed.
func readBiometric(ctx context.Context, c *piv.Card, m modality, prompt *pinPrompt) (*biometric.Record, error) {
	raw, err := readBiometricRaw(ctx, c, m, prompt)
	if err != nil {
		return nil, err
	}
	return biometric.Parse(raw)
}

func bioShow(ctx context.Context, cmd *cli.Command) error {
	m, err := modalityArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		raw, err := readBiometricRaw(ctx, c, m, &prompt)
		if err != nil {
			return err
		}
		out, err := describeRecord(m.name, raw)
		if err != nil {
			return err
		}
		return report(cmd, out, out.write)
	})
}

func bioExport(ctx context.Context, cmd *cli.Command) error {
	m, err := modalityArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	var data []byte
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		r, err := readBiometric(ctx, c, m, &prompt)
		if err != nil {
			return err
		}
		data, err = exportOf(r, cmd.Int("index"))
		return err
	})
	if err != nil {
		return err
	}
	if cmd.Bool("png") {
		if m.name == "fingerprints" {
			return usage("--png: the fingerprints are a minutiae record, not an image")
		}
		if data, err = asPNG(data); err != nil {
			return err
		}
	}
	return outputBinary(cmd, data)
}

// asPNG is an image, JPEG or JPEG 2000 as the card holds it, as PNG.
func asPNG(data []byte) ([]byte, error) {
	img, format, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("the image: %w", err)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, fmt.Errorf("the image, %s, as PNG: %w", format, err)
	}
	return out.Bytes(), nil
}

// exportOf is what export writes of r: the image at index, or the minutiae
// record.
func exportOf(r *biometric.Record, index int) ([]byte, error) {
	var images [][]byte
	switch r.Header.FormatType {
	case biometric.FormatMinutiae:
		return r.Data, nil
	case biometric.FormatFacial:
		f, err := r.Facial()
		if err != nil {
			return nil, err
		}
		for _, img := range f.Images {
			images = append(images, img.Image)
		}
	case biometric.FormatIris:
		ir, err := r.Iris()
		if err != nil {
			return nil, err
		}
		for _, img := range ir.Images {
			images = append(images, img.Image)
		}
	default:
		return r.Data, nil
	}
	if index < 0 || index >= len(images) {
		return nil, usage("--index %d: the record holds %d images", index, len(images))
	}
	return images[index], nil
}

type bioVerifyJSON struct {
	signatureJSON

	Modality string `json:"modality"`
	Present  bool   `json:"present"`
}

func bioVerify(ctx context.Context, cmd *cli.Command) error {
	roots, err := certPool(cmd.String("roots"))
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{Roots: roots}
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if err != nil {
			return fmt.Errorf("the CHUID: %w", err)
		}
		if err := verifyPrimary(ctx, c, &prompt); err != nil {
			return prompt.explain(err)
		}
		var results []bioVerifyJSON
		var failed error
		for _, m := range modalities {
			res := bioVerifyJSON{Modality: m.name}
			raw, err := m.read(ctx, c)
			switch {
			case errors.Is(err, iso7816.ErrFileNotFound):
				results = append(results, res)
				continue
			case err != nil:
				return err
			}
			res.Present = true
			signer, err := m.verify(raw, *chuid, opts)
			if err != nil {
				res.Error, failed = err.Error(), errors.Join(failed, err)
			} else {
				res.Valid, res.Signer = true, signer.Subject.String()
			}
			results = append(results, res)
		}
		if err := report(cmd, results, func(w io.Writer) error {
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			for _, r := range results {
				what := "none"
				if r.Present {
					what = r.String()
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\n", r.Modality, what)
			}
			return tw.Flush()
		}); err != nil {
			return err
		}
		return failed
	})
}
