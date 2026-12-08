package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/smartcard-go/iso7816"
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
					"binary, so it goes to --out or a redirect." + pinNote,
				Arguments:     []cli.Argument{&cli.StringArg{Name: "modality"}},
				ShellComplete: completeArgs(modalityNames),
				Flags: []cli.Flag{
					outFlag,
					&cli.IntFlag{Name: "index", Usage: "the image's `INDEX`, from 0"},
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

// readBiometric reads m's record, verifying the PIN the card guards it with.
func readBiometric(ctx context.Context, c *piv.Card, m modality, prompt *pinPrompt) (*biometric.Record, error) {
	raw, err := m.read(ctx, c)
	if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		if err = verifyPrimary(ctx, c, prompt); err == nil {
			raw, err = m.read(ctx, c)
		}
	}
	if err != nil {
		return nil, prompt.explain(err)
	}
	return biometric.Parse(raw)
}

type cbeffJSON struct {
	Modality   string    `json:"modality"`
	Format     string    `json:"format"` // owner:type, such as 001B:0201
	Signed     bool      `json:"signed"`
	Encrypted  bool      `json:"encrypted"`
	Created    time.Time `json:"created"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
	Quality    int8      `json:"quality"`
	Creator    string    `json:"creator"`
	DataLength int       `json:"data_length"`
	Fingers    []any     `json:"fingers,omitempty"`
	Images     []any     `json:"images,omitempty"`
}

func bioShow(ctx context.Context, cmd *cli.Command) error {
	m, err := modalityArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		r, err := readBiometric(ctx, c, m, &prompt)
		if err != nil {
			return err
		}
		h := r.Header
		out := cbeffJSON{
			Modality: m.name, Format: fmt.Sprintf("%04X:%04X", h.FormatOwner, h.FormatType),
			Signed: h.SecurityOptions&0x01 != 0, Encrypted: h.SecurityOptions&0x02 != 0,
			Created: h.Created, ValidFrom: h.ValidFrom, ValidUntil: h.ValidUntil,
			Quality: h.Quality, Creator: h.Creator, DataLength: len(r.Data),
		}
		if err := decodeRecord(r, &out); err != nil {
			return err
		}
		return report(cmd, &out, out.write)
	})
}

// decodeRecord adds what the record's data block holds.
func decodeRecord(r *biometric.Record, out *cbeffJSON) error {
	type finger struct {
		Position byte `json:"position"`
		Quality  byte `json:"quality"`
		Minutiae int  `json:"minutiae"`
	}
	type image struct {
		Label  string `json:"label"`
		Format string `json:"format"`
		Width  uint16 `json:"width"`
		Height uint16 `json:"height"`
		Size   int    `json:"size"`
	}
	switch r.Header.FormatType {
	case biometric.FormatMinutiae:
		m, err := r.Minutiae()
		if err != nil {
			return err
		}
		for _, v := range m.Views {
			out.Fingers = append(out.Fingers, finger{Position: v.Position, Quality: v.Quality, Minutiae: len(v.Minutiae)})
		}
	case biometric.FormatFacial:
		f, err := r.Facial()
		if err != nil {
			return err
		}
		for i, img := range f.Images {
			format := map[byte]string{biometric.ImageJPEG: "JPEG", biometric.ImageJPEG2000: "JPEG 2000"}[img.DataType]
			out.Images = append(out.Images, image{Label: fmt.Sprintf("face %d", i), Format: format, Width: img.Width, Height: img.Height, Size: len(img.Image)})
		}
	case biometric.FormatIris:
		ir, err := r.Iris()
		if err != nil {
			return err
		}
		for _, img := range ir.Images {
			eye := map[byte]string{1: "left eye", 2: "right eye"}[img.EyeLabel]
			out.Images = append(out.Images, image{Label: eye, Format: "JPEG 2000", Width: img.Width, Height: img.Height, Size: len(img.Image)})
		}
	}
	return nil
}

func (c *cbeffJSON) write(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	signed := "signed"
	if !c.Signed {
		signed = "not signed"
	}
	if c.Encrypted {
		signed += ", encrypted"
	}
	_, _ = fmt.Fprintf(tw, "record\t%s, format %s, %s\n", c.Modality, c.Format, signed)
	_, _ = fmt.Fprintf(tw, "created\t%s\n", c.Created.Format(time.DateTime))
	if !c.ValidUntil.IsZero() {
		_, _ = fmt.Fprintf(tw, "valid\t%s to %s\n", c.ValidFrom.Format(time.DateOnly), c.ValidUntil.Format(time.DateOnly))
	}
	_, _ = fmt.Fprintf(tw, "creator\t%s\n", c.Creator)
	_, _ = fmt.Fprintf(tw, "quality\t%d\n", c.Quality)
	for _, f := range c.Fingers {
		_, _ = fmt.Fprintf(tw, "finger\t%+v\n", f)
	}
	for _, i := range c.Images {
		_, _ = fmt.Fprintf(tw, "image\t%+v\n", i)
	}
	return tw.Flush()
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
	return outputBinary(cmd, data)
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
	Modality string `json:"modality"`
	Present  bool   `json:"present"`
	signatureJSON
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
