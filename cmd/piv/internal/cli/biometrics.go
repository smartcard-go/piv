package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/iso7816/tlv"
	j2k "github.com/smartcard-go/jpeg2000"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

type modality struct {
	name   string
	object tlv.Tag
	read   func(context.Context, *piv.Card) ([]byte, error)
	verify func(record []byte, chuid piv.CHUID, opts x509.VerifyOptions) (*x509.Certificate, error)
}

var modalities = []modality{
	{
		name:   "fingerprints",
		object: piv.ObjectFingerprints,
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
		name:   "face",
		object: piv.ObjectFacialImage,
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
		name:   "iris",
		object: piv.ObjectIrisImages,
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

func parseModalityArg(args []string) (modality, error) {
	arg := argAt(args, 0)
	if arg == "" {
		return modality{}, clierr.Usage("give the biometric: fingerprints, face or iris")
	}
	for _, m := range modalities {
		if strings.EqualFold(arg, m.name) {
			return m, nil
		}
	}
	return modality{}, clierr.Usage("%q is not a biometric: fingerprints, face or iris", arg)
}

const bioPINNote = " The card releases the biometrics only after the PIN, which is asked for, or read from PIV_PIN."

func (a *App) biometricsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "biometrics",
		Aliases: []string{"bio"},
		Short:   "the cardholder's fingerprints, face and iris images",
	}
	cmd.AddCommand(a.biometricsShowCmd(), a.biometricsExportCmd())
	return cmd
}

func (a *App) biometricsShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "show fingerprints|face|iris",
		Short:             "show a biometric record: its CBEFF header, and what it holds",
		Long:              "The fingerprints are minutiae, the face and iris images." + bioPINNote,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeModalities),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := parseModalityArg(args)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			prompt := session.PINPrompt{Session: a.Session}
			var rec *render.RecordJSON
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				raw, err := readBiometricRaw(ctx, c, m, &prompt)
				if err != nil {
					return err
				}
				rec, err = render.DescribeRecord(m.name, raw)
				return err
			})
			if err != nil {
				return err
			}
			return a.Report(rec, rec.Write)
		},
	}
}

func (a *App) biometricsExportCmd() *cobra.Command {
	var outPath string
	var index int
	var asPNGFlag bool
	cmd := &cobra.Command{
		Use:   "export fingerprints|face|iris",
		Short: "write a facial or iris image, as the card holds it (JPEG or JPEG 2000), or the fingerprint minutiae record",
		Long: "--index picks among the images of a record that holds more than one; the image is " +
			"binary, so it goes to --out or a redirect. --png writes the image decoded, as PNG, JPEG 2000 " +
			"included, for a viewer that reads no JPEG 2000." + bioPINNote,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeModalities),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := parseModalityArg(args)
			if err != nil {
				return err
			}
			if asPNGFlag && m.name == "fingerprints" {
				return clierr.Usage("--png: the fingerprints are a minutiae record, not an image")
			}
			ctx := cmd.Context()
			prompt := session.PINPrompt{Session: a.Session}
			var data []byte
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				raw, err := readBiometricRaw(ctx, c, m, &prompt)
				if err != nil {
					return err
				}
				r, err := biometric.Parse(raw)
				if err != nil {
					return err
				}
				data, err = exportBiometricData(r, index)
				return err
			})
			if err != nil {
				return err
			}
			if asPNGFlag {
				if data, err = encodePNG(data); err != nil {
					return err
				}
			}
			return a.OutputBinary(outPath, data)
		},
	}
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	cmd.Flags().IntVar(&index, "index", 0, "the image's INDEX, from 0")
	markNoFileFlags(cmd, "index")
	cmd.Flags().BoolVar(&asPNGFlag, "png", false, "decode the image and write it as PNG")
	return cmd
}

func readBiometricRaw(ctx context.Context, c *piv.Card, m modality, prompt *session.PINPrompt) ([]byte, error) {
	raw, err := session.ReadGuarded(ctx, c, prompt, m.object, func() ([]byte, error) { return m.read(ctx, c) })
	if err != nil {
		return nil, prompt.Explain(err)
	}
	return raw, nil
}

func encodePNG(data []byte) ([]byte, error) {
	var (
		img    image.Image
		format string
		err    error
	)
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8}):
		format = "jpeg"
		img, err = jpeg.Decode(bytes.NewReader(data))
	case bytes.HasPrefix(data, []byte{0x00, 0x00, 0x00, 0x0C}), bytes.HasPrefix(data, []byte{0xFF, 0x4F}):
		format = "jpeg2000"
		img, err = j2k.Decode(bytes.NewReader(data))
	default:
		img, format, err = image.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, fmt.Errorf("the image: %w", err)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, fmt.Errorf("the image, %s, as PNG: %w", format, err)
	}
	return out.Bytes(), nil
}

func exportBiometricData(r *biometric.Record, index int) ([]byte, error) {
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
		return nil, clierr.Usage("--index %d: the record holds %d images", index, len(images))
	}
	return images[index], nil
}
