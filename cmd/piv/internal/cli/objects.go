package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

type typedObject struct {
	get   func(context.Context, *piv.Card) (any, error)
	fresh func() piv.DataObject
}

func typedOf[T any, P piv.DataObjectPtr[T]]() typedObject {
	return typedObject{
		get:   func(ctx context.Context, c *piv.Card) (any, error) { return c.Get[T, P](ctx) },
		fresh: func() piv.DataObject { return P(new(T)) },
	}
}

var typedObjects = map[string]typedObject{
	"capability":          typedOf[piv.CapabilityContainer](),
	"chuid":               typedOf[piv.CHUID](),
	"fingerprints":        typedOf[piv.Fingerprints](),
	"security-object":     typedOf[piv.SecurityObject](),
	"facial-image":        typedOf[piv.FacialImage](),
	"printed-information": typedOf[piv.PrintedInformation](),
	"discovery":           typedOf[piv.Discovery](),
	"key-history":         typedOf[piv.KeyHistory](),
	"iris-images":         typedOf[piv.IrisImages](),
	"biometric-group":     typedOf[piv.BiometricGroup](),
	"sm-signer":           typedOf[piv.SecureMessagingSigner](),
	"pairing-code":        typedOf[piv.PairingCode](),
}

type objectSpec struct {
	name     string
	specName string // Official NIST SP 800-73-5 Part 1, Table 3 name
	tag      tlv.Tag
	pin      bool
	aliases  []string
}

var pivObjectSpecs = []objectSpec{
	{"biometric-group", "Biometric Information Templates Group Template", piv.ObjectBiometricGroup, false, []string{"biometric-information-templates-group-template", "bit-group", "bitgt"}},
	{"capability", "Card Capability Container", piv.ObjectCapability, false, []string{"card-capability-container", "ccc"}},
	{"chuid", "Card Holder Unique Identifier", piv.ObjectCHUID, false, []string{"card-holder-unique-identifier"}},
	{"discovery", "Discovery Object", piv.ObjectDiscovery, false, []string{"discovery-object"}},
	{"facial-image", "Cardholder Facial Image", piv.ObjectFacialImage, true, []string{"cardholder-facial-image"}},
	{"fingerprints", "Cardholder Fingerprints", piv.ObjectFingerprints, true, []string{"cardholder-fingerprints"}},
	{"iris-images", "Cardholder Iris Images", piv.ObjectIrisImages, true, []string{"cardholder-iris-images"}},
	{"key-history", "Key History Object", piv.ObjectKeyHistory, false, []string{"key-history-object"}},
	{"pairing-code", "Pairing Code Reference Data Container", piv.ObjectPairingCode, true, []string{"pairing-code-reference-data-container"}},
	{"printed-information", "Printed Information", piv.ObjectPrintedInformation, true, nil},
	{"security-object", "Security Object", piv.ObjectSecurityObject, false, nil},
	{"sm-signer", "Secure Messaging Certificate Signer", piv.ObjectSecureMessagingSigner, false, []string{"secure-messaging-certificate-signer"}},
}

var objectAliases = func() map[string]string {
	m := make(map[string]string, len(pivObjectSpecs)*2)
	for _, s := range pivObjectSpecs {
		m[s.name] = s.name
		for _, a := range s.aliases {
			m[a] = s.name
		}
	}
	return m
}()

var objectTags = func() map[string]tlv.Tag {
	m := make(map[string]tlv.Tag, len(typedObjects))
	for name, t := range typedObjects {
		m[name] = t.fresh().Tag()
	}
	return m
}()

func canonicalObjectName(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	if canon, ok := objectAliases[name]; ok {
		return canon
	}
	return name
}

func parseObjectArg(args []string) (tlv.Tag, error) {
	raw := argAt(args, 0)
	name := canonicalObjectName(raw)
	if name == "" {
		return 0, clierr.Usage("give an OBJECT, such as chuid; piv objects list lists those the card holds")
	}
	if t, ok := objectTags[name]; ok {
		return t, nil
	}
	if t, ok := parseTag(name); ok {
		return t, nil
	}
	return 0, clierr.Usage("%q is not an object: a tag in hex, or one of %s", raw, sortedNames(objectTags))
}

func (a *App) objectsCmd() *cobra.Command {
	desc := "OBJECT is a tag in hex, such as 5fc102, or one of " + sortedNames(objectTags) + ". " +
		"A value is the object's, without the 53 (or 7E, 7F61) it is wrapped in."
	cmd := &cobra.Command{
		Use:     "objects",
		Aliases: []string{"object"},
		Short:   "read and write the card's data objects",
		Long:    desc,
	}
	cmd.AddCommand(
		a.objectsListCmd(),
		a.objectsShowCmd(),
		a.objectsExportCmd(),
		a.objectsImportCmd(desc),
	)
	return cmd
}

func (a *App) objectsListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list the objects the card holds, and their sizes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type row struct {
				tag  tlv.Tag
				name string
			}
			var rows []row
			for name, tag := range objectTags {
				rows = append(rows, row{tag, name})
			}
			slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.name, b.name) })
			for s := range piv.Slots() {
				tag, _ := s.CertificateObject()
				rows = append(rows, row{tag, "certificate " + s.String()})
			}
			ctx := cmd.Context()
			out := []render.ObjectJSON{}
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				for _, r := range rows {
					value, err := c.Object(ctx, r.tag)
					o := render.ObjectJSON{Tag: r.tag.String(), Name: r.name}
					switch {
					case errors.Is(err, piv.ErrSecurityNotSatisfied):
						o.Status = "guarded"
					case errors.Is(err, piv.ErrEmpty):
						o.Status = "empty"
					case errors.Is(err, piv.ErrNotFound):
						continue
					case err != nil:
						return err
					default:
						o.Status, o.Size = "present", len(value)
					}
					out = append(out, o)
				}
				return nil
			})
			if err != nil {
				return err
			}
			return a.Report(out, func(w io.Writer) error { return render.WriteObjects(w, out) })
		},
	}
}

func (a *App) objectsShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show OBJECT",
		Short: "show OBJECT decoded, every element named",
		Long: "OBJECT is one of " + sortedNames(typedObjects) + " (or a NIST SP 800-73-5 name or hex tag). " +
			"One the PIN guards asks for it, or reads PIV_PIN.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeObjects),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw := argAt(args, 0)
			name := canonicalObjectName(raw)
			if tag, ok := parseTag(name); ok {
				if s, ok := piv.SlotOfObject(tag); ok {
					return a.showCertificateObject(cmd.Context(), s)
				}
				for n, t := range objectTags {
					if t == tag {
						name = n
					}
				}
			}
			if t, ok := typedObjects[name]; ok {
				return a.showTypedObject(cmd.Context(), t)
			}
			if slot, ok := strings.CutPrefix(name, "cert-"); ok {
				return clierr.Usage("a slot's certificate is shown by piv certificates show %s", slot)
			}
			return clierr.Usage("%q is not an object: one of %s", raw, sortedNames(typedObjects))
		},
	}
}

func (a *App) objectsExportCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:               "export OBJECT",
		Short:             "write OBJECT's value",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeObjects),
		RunE: func(cmd *cobra.Command, args []string) error {
			object, err := parseObjectArg(args)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var value []byte
			prompt := session.PINPrompt{Session: a.Session}
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				value, err = session.ReadGuarded(ctx, c, &prompt, object, func() ([]byte, error) { return c.Object(ctx, object) })
				if err != nil {
					return prompt.Explain(err)
				}
				return nil
			})
			if err != nil {
				return err
			}
			return a.OutputBinary(outPath, value)
		},
	}
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) objectsImportCmd(desc string) *cobra.Command {
	var fromJSON string
	var force bool
	var af *adminAlgFlags
	cmd := &cobra.Command{
		Use:               "import OBJECT [FILE]",
		Short:             "replace OBJECT's value with FILE's, or standard input's",
		Long:              desc + " The card's administration key is read, in hex, from PIV_ADMIN_KEY or asked for.",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeObjects, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			if fromJSON != "" {
				return a.importObjectJSON(cmd.Context(), args, fromJSON, force, af.algorithm())
			}
			object, err := parseObjectArg(args)
			if err != nil {
				return err
			}
			value, err := a.Input(cmd, argAt(args, 1))
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			return a.Session.Administered(ctx, af.algorithm(), func(c *piv.Card) error {
				if err := a.confirmObject(ctx, c, object, force); err != nil {
					return err
				}
				return c.PutObject(ctx, object, value)
			})
		},
	}
	cmd.Flags().StringVar(&fromJSON, "from-json", "", "write the object as FILE's JSON has it, as show writes it")
	_ = cmd.MarkFlagFilename("from-json", "json")
	cmd.Flags().BoolVar(&force, "force", false, "replace what is there without asking")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func (a *App) importObjectJSON(ctx context.Context, args []string, path string, force bool, alg piv.Algorithm) error {
	raw := argAt(args, 0)
	t, ok := typedObjects[canonicalObjectName(raw)]
	if !ok {
		return clierr.Usage("%q is not an object: one of %s", raw, sortedNames(typedObjects))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	v := t.fresh()
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if _, err := v.MarshalBinary(); err != nil {
		return err
	}
	return a.Session.Administered(ctx, alg, func(c *piv.Card) error {
		if err := a.confirmObject(ctx, c, v.Tag(), force); err != nil {
			return err
		}
		return c.Put(ctx, v)
	})
}

func (a *App) confirmObject(ctx context.Context, c *piv.Card, object tlv.Tag, force bool) error {
	value, err := c.Object(ctx, object)
	switch {
	case errors.Is(err, piv.ErrSecurityNotSatisfied):
		return a.Session.Confirm(force, fmt.Sprintf("replace %s, which the PIN guards?", render.ObjectName(object)))
	case errors.Is(err, piv.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	return a.Session.Confirm(force, fmt.Sprintf("replace the %d bytes of %s?", len(value), render.ObjectName(object)))
}

func (a *App) showTypedObject(ctx context.Context, t typedObject) error {
	prompt := session.PINPrompt{Session: a.Session}
	var v any
	err := a.Session.OnCard(ctx, func(c *piv.Card) error {
		var err error
		v, err = session.ReadGuarded(ctx, c, &prompt, t.fresh().Tag(), func() (any, error) { return t.get(ctx, c) })
		if err != nil {
			return prompt.Explain(err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	object, _ := v.(piv.DataObject)
	note := piv.Conformance(object)
	if note != nil && a.JSON {
		_, _ = fmt.Fprintf(a.Err, "note: %s\n", clierr.Reason(note))
	}
	if recBytes, mod, ok := recordOf(v); ok {
		out, err := render.DescribeRecord(mod, recBytes)
		if err != nil {
			return err
		}
		return a.Report(out, func(w io.Writer) error {
			if err := out.Write(w); err != nil {
				return err
			}
			return render.WriteConformance(w, note)
		})
	}
	return a.Report(v, func(w io.Writer) error {
		if err := render.WriteTree(w, render.DescribeObject(v), a.Verbose); err != nil {
			return err
		}
		return render.WriteConformance(w, note)
	})
}

func (a *App) showCertificateObject(ctx context.Context, s piv.Slot) error {
	var stored *piv.StoredCertificate
	var cert *x509.Certificate
	var certErr error
	var jsonCert *render.CertificateJSON

	err := a.Session.OnCard(ctx, func(c *piv.Card) error {
		var err error
		stored, err = c.StoredCertificate(ctx, s)
		if errors.Is(err, piv.ErrNotFound) {
			return clierr.Explain(fmt.Sprintf("slot %v holds no certificate", s), err)
		}
		if err != nil {
			return err
		}
		cert, certErr = stored.Certificate()
		if certErr == nil && a.JSON {
			j := render.CertificateOf(c, s, cert, true)
			jsonCert = &j
		}
		return nil
	})
	if err != nil {
		return err
	}
	if jsonCert != nil {
		return a.Report(jsonCert, nil)
	}
	return render.WriteTree(a.Out, render.DescribeCertificateObject(s, stored, cert, certErr), a.Verbose)
}

func recordOf(v any) (record []byte, modality string, ok bool) {
	switch o := v.(type) {
	case *piv.Fingerprints:
		return o.Record, "fingerprints", true
	case *piv.FacialImage:
		return o.Record, "face", true
	case *piv.IrisImages:
		return o.Record, "iris", true
	}
	return nil, "", false
}
