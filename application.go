package piv

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// Application is the application property template a PIV application answers
// SELECT with.
type Application struct {
	// AID is the application's full AID: NIST's RID, then the PIX, which ends
	// in the version.
	AID []byte

	// Version is the application's, from the last two bytes of its PIX.
	Version Version

	// Label and URL are the application's, where it gives them.
	Label, URL string

	// Algorithms are those the application says it supports, from its
	// cryptographic algorithms template, AC. The template is optional, and
	// many cards leave it out.
	Algorithms []Algorithm
}

// Version is the version of a PIV application.
type Version struct{ Major, Minor byte }

func (v Version) String() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

func parseApplication(data []byte) (Application, error) {
	var answer wire.SelectAnswer
	if err := tlv.Unmarshal(data, &answer); errors.Is(err, tlv.ErrMissing) {
		return Application{}, ErrNoApplicationTemplate
	} else if err != nil {
		return Application{}, fmt.Errorf("piv: select: %w", err)
	}
	t := answer.Template
	app := Application{Label: t.Label, URL: t.URL}
	switch {
	case bytes.HasPrefix(t.PIX, wire.RID): // the whole AID, as some cards give it
		app.AID = slices.Clone(t.PIX)
	case t.Authority != nil:
		app.AID = slices.Concat(t.Authority.AID, t.PIX)
	default:
		app.AID = slices.Concat(wire.RID, t.PIX)
	}
	if n := len(app.AID); n >= len(wire.RID)+2 {
		app.Version = Version{Major: app.AID[n-2], Minor: app.AID[n-1]}
	}
	if t.Algorithms != nil {
		for _, a := range t.Algorithms.Algorithms {
			app.Algorithms = append(app.Algorithms, Algorithm(a))
		}
	}
	return app, nil
}

// ErrNoApplicationTemplate is a card that answered SELECT of the PIV
// application without the application property template SP 800-73-5 part 2
// §3.1.1 has it answer with.
var ErrNoApplicationTemplate = errors.New("piv: select: no application property template")
