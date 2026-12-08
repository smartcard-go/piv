package piv

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/smartcard-go/iso7816/tlv"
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
	apt, ok := tlv.Find(data, 0x61)
	if !ok {
		return Application{}, errNoTemplate
	}
	var app Application
	pix, _ := tlv.Find(apt, 0x4F)
	authority, _ := tlv.Find(apt, 0x79, 0x4F)
	switch {
	case bytes.HasPrefix(pix, rid): // the whole AID, as some cards give it
		app.AID = slices.Clone(pix)
	case len(authority) > 0:
		app.AID = slices.Concat(authority, pix)
	default:
		app.AID = slices.Concat(rid, pix)
	}
	if n := len(app.AID); n >= len(rid)+2 {
		app.Version = Version{Major: app.AID[n-2], Minor: app.AID[n-1]}
	}
	if label, ok := tlv.Find(apt, 0x50); ok {
		app.Label = string(label)
	}
	if url, ok := tlv.Find(apt, 0x5F50); ok {
		app.URL = string(url)
	}
	if algs, ok := tlv.Find(apt, 0xAC); ok {
		for obj, err := range tlv.All(algs) {
			if err != nil {
				return Application{}, fmt.Errorf("piv: select: algorithms: %w", err)
			}
			if obj.Tag == 0x80 && len(obj.Value) == 1 {
				app.Algorithms = append(app.Algorithms, Algorithm(obj.Value[0]))
			}
		}
	}
	return app, nil
}
