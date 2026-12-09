package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"
)

// revocationFlags() check the path a command validated for revoked
// certificates, which FIPS 201-3 leaves to the relying party.
func revocationFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringSliceFlag{
			Name:  "crl",
			Usage: "check that no certificate in the path is revoked, against the CRL in `FILE`, DER or PEM: one for each CA",
		},
		&cli.BoolFlag{
			Name:  "fetch-crls",
			Usage: "check that no certificate in the path is revoked, against the CRLs its distribution points name, fetched over HTTP",
		},
	}
}

// errRevoked is a certificate in the path that its issuer revoked.
var errRevoked = errors.New("revoked")

// maxCRL is the most of a CRL fetched.
const maxCRL = 64 << 20

// fetchCRL gets a CRL. It is a variable so that the tests can serve one.
var fetchCRL = func(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxCRL))
}

func parseCRL(b []byte) (*x509.RevocationList, error) {
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	return x509.ParseRevocationList(b)
}

// checkRevocation checks each certificate in the first of chains, but its
// root, against its issuer's CRLs: those --crl gives and, with --fetch-crls,
// those its distribution points name. It says what it checked, or nothing
// where neither flag asks.
func checkRevocation(ctx context.Context, cmd *cli.Command, chains [][]*x509.Certificate) error {
	files, fetch := cmd.StringSlice("crl"), cmd.Bool("fetch-crls")
	if len(files) == 0 && !fetch {
		return nil
	}
	if len(chains) == 0 {
		return explained{msg: "revocation: no path to check: the certificate was not validated", err: errUsage}
	}
	var given []*x509.RevocationList
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		crl, err := parseCRL(b)
		if err != nil {
			return usage("--crl %s: %v", path, err)
		}
		given = append(given, crl)
	}
	chain, used := chains[0], 0
	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]
		crls := given
		if fetch {
			for _, url := range cert.CRLDistributionPoints {
				if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
					continue
				}
				b, err := fetchCRL(ctx, url)
				if err != nil {
					return explained{msg: "revocation: " + err.Error(), err: err}
				}
				crl, err := parseCRL(b)
				if err != nil {
					return fmt.Errorf("revocation: the CRL at %s: %w", url, err)
				}
				crls = append(crls, crl)
			}
		}
		n, err := checkAgainst(cert, issuer, crls)
		if err != nil {
			return err
		}
		used += n
	}
	_, err := fmt.Fprintf(cmd.Root().Writer, "revocation: none of the %d certificates below the root is revoked, by %d CRLs\n", len(chain)-1, used)
	return err
}

// checkAgainst checks cert against those of crls that issuer signed, and
// returns how many there were.
func checkAgainst(cert, issuer *x509.Certificate, crls []*x509.RevocationList) (int, error) {
	n := 0
	for _, crl := range crls {
		if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || crl.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
			return 0, explained{
				msg: fmt.Sprintf("revocation: the CRL from %s is out of date, since %s", issuer.Subject, crl.NextUpdate.Format(time.DateOnly)),
				err: errRevoked,
			}
		}
		n++
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return 0, explained{
					msg: fmt.Sprintf("%s is revoked, since %s", cert.Subject, e.RevocationTime.Format(time.DateOnly)),
					err: errRevoked,
				}
			}
		}
	}
	if n == 0 {
		return 0, explained{msg: fmt.Sprintf("revocation: no CRL from %s, which issued %s", issuer.Subject, cert.Subject), err: errRevoked}
	}
	return n, nil
}
