package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

// FetchCRLFunc retrieves raw DER or PEM CRL bytes from a URL.
type FetchCRLFunc func(ctx context.Context, url string) ([]byte, error)

// FetchOCSPFunc posts a DER OCSP request to url and returns the raw DER OCSP response.
type FetchOCSPFunc func(ctx context.Context, url string, req []byte) ([]byte, error)

const (
	// maxCRL bounds the size of a CRL downloaded over HTTP.
	maxCRL = 64 << 20
	// maxOCSP bounds the size of an OCSP response downloaded over HTTP.
	maxOCSP = 1 << 20
	// ocspClockSkew tolerates modest clock skew on CRL/OCSP thisUpdate timestamps.
	ocspClockSkew = 5 * time.Minute
)

var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// DefaultFetchCRL downloads a CRL over HTTP with a 30-second timeout and size cap.
func DefaultFetchCRL(ctx context.Context, rawURL string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	return readBoundedHTTP(req, rawURL, maxCRL, "CRL")
}

// DefaultFetchOCSP sends a DER-encoded OCSP request over HTTP POST with a
// 30-second timeout and size cap.
func DefaultFetchOCSP(ctx context.Context, rawURL string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	return readBoundedHTTP(req, rawURL, maxOCSP, "OCSP response")
}

func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return nil, fmt.Errorf("refusing to connect to disallowed address %s", ip)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	return nil, fmt.Errorf("no addresses resolved for %s", host)
}

var revocationHTTPClient = &http.Client{
	Transport: &http.Transport{
		DialContext:           safeDialContext,
		ResponseHeaderTimeout: 15 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("HTTP redirects are disallowed for revocation checks")
	},
}

func readBoundedHTTP(req *http.Request, rawURL string, limit int64, what string) ([]byte, error) {
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}
	resp, err := revocationHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: %s exceeds %d bytes", rawURL, what, limit)
	}
	return b, nil
}

func validateHTTPURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid revocation URL %q: %w", rawURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("disallowed revocation URL %q", rawURL)
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("disallowed revocation address %q", rawURL)
		}
	}
	return nil
}

// ParseCRL parses a DER- or PEM-encoded X.509 CRL.
func ParseCRL(b []byte) (*x509.RevocationList, error) {
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	return x509.ParseRevocationList(b)
}

// RevocationOptions controls CRL and OCSP revocation checking.
type RevocationOptions struct {
	CRLFiles  []string
	FetchCRLs bool
	OCSP      bool
	FetchCRL  FetchCRLFunc
	FetchOCSP FetchOCSPFunc
}

// RevocationResult summarizes a completed revocation check.
type RevocationResult struct {
	Checked int
	CRLs    int
	OCSP    int
}

// CheckRevocation checks each non-root certificate in chains[0] against local
// CRL files, HTTP CRL distribution points, and/or OCSP responders as requested
// by opts. Returns (RevocationResult{}, nil) when no check is requested.
func CheckRevocation(ctx context.Context, chains [][]*x509.Certificate, opts RevocationOptions) (RevocationResult, error) {
	wantCRLs := len(opts.CRLFiles) > 0 || opts.FetchCRLs
	if !wantCRLs && !opts.OCSP {
		return RevocationResult{}, nil
	}
	if len(chains) == 0 {
		return RevocationResult{}, clierr.Usage("revocation: no path to check: the certificate was not validated")
	}
	chain := chains[0]
	var res RevocationResult
	if wantCRLs {
		n, err := checkChainCRLs(ctx, chain, opts)
		if err != nil {
			return RevocationResult{}, err
		}
		res.CRLs = n
	}
	if opts.OCSP {
		n, err := checkChainOCSP(ctx, chain, opts.FetchOCSP)
		if err != nil {
			return RevocationResult{}, err
		}
		res.OCSP = n
	}
	res.Checked = len(chain) - 1
	return res, nil
}

func checkChainCRLs(ctx context.Context, chain []*x509.Certificate, opts RevocationOptions) (int, error) {
	var given []*x509.RevocationList
	for _, path := range opts.CRLFiles {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		crl, err := ParseCRL(b)
		if err != nil {
			return 0, clierr.Usage("--crl %s: %v", path, err)
		}
		given = append(given, crl)
	}
	fetchCRL := opts.FetchCRL
	if fetchCRL == nil {
		fetchCRL = DefaultFetchCRL
	}
	used := 0
	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]
		crls := slices.Clip(given)
		if opts.FetchCRLs {
			for _, u := range httpURLs(cert.CRLDistributionPoints) {
				b, err := fetchCRL(ctx, u)
				if err != nil {
					return 0, clierr.Explain("revocation: "+err.Error(), err)
				}
				crl, err := ParseCRL(b)
				if err != nil {
					return 0, fmt.Errorf("revocation: the CRL at %s: %w", u, err)
				}
				crls = append(crls, crl)
			}
		}
		n, err := checkAgainstCRL(cert, issuer, crls)
		if err != nil {
			return 0, err
		}
		used += n
	}
	return used, nil
}

// crlScopeRestricted reports whether crl is a delta CRL or has an
// IssuingDistributionPoint that restricts scope (onlyContainsUserCerts,
// onlyContainsCACerts, onlySomeReasons, indirectCRL, onlyContainsAttributeCerts).
func crlScopeRestricted(crl *x509.RevocationList) bool {
	for _, ext := range crl.Extensions {
		if ext.Id.Equal(oidDeltaCRLIndicator) {
			return true
		}
		if ext.Id.Equal(oidIssuingDistributionPoint) {
			var idp struct {
				DistributionPoint          asn1.RawValue  `asn1:"optional,tag:0"`
				OnlyContainsUserCerts      bool           `asn1:"optional,tag:1"`
				OnlyContainsCACerts        bool           `asn1:"optional,tag:2"`
				OnlySomeReasons            asn1.BitString `asn1:"optional,tag:3"`
				IndirectCRL                bool           `asn1:"optional,tag:4"`
				OnlyContainsAttributeCerts bool           `asn1:"optional,tag:5"`
			}
			rest, err := asn1.Unmarshal(ext.Value, &idp)
			if err != nil || len(rest) > 0 {
				return true
			}
			if idp.OnlyContainsUserCerts || idp.OnlyContainsCACerts || idp.IndirectCRL ||
				idp.OnlyContainsAttributeCerts || idp.OnlySomeReasons.BitLength > 0 {
				return true
			}
		}
	}
	return false
}

func checkAgainstCRL(cert, issuer *x509.Certificate, crls []*x509.RevocationList) (int, error) {
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return 0, clierr.Explain(fmt.Sprintf("revocation: %s is not authorized to sign CRLs", issuer.Subject), clierr.ErrRevoked)
	}
	now := time.Now()
	n := 0
	for _, crl := range crls {
		if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || crl.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if crlScopeRestricted(crl) {
			return 0, clierr.Explain(
				fmt.Sprintf("revocation: the CRL from %s is a delta or scope-restricted CRL", issuer.Subject),
				clierr.ErrRevoked,
			)
		}
		if !crl.ThisUpdate.IsZero() && crl.ThisUpdate.After(now.Add(ocspClockSkew)) {
			return 0, clierr.Explain(
				fmt.Sprintf("revocation: the CRL from %s is not yet valid", issuer.Subject),
				clierr.ErrRevoked,
			)
		}
		if crl.NextUpdate.IsZero() {
			return 0, clierr.Explain(
				fmt.Sprintf("revocation: the CRL from %s has no nextUpdate", issuer.Subject),
				clierr.ErrRevoked,
			)
		}
		if now.After(crl.NextUpdate) {
			return 0, clierr.Explain(
				fmt.Sprintf("revocation: the CRL from %s is out of date, since %s", issuer.Subject, crl.NextUpdate.Format(time.DateOnly)),
				clierr.ErrRevoked,
			)
		}
		n++
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return 0, clierr.Explain(
					fmt.Sprintf("%s is revoked, since %s", cert.Subject, e.RevocationTime.Format(time.DateOnly)),
					clierr.ErrRevoked,
				)
			}
		}
	}
	if n == 0 {
		return 0, clierr.Explain(fmt.Sprintf("revocation: no CRL from %s, which issued %s", issuer.Subject, cert.Subject), clierr.ErrRevoked)
	}
	return n, nil
}

func checkChainOCSP(ctx context.Context, chain []*x509.Certificate, fetch FetchOCSPFunc) (int, error) {
	if fetch == nil {
		fetch = DefaultFetchOCSP
	}
	checked := 0
	for i := 0; i+1 < len(chain); i++ {
		if err := checkCertOCSP(ctx, chain[i], chain[i+1], fetch); err != nil {
			return 0, err
		}
		checked++
	}
	return checked, nil
}

func checkCertOCSP(ctx context.Context, cert, issuer *x509.Certificate, fetch FetchOCSPFunc) error {
	urls := httpURLs(cert.OCSPServer)
	if len(urls) == 0 {
		return clierr.Explain(fmt.Sprintf("revocation: no OCSP responder URL in %s", cert.Subject), clierr.ErrRevoked)
	}
	reqBytes, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return fmt.Errorf("revocation: build OCSP request for %s: %w", cert.Subject, err)
	}
	var lastErr error
	for _, u := range urls {
		raw, err := fetch(ctx, u, reqBytes)
		if err != nil {
			lastErr = clierr.Explain("revocation: "+err.Error(), err)
			continue
		}
		resp, err := ocsp.ParseResponseForCert(raw, cert, issuer)
		if err != nil {
			lastErr = fmt.Errorf("revocation: the OCSP response from %s: %w", u, err)
			continue
		}
		return verifyOCSPResponse(cert, u, resp)
	}
	return lastErr
}

func verifyOCSPResponse(cert *x509.Certificate, rawURL string, resp *ocsp.Response) error {
	now := time.Now()
	if resp.Certificate != nil {
		if now.Before(resp.Certificate.NotBefore) || now.After(resp.Certificate.NotAfter) {
			return clierr.Explain(
				fmt.Sprintf("revocation: the OCSP responder certificate from %s is expired or not yet valid", rawURL),
				clierr.ErrRevoked,
			)
		}
	}
	if !resp.ThisUpdate.IsZero() && resp.ThisUpdate.After(now.Add(ocspClockSkew)) {
		return clierr.Explain(
			fmt.Sprintf("revocation: the OCSP response from %s is not yet valid", rawURL),
			clierr.ErrRevoked,
		)
	}
	if resp.NextUpdate.IsZero() {
		return clierr.Explain(
			fmt.Sprintf("revocation: the OCSP response from %s has no nextUpdate", rawURL),
			clierr.ErrRevoked,
		)
	}
	if now.After(resp.NextUpdate) {
		return clierr.Explain(
			fmt.Sprintf("revocation: the OCSP response for %s is out of date, since %s", cert.Subject, resp.NextUpdate.Format(time.DateOnly)),
			clierr.ErrRevoked,
		)
	}
	switch resp.Status {
	case ocsp.Good:
		return nil
	case ocsp.Revoked:
		return clierr.Explain(
			fmt.Sprintf("%s is revoked, since %s", cert.Subject, resp.RevokedAt.Format(time.DateOnly)),
			clierr.ErrRevoked,
		)
	default:
		return clierr.Explain(
			fmt.Sprintf("revocation: OCSP responder at %s returned status unknown for %s", rawURL, cert.Subject),
			clierr.ErrRevoked,
		)
	}
}

func httpURLs(urls []string) []string {
	var out []string
	for _, u := range urls {
		if validateHTTPURL(u) == nil {
			out = append(out, u)
		}
	}
	return out
}
