package render

import (
	"encoding/asn1"
	"fmt"
)

// oidNames are the object identifiers the PIV documents use, by name: FIPS
// 201-3 Appendix B, RFC 5652 and RFC 4530, NIST's algorithms, ICAO 9303, and
// the Federal PKI's policies.
var oidNames = map[string]string{
	"2.16.840.1.101.3.6.1":  "id-PIV-CHUIDSecurityObject",
	"2.16.840.1.101.3.6.2":  "id-PIV-biometricObject",
	"2.16.840.1.101.3.6.3":  "pivCardholder-Name",
	"2.16.840.1.101.3.6.4":  "pivCardholder-DN",
	"2.16.840.1.101.3.6.5":  "pivSigner-DN",
	"2.16.840.1.101.3.6.6":  "pivFASC-N",
	"2.16.840.1.101.3.6.7":  "id-PIV-content-signing",
	"2.16.840.1.101.3.6.8":  "id-PIV-cardAuth",
	"2.23.136.1.1.1":        "LDS Security Object (ICAO 9303)",
	"1.3.27.1.1.1":          "LDS Security Object (ICAO 9303, the 1.3.27 arc)",
	"2.16.840.1.101.3.8.7":  "id-fpki-pivi-content-signing",
	"1.2.840.113549.1.7.1":  "id-data",
	"1.2.840.113549.1.9.3":  "content type",
	"1.2.840.113549.1.9.4":  "message digest",
	"1.2.840.113549.1.9.5":  "signing time",
	"1.3.6.1.1.16.4":        "entryUUID",
	"1.2.840.113549.1.9.15": "S/MIME capabilities",

	"2.16.840.1.101.3.4.2.1": "SHA-256",
	"2.16.840.1.101.3.4.2.2": "SHA-384",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
	"1.2.840.10045.4.3.2":    "ECDSA with SHA-256",
	"1.2.840.10045.4.3.3":    "ECDSA with SHA-384",
	"1.2.840.10045.4.3.4":    "ECDSA with SHA-512",
	"1.2.840.10045.2.1":      "ECDSA",
	"1.2.840.113549.1.1.1":   "RSA (PKCS #1 v1.5)",
	"1.2.840.113549.1.1.11":  "RSA with SHA-256",
	"1.2.840.113549.1.1.12":  "RSA with SHA-384",
	"1.2.840.113549.1.1.13":  "RSA with SHA-512",
	"1.2.840.113549.1.1.10":  "RSASSA-PSS",

	"1.3.6.1.5.5.7.3.2":      "client authentication",
	"1.3.6.1.5.5.7.3.4":      "email protection",
	"1.3.6.1.4.1.311.20.2.2": "smart card logon",
	"1.3.6.1.5.2.3.4":        "PKINIT client authentication",
	"2.5.29.37.0":            "any",
	"1.3.6.1.4.1.311.20.2.3": "user principal name",

	"2.16.840.1.101.3.2.1.3.7":  "id-fpki-common-hardware",
	"2.16.840.1.101.3.2.1.3.13": "id-fpki-common-authentication",
	"2.16.840.1.101.3.2.1.3.17": "id-fpki-common-cardAuth",
	"2.16.840.1.101.3.2.1.3.18": "id-fpki-certpcy-pivi-hardware",
	"2.16.840.1.101.3.2.1.3.19": "id-fpki-certpcy-pivi-cardAuth",
	"2.16.840.1.101.3.2.1.3.20": "id-fpki-certpcy-pivi-contentSigning",
	"2.16.840.1.101.3.2.1.3.39": "id-fpki-common-piv-contentSigning",
}

// ShortOIDName returns oid's human-readable name if known, else its dotted form.
func ShortOIDName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return name
	}
	return oid.String()
}

// OIDName returns oid's name with its dotted identifier in parentheses, or the
// dotted identifier alone if unknown.
func OIDName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return fmt.Sprintf("%s (%s)", name, oid)
	}
	return oid.String()
}
