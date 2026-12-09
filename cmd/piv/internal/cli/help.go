package cli

import (
	"strings"

	"github.com/spf13/cobra"
)

const gettingStarted = `Getting started:
   piv info                                            what the card holds
   piv access change-pin                               set a new PIN
   piv keys generate 9a --selfsign --subject CN=Alice  a key, and a certificate for it
   piv certificates request 9a --subject CN=Alice      a request for a CA to certify it
   piv keys sign 9c doc.pdf --out doc.sig              sign with the signature key
   piv check signatures --roots ca.pem                 check the issuer's signatures`

var examples = map[string]string{
	"readers":                "piv readers\npiv --json readers",
	"info":                   "piv info\npiv info --roots ca.pem\npiv --reader 1 --json info",
	"access status":          "piv access status\npiv --secure access status",
	"access verify-pin":      "piv access verify-pin\nPIV_PIN=123456 piv access verify-pin --global",
	"access verify-finger":   "piv access verify-finger minutiae.bin\npiv --secure access verify-finger --finger secondary minutiae.bin",
	"access change-pin":      "piv access change-pin\npiv access change-pin --global",
	"access change-puk":      "piv access change-puk",
	"access unblock-pin":     "piv access unblock-pin",
	"access check-admin-key": "piv access check-admin-key\npiv access check-admin-key --one-way --admin-algorithm 3des",
	"keys generate":          "piv keys generate 9a --selfsign --subject \"CN=A. Person\"\npiv keys generate 9a --selfsign --subject \"CN=A. Person\" --compress\npiv keys generate 9d --algorithm rsa2048 --out 9d.pub",
	"keys export":            "piv keys export 9a --out 9a.pub\npiv keys export 9a --der --out 9a.pub.der",
	"keys sign":              "piv keys sign 9c contract.pdf --out contract.sig\npiv keys sign 9a challenge.bin --hash sha384 --pss --out challenge.sig",
	"keys verify":            "piv keys verify 9c contract.pdf contract.sig\npiv keys verify 9c contract.pdf contract.sig --public 9c.pub",
	"keys encrypt":           "piv keys encrypt 9d session-key --oaep --out session-key.enc\npiv keys encrypt 9d session-key --public 9d.pem --out session-key.enc",
	"keys decrypt":           "piv keys decrypt 9d session-key.enc --oaep --out session-key",
	"keys ecdh":              "piv keys ecdh 9d peer.pub",
	"certificates show":      "piv certificates show 9a\npiv --json certificates show 9e",
	"certificates export":    "piv certificates export 9a > 9a.pem\npiv certificates export 9a --der --out 9a.der\npiv --json certificates export 9e",
	"certificates import":    "piv certificates import 9a issued.pem\npiv certificates import 9d big.pem --compress",
	"certificates delete":    "piv certificates delete 84",
	"certificates request":   "piv certificates request 9a --subject \"CN=A. Person,O=Agency,C=US\" --out 9a.csr",
	"certificates selfsign":  "piv certificates selfsign 9e --subject \"CN=Card Authentication\" --days 1825",
	"objects list":           "piv objects list\npiv --json objects list",
	"objects show":           "piv objects show chuid\npiv objects show security-object\npiv --json objects show discovery",
	"objects export":         "piv objects export chuid --out chuid.bin",
	"objects import":         "piv objects import chuid chuid.bin\npiv objects import key-history --from-json key-history.json",
	"biometrics show":        "piv biometrics show face\npiv --json biometrics show fingerprints",
	"biometrics export":      "piv biometrics export face --out face.jp2\npiv biometrics export face --png --out face.png",
	"check card":             "piv check card --roots ca.pem\npiv check card --cak --roots ca.pem\npiv check card --sm --roots ca.pem\npiv check card --cak --roots ca.pem --fetch-crls\npiv check card --cak --roots ca.pem --ocsp\nPIV_CARD_AUTH_KEY=00112233445566778899AABBCCDDEEFF piv check card --sym",
	"check signatures":       "piv check signatures --roots ca.pem\npiv check signatures --roots ca.pem --crl ca.crl",
}

func attachExamplesAndFlagErrors(root *cobra.Command) {
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		c.SetFlagErrorFunc(flagUsageError)
		if ex, ok := examples[strings.Join(path, " ")]; ok {
			c.Example = "  " + strings.ReplaceAll(ex, "\n", "\n  ")
		}
		for _, sub := range c.Commands() {
			walk(sub, append(path, sub.Name()))
		}
	}
	walk(root, nil)
}
