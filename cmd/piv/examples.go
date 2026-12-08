package main

import (
	"strings"

	"github.com/urfave/cli/v3"
)

// gettingStarted opens piv's help: the commands most people want first.
const gettingStarted = `Getting started:

   piv info                                     what the card holds, with no PIN
   piv pin change                               set a new PIN; piv pin status shows the tries left
   piv key generate 9a --selfsign "CN=A. Person" set up a slot: a key, and a certificate for it
   piv cert request 9a --subject "CN=A. Person" a request for a CA to certify the slot's key
   piv key sign 9c contract.pdf --out contract.sig
   piv card verify --roots ca.pem               check the issuer's signatures
   piv --pair pin verify                        contactless: secure messaging, the pairing code, then the PIN

` + exitCodesSummary

// examples are each command's, by its path below piv.
var examples = map[string]string{
	"list":                  "piv list\npiv --json list",
	"info":                  "piv info\npiv info --roots ca.pem\npiv --reader 1 --json info",
	"pin status":            "piv pin status",
	"pin verify":            "piv pin verify\nPIV_PIN=123456 piv pin verify --global",
	"pin change":            "piv pin change\npiv pin change --global",
	"pin unblock":           "piv pin unblock",
	"pin forget":            "piv pin forget",
	"puk change":            "piv puk change",
	"bio show":              "piv bio show face\npiv --json bio show fingerprints",
	"bio export":            "piv bio export face --out face.jp2\npiv bio export face --png --out face.png",
	"bio verify":            "piv bio verify --roots ca.pem",
	"occ status":            "piv occ status\npiv --secure occ status",
	"occ verify":            "piv occ verify minutiae.bin\npiv --secure occ verify --finger secondary minutiae.bin",
	"key generate":          "piv key generate 9a --selfsign \"CN=A. Person\"\npiv key generate 9d --algorithm rsa2048 --out 9d.pub",
	"key sign":              "piv key sign 9c contract.pdf --out contract.sig\npiv key sign 9a challenge.bin --hash sha384 --pss --out challenge.sig",
	"key public":            "piv key public 9a --out 9a.pub",
	"key verify":            "piv key verify 9c contract.pdf contract.sig\npiv key verify 9c contract.pdf contract.sig --public 9c.pub",
	"key decrypt":           "piv key decrypt 9d session-key.enc --oaep --out session-key",
	"key agree":             "piv key agree 9d peer.pub",
	"cert show":             "piv cert show 9a\npiv --json cert show card-authentication",
	"cert get":              "piv cert get 9a > 9a.pem\npiv --json cert get authentication",
	"cert put":              "piv cert put 9a issued.pem\npiv cert put 9d big.pem --compress",
	"cert delete":           "piv cert delete retired-3",
	"cert request":          "piv cert request 9a --subject \"CN=A. Person,O=Agency,C=US\" --out 9a.csr",
	"cert selfsign":         "piv cert selfsign 9e --subject \"CN=Card Authentication\" --days 1825",
	"object list":           "piv object list\npiv --json object list",
	"object show":           "piv object show chuid\npiv object show security-object\npiv object show cert-9e\npiv --json object show discovery",
	"object edit":           "piv object edit printed-information",
	"object get":            "piv object get chuid --out chuid.bin",
	"object put":            "piv object put chuid chuid.bin\npiv object put key-history --from-json key-history.json",
	"card authenticate":     "piv card authenticate --roots ca.pem\npiv card authenticate --card --roots ca.pem\npiv card authenticate --sm --roots ca.pem\npiv card authenticate --card --roots ca.pem --fetch-crls",
	"card verify":           "piv card verify --roots ca.pem\npiv card verify --roots ca.pem --crl ca.crl",
	"admin authenticate":    "piv admin authenticate\npiv admin authenticate --one-way --admin-algorithm 3des",
	"issue cvc":             "piv issue cvc --generate cs2 --signer-cert sm-signer.pem --signer-key sm-signer.key --out card.cvc\npiv issue cvc --public-key 04.pub --intermediate intermediate.cvc --intermediate-key intermediate.key --signer-cert sm-signer.pem --signer-key sm-signer.key",
	"issue chuid":           "piv issue chuid --expiry 2031-12-31 --signer-cert signer.pem --signer-key signer.key",
	"issue security-object": "piv issue security-object --signer-cert signer.pem --signer-key signer.key",
	"issue bio":             "piv issue bio face portrait.jpg --signer-cert signer.pem --signer-key signer.key\npiv issue bio iris left.jp2 --eye left --signer-cert signer.pem --signer-key signer.key",
}

// addExamples sets each command's usage text to its examples, below what
// it takes, walking from root.
func addExamples(root *cli.Command) {
	var walk func(c *cli.Command, path []string)
	walk = func(c *cli.Command, path []string) {
		if e, ok := examples[strings.Join(path, " ")]; ok && c.UsageText == "" {
			usage := "piv " + strings.Join(path, " ")
			if c.ArgsUsage != "" {
				usage += " " + c.ArgsUsage
			}
			c.UsageText = usage + " [options]\n\nExamples:\n   " + strings.ReplaceAll(e, "\n", "\n   ")
		}
		for _, sub := range c.Commands {
			walk(sub, append(path, sub.Name))
		}
	}
	walk(root, nil)
}
