package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/urfave/cli/v3"
)

// gettingStarted is what piv's help shows first, after the commands: what
// most people want to do.
const gettingStarted = `Getting started:
   piv info                                        what the card holds
   piv access change-pin                           set a new PIN
   piv keys generate 9a --selfsign CN=Alice        a key, and a certificate for it
   piv certificates request 9a --subject CN=Alice  a request for a CA to certify it
   piv keys sign 9c doc.pdf --out doc.sig          sign with the signature key
   piv check signatures --roots ca.pem             check the issuer's signatures`

// examples are each command's, by its path below piv.
var examples = map[string]string{
	"readers":                "piv readers\npiv --json readers",
	"info":                   "piv info\npiv info --roots ca.pem\npiv --reader 1 --json info",
	"access status":          "piv access status\npiv --secure access status",
	"access verify-pin":      "piv access verify-pin\nPIV_PIN=123456 piv access verify-pin --global",
	"access verify-finger":   "piv access verify-finger minutiae.bin\npiv --secure access verify-finger --finger secondary minutiae.bin",
	"access change-pin":      "piv access change-pin\npiv access change-pin --global",
	"access change-puk":      "piv access change-puk",
	"access unblock-pin":     "piv access unblock-pin",
	"access forget-pin":      "piv access forget-pin",
	"access check-admin-key": "piv access check-admin-key\npiv access check-admin-key --one-way --admin-algorithm 3des",
	"keys generate":          "piv keys generate 9a --selfsign \"CN=A. Person\"\npiv keys generate 9d --algorithm rsa2048 --out 9d.pub",
	"keys export":            "piv keys export 9a --out 9a.pub",
	"keys sign":              "piv keys sign 9c contract.pdf --out contract.sig\npiv keys sign 9a challenge.bin --hash sha384 --pss --out challenge.sig",
	"keys verify":            "piv keys verify 9c contract.pdf contract.sig\npiv keys verify 9c contract.pdf contract.sig --public 9c.pub",
	"keys encrypt":           "piv keys encrypt 9d session-key --oaep --out session-key.enc\npiv keys encrypt 9d session-key --public 9d.pem --out session-key.enc",
	"keys decrypt":           "piv keys decrypt 9d session-key.enc --oaep --out session-key",
	"keys agree":             "piv keys agree 9d peer.pub",
	"certificates show":      "piv certificates show 9a\npiv --json certificates show 9e",
	"certificates export":    "piv certificates export 9a > 9a.pem\npiv --json certificates export 9e",
	"certificates import":    "piv certificates import 9a issued.pem\npiv certificates import 9d big.pem --compress",
	"certificates delete":    "piv certificates delete 84",
	"certificates request":   "piv certificates request 9a --subject \"CN=A. Person,O=Agency,C=US\" --out 9a.csr",
	"certificates selfsign":  "piv certificates selfsign 9e --subject \"CN=Card Authentication\" --days 1825",
	"objects list":           "piv objects list\npiv --json objects list",
	"objects show":           "piv objects show chuid\npiv objects show security-object\npiv objects show cert-9e\npiv --json objects show discovery",
	"objects export":         "piv objects export chuid --out chuid.bin",
	"objects import":         "piv objects import chuid chuid.bin\npiv objects import key-history --from-json key-history.json",
	"biometrics show":        "piv biometrics show face\npiv --json biometrics show fingerprints",
	"biometrics export":      "piv biometrics export face --out face.jp2\npiv biometrics export face --png --out face.png",
	"check card":             "piv check card --roots ca.pem\npiv check card --cak --roots ca.pem\npiv check card --sm --roots ca.pem\npiv check card --cak --roots ca.pem --fetch-crls\nPIV_CARD_AUTH_KEY=00112233445566778899AABBCCDDEEFF piv check card --sym",
	"check signatures":       "piv check signatures --roots ca.pem\npiv check signatures --roots ca.pem --crl ca.crl",
	"issue cvc":              "piv issue cvc --generate cs2 --signer-cert sm-signer.pem --signer-key sm-signer.key --out card.cvc\npiv issue cvc --public-key 04.pub --intermediate intermediate.cvc --intermediate-key intermediate.key --signer-cert sm-signer.pem --signer-key sm-signer.key",
}

// The help piv writes: what a command does, how to call it, its options,
// and examples, with the options every command takes left to piv --help.
// urfave's tabwriter aligns the cells a tab separates.
const (
	rootHelp = `{{.Name}} - {{.Usage}}

Usage:
   {{.Name}} [options] COMMAND [arguments]

Commands:{{range .VisibleCommands}}
   {{.Name}}{{"\t"}}{{.Usage}}{{end}}

{{.Description}}

Options:{{range .VisibleFlagCategories}}{{$named := .Name}}{{with .Name}}

   {{.}}:{{end}}{{range .Flags}}
   {{if $named}}  {{end}}{{.}}{{end}}{{end}}

Run '{{.Name}} COMMAND --help' for more on a command.
`
	groupHelp = `{{.FullName}} - {{.Usage}}

Usage:
   {{.FullName}} COMMAND [arguments] [options]
{{with .Description}}
{{wrap . 3}}
{{end}}
Commands:{{range .VisibleCommands}}
   {{.Name}}{{"\t"}}{{.Usage}}{{end}}

Run '{{.FullName}} COMMAND --help' for more on a command.
`
	commandHelp = `{{.FullName}} - {{.Usage}}

Usage:
   {{.FullName}}{{with .ArgsUsage}} {{.}}{{end}}{{if .VisibleFlags}} [options]{{end}}
{{with .Description}}
{{wrap . 3}}
{{end}}{{if .VisibleFlags}}
Options:{{range .VisibleFlags}}
   {{wrap .String 6}}{{end}}
{{end}}{{with .Metadata}}{{with index . "examples"}}
Examples:
   {{.}}
{{end}}{{end}}
Global options, such as --reader and --json: piv --help
`
)

// addHelp gives each command below root its help, with its examples, and
// has a usage error say so in a line, rather than with the whole help.
func addHelp(root *cli.Command) {
	root.CustomRootCommandHelpTemplate = rootHelp
	var walk func(c *cli.Command, path []string)
	walk = func(c *cli.Command, path []string) {
		c.OnUsageError = usageError
		c.HideHelpCommand = true // --help says the same, in every command
		switch {
		case len(path) == 0:
		case len(c.Commands) > 0:
			c.CustomHelpTemplate = groupHelp
			if c.Action == nil {
				c.Action = groupAction
			}
		default:
			c.CustomHelpTemplate = commandHelp
		}
		if e, ok := examples[strings.Join(path, " ")]; ok {
			if c.Metadata == nil {
				c.Metadata = map[string]any{}
			}
			c.Metadata["examples"] = strings.ReplaceAll(e, "\n", "\n   ")
		}
		for _, sub := range c.Commands {
			walk(sub, append(path, sub.Name))
		}
	}
	walk(root, nil)
}

// groupAction is a group's, such as piv access, given no command: it shows
// the group's help, or says that what it was given is none of its commands.
func groupAction(_ context.Context, cmd *cli.Command) error {
	if name := cmd.Args().First(); name != "" {
		msg := fmt.Sprintf("%q is not a command of %s", name, cmd.FullName())
		if s := cli.SuggestCommand(cmd.Commands, name); s != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", s)
		}
		return usage("%s; see %s --help", msg, cmd.FullName())
	}
	cli.HelpPrinter(cmd.Root().Writer, cmd.CustomHelpTemplate, cmd)
	return nil
}

var requiredFlag = regexp.MustCompile(`^Required flags? "([^"]+)" not set$`)

// usageError is a command given what it does not take: a usage error,
// in one line, pointing at the command's help.
func usageError(_ context.Context, cmd *cli.Command, err error, _ bool) error {
	msg := err.Error()
	if m := requiredFlag.FindStringSubmatch(msg); m != nil {
		msg = "--" + strings.ReplaceAll(m[1], ", ", " and --") + " is needed"
	}
	return explained{msg: msg + "; see " + cmd.FullName() + " --help", err: errUsage}
}
