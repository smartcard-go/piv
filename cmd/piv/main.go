// Command piv uses the PIV application of a smart card or security key,
// NIST SP 800-73-5.
package main

import (
	"os"

	"github.com/smartcard-go/piv/cmd/piv/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
