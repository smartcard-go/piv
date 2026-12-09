//go:build !windows

package main

import "os"

// openTerminal opens the controlling terminal, to read from and write to,
// whatever standard input and output are: a PIN is asked for there while
// the data comes through a pipe.
func openTerminal() (in, out *os.File, err error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	return f, f, err
}
