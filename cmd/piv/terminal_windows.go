//go:build windows

package main

import "os"

// openTerminal opens the console, to read from and write to, whatever
// standard input and output are: a PIN is asked for there while the data
// comes through a pipe.
func openTerminal() (in, out *os.File, err error) {
	in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	out, err = os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = in.Close()
		return nil, nil, err
	}
	return in, out, nil
}
