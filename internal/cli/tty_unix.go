//go:build !windows

package cli

import "os"

// openTTY opens the controlling terminal; it fails when there is none.
func openTTY() (*tty, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &tty{in: f, out: f}, nil
}
