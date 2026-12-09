//go:build !windows

package cli

// AttachConsole does nothing outside Windows: the command line always has
// the terminal's standard streams.
func AttachConsole() {}
