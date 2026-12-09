//go:build !unix

package health

// tighten is not available without Unix file modes.
func tighten(string, bool, uint32, uint32) (bool, error) {
	return false, ErrFixUnsupported
}
