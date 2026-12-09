package probe

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/keys"
)

// Error kinds reported in HostResult.ErrorKind. They tell the UI why a
// connection failed without it having to parse error text.
const (
	ErrorKindTimeout             = "timeout"
	ErrorKindRefused             = "refused"
	ErrorKindDNS                 = "dns"
	ErrorKindNoRoute             = "no_route"
	ErrorKindAuthFailed          = "auth_failed"
	ErrorKindHostKeyMismatch     = "hostkey_mismatch"
	ErrorKindHostKeyRejected     = "hostkey_rejected"
	ErrorKindPassphraseCancelled = "passphrase_cancelled"
	ErrorKindError               = "error"
)

// ErrorKindOf classifies a connection or probe error. It returns "" for a
// nil error and ErrorKindError for anything it does not recognise.
//
// The checks run from the most specific cause to the most general one: a
// host key problem or a cancelled passphrase explains a failed login better
// than the authentication error that follows from it.
func ErrorKindOf(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, hostkeys.ErrHostKeyMismatch):
		return ErrorKindHostKeyMismatch
	case errors.Is(err, hostkeys.ErrHostKeyRejected):
		return ErrorKindHostKeyRejected
	case errors.Is(err, keys.ErrPassphraseCancelled), errors.Is(err, keys.ErrWrongPassphrase):
		return ErrorKindPassphraseCancelled
	case isAuthFailure(err):
		return ErrorKindAuthFailed
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrorKindDNS
	}
	switch {
	case isRefused(err):
		return ErrorKindRefused
	case isNoRoute(err):
		return ErrorKindNoRoute
	case isTimeout(err):
		return ErrorKindTimeout
	}
	return ErrorKindError
}

// isAuthFailure reports whether the server rejected every offered key.
// golang.org/x/crypto/ssh reports this only as text, so it is matched as
// text.
func isAuthFailure(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "no supported methods remain")
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// The dialer's handshake watchdog wraps os.ErrDeadlineExceeded, which
	// is caught above; the text is a fallback for errors that lost the
	// wrapping on the way, such as across a jump host channel.
	return strings.Contains(err.Error(), "no response within")
}
