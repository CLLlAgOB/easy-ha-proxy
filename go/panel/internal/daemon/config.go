// Package daemon contains the panel clients for the host's Unix sockets.
package daemon

import (
	"errors"
	"strings"
)

// Config specifies the daemon sockets and credentials used by a client set.
type Config struct {
	CertdSocket  string
	GuarddSocket string
	GuarddToken  string
}

// Clients groups the configured certificate and guard daemon clients.
type Clients struct {
	certdSocket string
	guardd      UnixHTTP
}

func New(config Config) Clients {
	return Clients{
		certdSocket: config.CertdSocket,
		guardd: UnixHTTP{
			Service:     "guardd",
			SocketPath:  strings.TrimSpace(config.GuarddSocket),
			TokenHeader: "X-Guardd-Token",
			Token:       strings.TrimSpace(config.GuarddToken),
		},
	}
}

type OSError struct{ Msg string }

func (e *OSError) Error() string { return e.Msg }

// FormatFileError includes the path in the Python-compatible file error.
func FormatFileError(err error, path string) string {
	return FormatOSError(err) + ": '" + path + "'"
}

// IsUnavailable reports loss of the daemon transport.
func IsUnavailable(err error) bool {
	var down *Unavailable
	return errors.As(err, &down)
}
