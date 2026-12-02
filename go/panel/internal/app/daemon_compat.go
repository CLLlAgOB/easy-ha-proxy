package app

import (
	"fmt"
	"net/http"
	"os"
	"syscall"
	"time"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/shared/pyyaml"
)

type DaemonError = daemon.DaemonError
type Unavailable = daemon.Unavailable
type Rejected = daemon.Rejected
type UnixHTTP = daemon.UnixHTTP
type HTTPOptions = daemon.HTTPOptions
type CertdUnavailable = daemon.CertdUnavailable
type OSError = daemon.OSError

const maxDaemonResponseBytes = daemon.MaxResponseBytes

func daemonClients() daemon.Clients {
	return daemon.New(daemon.Config{
		CertdSocket:  envOr("CERTD_SOCKET_PATH", "/run/easy-ha-proxy/haproxy-certd.sock"),
		GuarddSocket: envOr("GUARDD_SOCKET_PATH", "/run/easy-ha-proxy/easy-ha-proxy-guardd.sock"),
		GuarddToken:  os.Getenv("GUARDD_TOKEN"),
	})
}

func JSONLineRequest(path string, payload any, service string, timeout time.Duration, maxRequest, maxResponse int) (*pyyaml.Map, error) {
	return daemon.JSONLineRequest(path, payload, service, timeout, maxRequest, maxResponse)
}
func pyOSError(err error) string          { return daemon.FormatOSError(err) }
func pyStrerror(err syscall.Errno) string { return daemon.ErrnoText(err) }
func readBoundedBody(resp *http.Response, limit int64) ([]byte, error) {
	return daemon.ReadBoundedBody(resp, limit)
}
func httpReason(code int) string { return daemon.HTTPReason(code) }

func intParam(key string, n int64) QueryValue { return QueryValue{Key: key, Value: fmt.Sprint(n)} }

func asObject(v any, err error) (*Map, error) {
	if err != nil {
		return nil, err
	}
	m, ok := asMap(v)
	if !ok {
		return nil, noAttr(v, "get")
	}
	return m, nil
}
