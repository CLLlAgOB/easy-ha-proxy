// Package proxyargs validates options shared by the panel and the privileged agent.
package proxyargs

import (
	"path"
	"regexp"
	"strings"
)

var absolutePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,511}$`)

func cleanPath(value string) bool {
	return absolutePath.MatchString(value) && path.Clean(value) == value
}

func ShieldDirectory(value string) bool {
	return cleanPath(value) && (value == "/etc/haproxy" || strings.HasPrefix(value, "/etc/haproxy/"))
}

func BackendCAFile(value string) bool {
	return cleanPath(value) && (strings.HasPrefix(value, "/etc/haproxy/ca/") || strings.HasPrefix(value, "/etc/ssl/certs/"))
}

var compressionTypes = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]*/[A-Za-z0-9][A-Za-z0-9.+_-]*( +[A-Za-z0-9][A-Za-z0-9.+_-]*/[A-Za-z0-9][A-Za-z0-9.+_-]*)*$`)

func CompressionTypes(value string) bool {
	return len(value) <= 1024 && compressionTypes.MatchString(value)
}
