package app

import (
	"strings"

	"easy-ha-proxy/panel/internal/audit"
)

type AuditLog = audit.AuditLog
type AuditEntry = audit.AuditEntry
type AuditQuery = audit.AuditQuery

const auditResultSuccess = audit.AuditResultSuccess
const auditResultFailure = audit.AuditResultFailure
const auditResultDenied = audit.AuditResultDenied

func AuditRedact(v any) any                   { return audit.AuditRedact(v) }
func AuditSummarize(before, after any) string { return audit.AuditSummarize(before, after) }

// Audit returns the application instance's audit store.
func (deps *Deps) Audit() *AuditLog {
	return deps.auditLog
}

func (c *Ctx) RecordRequest(action string, e AuditEntry) bool {
	if e.Actor == "" {
		e.Actor = c.User()
	}
	if e.ActorType == "" {
		e.ActorType = "user"
	}
	if e.SourceIP == "" {
		forwarded := strings.Split(c.R.Header.Get("X-Forwarded-For"), ",")
		ip := strings.TrimSpace(forwarded[0])
		if ip == "" {
			ip = remoteHost(c.R.RemoteAddr)
		}
		e.SourceIP = ip
	}
	return c.App.Deps.Audit().Record(action, e)
}

func remoteHost(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}
