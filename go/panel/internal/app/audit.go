package app

import (
	"os"
	"strings"
	"sync"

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

var (
	auditOnce sync.Once
	auditInst *AuditLog
)

// Audit is audit_log(): the process-wide store.
func Audit() *AuditLog {
	auditOnce.Do(func() {
		path := os.Getenv("AUDIT_DATABASE")
		if path == "" {
			path = "/var/lib/easy-ha-proxy/audit/audit.db"
		}
		auditInst = audit.New(path)
	})
	return auditInst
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
	return Audit().Record(action, e)
}

func remoteHost(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}
