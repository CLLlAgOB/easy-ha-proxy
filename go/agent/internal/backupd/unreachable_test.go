package backupd

import (
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

func TestAnUnreachableDestinationDoesNotCostTheOthersTheirCopy(t *testing.T) {
	address := ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && s3AddressError(n.IP, true) == nil {
			address = n.IP.String()
			break
		}
	}
	if address == "" {
		t.Skip("this machine has only loopback addresses")
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
		if err != nil {
			t.Skip(err)
		}
		return l
	}
	var copies atomic.Int64
	storage := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodPut {
			copies.Add(1)
		}
	})}
	healthy, dead := listen(), listen()
	go func() { _ = storage.Serve(healthy) }()
	defer storage.Close()
	_ = dead.Close()

	d := newTestDaemon(t)
	socket := filepath.Join(t.TempDir(), "alertd.sock")
	alertd, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var alerted atomic.Int64
	alertServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "@cloud") {
			alerted.Add(1)
		}
		_, _ = io.WriteString(w, "{}")
	})}
	go func() { _ = alertServer.Serve(alertd) }()
	defer alertServer.Close()
	d.Alerts = alerts.NewClient(socket, "token")
	for name, l := range map[string]net.Listener{"cloud": dead, "nas": healthy} {
		mustCall(t, d, map[string]any{"action": "destination_save", "name": name, "type": "s3",
			"endpoint": "http://" + l.Addr().String(), "bucket": "bucket-name", "access_key": "TESTKEY",
			"secret_key": "made-up", "allow_insecure": true, "allow_private": true})
	}
	const reason = "the storage service could not be reached: "
	tested, err := d.testDestination(map[string]any{"name": "cloud"})
	if message, _ := tested["error"].(string); err != nil || tested["ok"] != false ||
		!strings.HasPrefix(message, reason) || strings.Contains(message, "bucket-name") {
		t.Fatalf("test of the unreachable destination: %v %v", tested, err)
	}

	mustCall(t, d, map[string]any{"action": "schedule_save", "enabled": true, "passphrase": "a stored passphrase",
		"destinations": []any{"cloud", "nas"}, "quiesce": false})
	started := mustCall(t, d, map[string]any{"action": "run_scheduled"})
	job := waitJob(t, d, started["job_id"].(string))
	message, _ := job["error"].(string)
	if job["status"] != "failed" || !strings.HasPrefix(message, "cloud: "+reason) || strings.Contains(message, "nas") {
		t.Fatalf("job: %v %q", job["status"], message)
	}
	if copies.Load() != 2 { // the archive and its checksum
		t.Fatalf("the reachable destination got %d files", copies.Load())
	}
	if alerted.Load() != 1 {
		t.Fatalf("the unreachable destination raised %d alerts", alerted.Load())
	}
}

func TestStatusListsTheAskedOperationsOnly(t *testing.T) {
	d := newTestDaemon(t)
	d.Opts.ListLimit = 2
	for _, operation := range []string{"scheduled_backup", "inspect", "inspect", "inspect"} {
		if _, err := d.newJob(operation, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	jobs := mustCall(t, d, map[string]any{"action": "status", "operations": []any{"backup", "scheduled_backup"}})["jobs"].([]map[string]any)
	if len(jobs) != 1 || jobs[0]["operation"] != "scheduled_backup" {
		t.Fatalf("got %v", jobs)
	}
}
