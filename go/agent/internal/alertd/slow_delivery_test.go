//go:build unix

package alertd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type slowChannel struct{ sent chan string }

func (*slowChannel) Name() string          { return "webhook" }
func (*slowChannel) Available(Config) bool { return true }
func (c *slowChannel) Send(ctx context.Context, _ Config, subject, _ string) (bool, string) {
	select {
	case <-ctx.Done():
		return false, "cancelled"
	case <-time.After(400 * time.Millisecond):
		c.sent <- subject
		return true, ""
	}
}

// report sends an observation the way a producer does and hangs up long
// before the message is delivered.
func report(t *testing.T, engine *Engine, body string) {
	t.Helper()
	server := httptest.NewServer((&Server{Engine: engine, Token: "tok"}).Handler())
	t.Cleanup(server.Close)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/alerts/notify", strings.NewReader(body))
	req.Header.Set("X-Alertd-Token", "tok")
	if resp, err := (&http.Client{Timeout: 100 * time.Millisecond}).Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the producer got its answer too early for this test")
	}
}

func delivered(t *testing.T, store *Store) []map[string]string {
	t.Helper()
	for range 100 {
		_, events := store.Events(EventFilter{Limit: 10})
		done := len(events) > 0
		var out []map[string]string
		for _, e := range events {
			done = done && (e.Delivered != "" || e.DeliveryError != "")
			out = append(out, map[string]string{"delivered": e.Delivered, "error": e.DeliveryError})
		}
		if done {
			return out
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the delivery never ended")
	return nil
}

func TestAProducerThatHangsUpDoesNotCancelTheMessage(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	channel := &slowChannel{sent: make(chan string, 4)}
	engine := NewEngine(DaemonOptions{GatewayName: "gw"}, DefaultConfig(), store, []Channel{channel})
	report(t, engine, `{"rule":"backup.failed","subject":"job1"}`)
	events := delivered(t, store)
	if len(events) != 1 || events[0]["delivered"] != "webhook" || len(channel.sent) != 1 {
		t.Fatalf("events=%v messages=%d", events, len(channel.sent))
	}
}

func TestAMessageWaitsForTheMailSettingsLock(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	docker := filepath.Join(dir, "docker")
	for path, content := range map[string]string{
		filepath.Join(dir, "mail.json"): `{"enabled":true,"from":"gw@example.com","to":"ops@example.com"}`,
		docker:                          "#!/bin/sh\ncat > /dev/null\necho sent >> " + log + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine := NewEngine(DaemonOptions{GatewayName: "gw", MailStatePath: filepath.Join(dir, "mail.json"),
		MailLockPath: filepath.Join(dir, "lock"), DockerBin: docker, MailRelayContainer: "mail_relay"}, DefaultConfig(), store, nil)
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	report(t, engine, `{"rule":"backup.failed","subject":"job1"}`)
	time.Sleep(300 * time.Millisecond)
	unlockFile(lock)
	events := delivered(t, store)
	raw, _ := os.ReadFile(log)
	if len(events) != 1 || events[0]["delivered"] != "email" || string(raw) != "sent\n" {
		t.Fatalf("events=%v log=%q", events, raw)
	}
}

func TestTheMailSettingsLockIsNotAwaitedForever(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	held, _ := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	second, _ := os.OpenFile(path, os.O_RDWR, 0o600)
	defer second.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := lockFileShared(ctx, second); err == nil {
		t.Fatal("the lock was taken while another process holds it")
	}
}

type failingChannel struct{ slowChannel }

func (c *failingChannel) Send(ctx context.Context, cfg Config, subject, body string) (bool, string) {
	_, _ = c.slowChannel.Send(ctx, cfg, subject, body)
	return false, "refused"
}

// The condition ends while its message is still on the way.
func TestARecoveryDuringASlowDeliveryIsSentAfterIt(t *testing.T) {
	for _, reached := range []bool{true, false} {
		store, err := NewStore("")
		if err != nil {
			t.Fatal(err)
		}
		slow := slowChannel{sent: make(chan string, 4)}
		var channel Channel = &slow
		if !reached {
			channel = &failingChannel{slow}
		}
		engine := NewEngine(DaemonOptions{GatewayName: "gw"}, DefaultConfig(), store, []Channel{channel})
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			_, _ = engine.Observe(t.Context(), map[string]any{"rule": "site.down", "subject": "s", "active": true, "trigger_delay": 0})
		}()
		time.Sleep(100 * time.Millisecond)
		if _, err := engine.Observe(t.Context(), map[string]any{"rule": "site.down", "subject": "s", "active": false}); err != nil {
			t.Fatal(err)
		}
		<-ended
		close(slow.sent)
		var sent []string
		for subject := range slow.sent {
			sent = append(sent, subject)
		}
		events := delivered(t, store)
		if reached && (len(sent) != 2 || !strings.Contains(sent[0], "ALERT") || !strings.Contains(sent[1], "RESOLVED") || len(events) != 2) {
			t.Errorf("messages %q, history %v", sent, events)
		}
		if !reached && (len(sent) != 1 || len(events) != 2) {
			t.Errorf("messages %q after an alert that reached nobody, history %v", sent, events)
		}
		if len(engine.flights) != 0 {
			t.Errorf("left behind: %v", engine.flights)
		}
		_ = store.Close()
	}
}

// scriptedChannel holds every message until the test lets it through.
type scriptedChannel struct{ calls chan scriptedCall }

type scriptedCall struct {
	subject string
	answer  chan bool
}

func (scriptedChannel) Name() string          { return "webhook" }
func (scriptedChannel) Available(Config) bool { return true }
func (c scriptedChannel) Send(_ context.Context, _ Config, subject, _ string) (bool, string) {
	call := scriptedCall{subject, make(chan bool)}
	c.calls <- call
	if <-call.answer {
		return true, ""
	}
	return false, "refused"
}

// Whoever got an alert gets the end of it, and nobody else does, however the
// condition comes and goes while the messages are on their way.
func TestMessagesOfAConditionThatComesAndGoes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps string // f fires, r recovers; 0-9 delivers that message, a-d refuses it
		want  string // the first letter of every message, in the order they were started
	}{
		{"it ends again while the first end is being sent", "fr0f2r1" + "3", "ARAR"},
		{"the second alert is refused, the first one arrives", "frfb0r2", "AAR"},
		{"both alerts are refused", "frfbar", "AA"},
		{"three rounds at once", "frfrfr0123", "AAAR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := NewStore("")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			channel := scriptedChannel{make(chan scriptedCall, 8)}
			engine := NewEngine(DaemonOptions{GatewayName: "gw"}, DefaultConfig(), store, []Channel{channel})
			clock := atomic.Int64{}
			clock.Store(1_800_000_000)
			engine.nowFn = clock.Load
			var calls []scriptedCall
			var producers sync.WaitGroup
			settle := func() {
				for {
					select {
					case call := <-channel.calls:
						calls = append(calls, call)
					case <-time.After(60 * time.Millisecond):
						return
					}
				}
			}
			for _, step := range tc.steps {
				switch {
				case step == 'f' || step == 'r':
					clock.Add(1)
					producers.Go(func() {
						_, _ = engine.Observe(t.Context(), map[string]any{"rule": "site.down", "subject": "s", "active": step == 'f', "trigger_delay": 0})
					})
				case step >= 'a':
					calls[step-'a'].answer <- false
				default:
					calls[step-'0'].answer <- true
				}
				settle()
			}
			producers.Wait()
			got := ""
			for _, call := range calls {
				if strings.Contains(call.subject, "RESOLVED") {
					got += "R"
				} else {
					got += "A"
				}
			}
			if got != tc.want || len(engine.flights) != 0 {
				t.Errorf("messages %s, want %s; left behind: %v", got, tc.want, engine.flights)
			}
			for _, e := range delivered(t, store) {
				if e["delivered"] == "" && e["error"] == "" {
					t.Error("a message without an outcome")
				}
			}
		})
	}
}
