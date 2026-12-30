package alertd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalid indicates client input validation failure (HTTP 400).
	ErrInvalid = errors.New("invalid request")
	ErrBusy    = errors.New("manual alert delivery is temporarily unavailable")
	// ErrNotFound indicates a missing alert record (HTTP 404).
	ErrNotFound = errors.New("not found")
)

type codedError struct {
	kind error
	msg  string
}

func (e codedError) Error() string { return e.msg }
func (e codedError) Unwrap() error { return e.kind }

func invalidErr(msg string) error  { return codedError{kind: ErrInvalid, msg: msg} }
func notFoundErr(msg string) error { return codedError{kind: ErrNotFound, msg: msg} }

// Engine implements the alertd state machine, storm control, quietening, and sweep loop.
type Engine struct {
	mu           sync.Mutex
	configMu     sync.Mutex
	manualMu     sync.Mutex
	manualBusy   bool
	manualNext   time.Time
	retryMu      sync.Mutex
	retryTimer   *time.Timer
	retryDelay   time.Duration
	retryCancel  context.CancelFunc
	retryCtx     context.Context
	retryStopped bool
	config       Config
	store        *Store
	channels     []Channel
	opts         DaemonOptions
	nowFn        func() int64
	lastPrune    int64
	lookupHook   LookupIPFunc
	flights      map[[2]string]*flight // conditions with a message on its way
	sent         []sentMessage         // messages of the last StormWindowSeconds
	withheld     map[[2]string]withheldRow
	told         map[[2]string]string // highest severity said since the last reminder, per open condition
	saveReported bool                 // an alert that alerts cannot be saved may be open
}

// sentMessage is one message the storm limit counts.
type sentMessage struct {
	ts   int64
	rank int
}

// withheldRow is the last history row about an alert nobody was sent.
type withheldRow struct {
	ts     int64
	reason string
}

// NewEngine constructs an AlertEngine with explicit options, store, and optional custom channels.
func NewEngine(opts DaemonOptions, cfg Config, store *Store, channels []Channel) *Engine {
	if channels == nil {
		channels = []Channel{
			&EmailChannel{
				MailStatePath:      opts.MailStatePath,
				MailLockPath:       opts.MailLockPath,
				MailRelayContainer: opts.MailRelayContainer,
				DockerBin:          opts.DockerBin,
			},
			&WebhookChannel{},
		}
	}
	retryCtx, retryCancel := context.WithCancel(context.Background())
	return &Engine{
		config:      cfg,
		store:       store,
		channels:    channels,
		opts:        opts,
		nowFn:       func() int64 { return time.Now().Unix() },
		retryDelay:  MailRetryRecheckSec * time.Second,
		retryCtx:    retryCtx,
		retryCancel: retryCancel,
		flights:     make(map[[2]string]*flight),
		withheld:    make(map[[2]string]withheldRow),
		told:        make(map[[2]string]string),
		// One left open by an earlier run is closed at the first check.
		saveReported: true,
	}
}

// Close cancels any pending background retry timer.
func (e *Engine) Close() {
	e.retryMu.Lock()
	e.retryStopped = true
	if e.retryTimer != nil {
		e.retryTimer.Stop()
		e.retryTimer = nil
	}
	cancel := e.retryCancel
	e.retryMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) now() int64 { return e.nowFn() }

func formatISO(ts int64) string {
	return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04 UTC")
}

func formatISOSec(ts int64) string {
	return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

// RunLoop executes periodic sweeps and mail queue checks until ctx is canceled.
func (e *Engine) RunLoop(ctx context.Context) {
	defer e.Close()
	ticker := time.NewTicker(EvaluateIntervalSec * time.Second)
	defer ticker.Stop()
	var lastMailCheck int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := e.Sweep(); err != nil {
				log.Printf("alert sweep could not update the database: %v", err)
			}
			e.reportDatabase(ctx)
			now := e.now()
			if now-lastMailCheck >= MailQueueCheckSeconds {
				lastMailCheck = now
				e.CheckMailQueue(ctx)
			}
		}
	}
}

// reportDatabase raises alertd's alert about its own database: a damaged
// file that was replaced, or a disk that takes no alerts.
func (e *Engine) reportDatabase(ctx context.Context) {
	reset, trouble := e.store.Trouble()
	if reset != "" {
		_, _ = e.Observe(ctx, map[string]any{"rule": databaseRule, "subject": "reset",
			"summary": "The alert history was damaged and a new one was started", "detail": reset})
	}
	if trouble != "" {
		e.saveReported = true
		_, _ = e.Observe(ctx, map[string]any{"rule": databaseRule, "subject": "disk",
			"summary": "Alerts cannot be saved to the disk", "detail": trouble})
	} else if e.saveReported {
		_, err := e.Observe(ctx, map[string]any{"rule": databaseRule, "subject": "disk", "retired": true,
			"summary": "Alerts are saved to the disk again"})
		e.saveReported = err != nil
	}
}

const badRecipientNote = "The email address set for this alert is not valid, so the default recipient is used."

// Observe records one producer observation and fires/recovers/repeats notifications as configured.
func (e *Engine) Observe(ctx context.Context, payload map[string]any) (map[string]any, error) {
	ruleName := strings.TrimSpace(asString(payload["rule"]))
	rule, ok := RulesByName[ruleName]
	if !ok {
		return nil, invalidErr(fmt.Sprintf("unknown rule: %q", ruleName))
	}

	rawSubject := asString(payload["subject"])
	if rawSubject == "" {
		rawSubject = "-"
	}
	subject := cleanText(rawSubject, MaxSubjectChars)
	if !subjectRe.MatchString(subject) {
		return nil, invalidErr("subject may use letters, digits and . _ : / @ * -")
	}

	var active bool
	if rule.Kind == KindEvent {
		active = true
	} else {
		b, isBool := payload["active"].(bool)
		if !isBool {
			return nil, invalidErr("active must be true or false for a level condition")
		}
		active = b
	}

	severity := strings.ToLower(strings.TrimSpace(asString(payload["severity"])))
	if !ValidSeverity(severity) {
		severity = rule.Severity
	}
	summary := cleanText(asString(payload["summary"]), MaxTextChars)
	if summary == "" {
		summary = rule.Title
	}
	detail := cleanText(asString(payload["detail"]), MaxTextChars)

	var overrideDelay *int
	if rawDelay, has := payload["trigger_delay"]; has && rawDelay != nil && rule.Kind == KindLevel {
		d := clampInt(asInt(rawDelay, rule.TriggerDelay), 0, 86400)
		overrideDelay = &d
	}
	recipient := strings.TrimSpace(asString(payload["recipient"]))
	if recipient != "" && !emailRe.MatchString(recipient) {
		// The alert matters more than its address.
		recipient = ""
		detail = strings.TrimSpace(detail + "\n" + badRecipientNote)
	}

	store := e.store.operation()
	if retired, _ := payload["retired"].(bool); retired {
		e.mu.Lock()
		defer e.mu.Unlock()
		res := e.retireLocked(store, rule, subject, summary)
		if err := store.TakeErr(); err != nil {
			return nil, err
		}
		return res, nil
	}

	res := e.apply(ctx, store, rule, subject, active, severity, summary, detail, overrideDelay, recipient)
	// The observation was not recorded: say so, as the Python daemon's 500
	// does, rather than let the producer believe it was.
	if err := store.TakeErr(); err != nil {
		return nil, err
	}
	return res, nil
}

// retireLocked closes an open condition without a message: a level its
// source no longer checks, or an event (a failed job) that a later success
// has answered.
func (e *Engine) retireLocked(store *Store, rule Rule, subject, summary string) map[string]any {
	row, ok := store.GetState(rule.Name, subject)
	if !ok || row.State == StateOK {
		store.NoteEnded(rule.Name, subject)
		return map[string]any{"rule": rule.Name, "subject": subject, "state": StateOK}
	}
	transition, reason := TransitionRetired, ""
	if rule.Kind == KindEvent {
		transition, reason = TransitionRecovered, "no message when a later attempt succeeds"
	}
	store.DropState(rule.Name, subject)
	store.AddEvent(AlertEvent{
		TS:            e.now(),
		Rule:          rule.Name,
		Subject:       subject,
		Transition:    transition,
		Severity:      row.Severity,
		Summary:       row.Summary,
		Detail:        summary,
		DeliveryError: reason,
	})
	return map[string]any{
		"rule":       rule.Name,
		"subject":    subject,
		"state":      StateOK,
		"transition": transition,
		"notified":   false,
	}
}

type preparedDelivery struct {
	eventID     int64
	mailSubject string
	body        string
}

// flight is what is known about a condition while its messages are being sent.
type flight struct {
	sending int
	told    bool              // an alert was delivered and no "resolved" was sent since
	owed    *preparedDelivery // the "resolved" message, sent after the alert it answers
}

func (e *Engine) apply(
	ctx context.Context,
	store *Store,
	rule Rule,
	subject string,
	active bool,
	severity string,
	summary string,
	detail string,
	overrideDelay *int,
	recipient string,
) map[string]any {
	var pending *preparedDelivery
	var now int64
	var transition string
	var state string

	e.mu.Lock()
	key := [2]string{rule.Name, subject}
	now = e.now()
	settings := e.config.SettingsFor(rule)
	delay := settings.TriggerDelay
	if overrideDelay != nil {
		delay = *overrideDelay
	}
	row, hasRow := store.GetState(rule.Name, subject)
	state = StateOK
	since := now
	firstSeen := now
	var lastNotified int64
	notifyCount := 0
	if hasRow {
		state = row.State
		since = row.SinceTS
		firstSeen = row.FirstSeenTS
		lastNotified = row.LastNotifiedTS
		notifyCount = row.NotifyCount
	}

	if !active {
		if state == StateFiring {
			transition = TransitionRecovered
			state = StateOK
			since = now
			// The end is as severe as the alert it answers.
			severity = higherSeverity(severity, higherSeverity(row.Severity, e.told[key]))
		} else if state == StatePending {
			if rule.KeepBrief {
				store.AddEvent(AlertEvent{
					TS:            now,
					Rule:          rule.Name,
					Subject:       subject,
					Transition:    TransitionBrief,
					Severity:      row.Severity,
					Summary:       row.Summary,
					Detail:        strings.TrimSpace(fmt.Sprintf("It lasted %d s. %s", now-since, row.Detail)),
					DeliveryError: "over before the delay passed",
				})
			}
			state = StateOK
			since = now
		}
	} else {
		if state == StateOK {
			state = StatePending
			since = now
			firstSeen = now
			notifyCount = 0
		}
		if state == StatePending && now-since >= int64(delay) {
			state = StateFiring
			since = now
			transition = TransitionFired
			delete(e.told, key)
			if f := e.flights[key]; f != nil && f.owed != nil {
				store.SetDelivery(f.owed.eventID, "", "it began again before this message was sent")
				f.owed = nil
			}
		} else if state == StateFiring && hasRow && SeverityRank(severity) > SeverityRank(row.Severity) &&
			SeverityRank(severity) > SeverityRank(e.told[key]) { // not each time one goes up and down
			transition = TransitionEscalated
		} else if state == StateFiring && e.flights[key] == nil && now-lastNotified >= int64(settings.RepeatAfter) {
			transition = TransitionRepeated
		}
	}

	store.PutState(AlertState{
		Rule:           rule.Name,
		Subject:        subject,
		State:          state,
		Severity:       severity,
		SinceTS:        since,
		FirstSeenTS:    firstSeen,
		LastSeenTS:     now,
		LastNotifiedTS: lastNotified,
		NotifyCount:    notifyCount,
		Summary:        summary,
		Detail:         detail,
		TriggerDelay:   overrideDelay,
		Recipient:      recipient,
	})

	if state == StateOK && hasRow && row.AcknowledgedTS > 0 {
		store.ClearAcknowledgement(rule.Name, subject)
	}

	result := map[string]any{
		"rule":    rule.Name,
		"subject": subject,
		"state":   state,
	}
	if transition == "" {
		e.mu.Unlock()
		return result
	}
	pending = e.prepareNotifyLocked(store, rule, subject, transition, severity, summary, detail, now)
	// A disk that takes no writes must not cost the message: the store keeps
	// the state in memory, so it still goes out once.
	delivering := pending != nil
	if delivering {
		f := e.flights[key]
		if f == nil {
			f = &flight{told: notifyCount > 0}
			e.flights[key] = f
		}
		if transition == TransitionRecovered && f.sending > 0 {
			f.owed = pending
			delivering = false
		} else {
			f.sending++
			f.told = f.told && transition != TransitionRecovered
			if transition == TransitionRepeated {
				// The reminder says how bad it is now: a rise after it is news
				// again, also one that comes while it is on its way.
				e.told[key] = severity
			}
		}
	}
	e.mu.Unlock()

	notified := false
	if delivering {
		// Perform channel I/O outside e.mu so slow SMTP/webhook calls never stall other producers.
		delivered, errs := e.Deliver(ctx, pending.mailSubject, pending.body, recipient)
		notified = len(delivered) > 0
		e.mu.Lock()
		store.SetDelivery(pending.eventID, strings.Join(delivered, ","), strings.Join(errs, "; "))
		if notified {
			if cur, ok := store.GetState(rule.Name, subject); ok && cur.SinceTS == since && cur.State == state {
				cur.LastNotifiedTS = max(cur.LastNotifiedTS, now)
				cur.NotifyCount++
				store.PutState(cur)
				if state == StateFiring {
					e.told[key] = higherSeverity(severity, e.told[key])
				}
			}
		}
		owed := e.landLocked(store, key, notified && transition != TransitionRecovered)
		e.mu.Unlock()
		for owed != nil {
			owed = e.sendOwed(ctx, store, key, owed, recipient)
		}
	}

	result["transition"] = transition
	result["notified"] = notified
	return result
}

const undeliveredIncident = "no notification was delivered for this incident"

// landLocked ends one delivery. The last one in the air hands over the
// "resolved" message that waited, if somebody was told of the alert.
func (e *Engine) landLocked(store *Store, key [2]string, told bool) *preparedDelivery {
	f := e.flights[key]
	f.sending--
	f.told = f.told || told
	if f.sending > 0 {
		return nil
	}
	owed := f.owed
	f.owed = nil
	if owed != nil && f.told {
		f.sending++
		f.told = false
		return owed
	}
	if owed != nil {
		store.SetDelivery(owed.eventID, "", undeliveredIncident)
	}
	delete(e.flights, key)
	// The alert of an incident that ended and began again meanwhile: the
	// person who got it is still owed the end of this one.
	if cur, ok := store.GetState(key[0], key[1]); ok && f.told && cur.State == StateFiring && cur.NotifyCount == 0 {
		cur.NotifyCount++
		store.PutState(cur)
	}
	return nil
}

// sendOwed sends a "resolved" message that waited, with a time limit of its
// own, and returns the next one that waited for it.
func (e *Engine) sendOwed(ctx context.Context, store *Store, key [2]string, owed *preparedDelivery, recipient string) *preparedDelivery {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), notifyDeliverySec*time.Second)
	defer cancel()
	delivered, errs := e.Deliver(ctx, owed.mailSubject, owed.body, recipient)
	e.mu.Lock()
	defer e.mu.Unlock()
	store.SetDelivery(owed.eventID, strings.Join(delivered, ","), strings.Join(errs, "; "))
	return e.landLocked(store, key, false)
}

func (e *Engine) shouldNotifyLocked(rule Rule, severity string, answersAlert bool) (bool, string) {
	if !e.config.Enabled {
		return false, "alerting is switched off"
	}
	if !e.config.SettingsFor(rule).Enabled {
		return false, "the rule is switched off"
	}
	if !answersAlert && !rule.Report && SeverityRank(severity) < SeverityRank(e.config.MinSeverity) {
		return false, "below the configured minimum severity"
	}
	return true, ""
}

func (e *Engine) quietReasonLocked(store *Store, rule Rule, subject, transition string, now int64) string {
	row, ok := store.GetState(rule.Name, subject)
	if !ok {
		return ""
	}
	if row.MutedUntil > now && transition != TransitionRecovered {
		return fmt.Sprintf("muted until %s", formatISO(row.MutedUntil))
	}
	if row.AcknowledgedTS > 0 && transition == TransitionRepeated {
		return "acknowledged"
	}
	return ""
}

func (e *Engine) prepareNotifyLocked(store *Store, rule Rule, subject, transition, severity, summary, detail string, now int64) *preparedDelivery {
	row, ok := store.GetState(rule.Name, subject)
	told := !ok || row.NotifyCount > 0 || e.flights[[2]string{rule.Name, subject}] != nil
	allowed, reason := e.shouldNotifyLocked(rule, severity, transition == TransitionRecovered && told)
	if allowed {
		if quiet := e.quietReasonLocked(store, rule, subject, transition, now); quiet != "" {
			allowed, reason = false, quiet
		}
	}
	if allowed && transition == TransitionRecovered && severity == SeverityInfo {
		allowed, reason = false, "information: no message when it ends"
	}
	if allowed && transition == TransitionRecovered && !told {
		allowed, reason = false, undeliveredIncident
	}
	event := AlertEvent{
		TS:         now,
		Rule:       rule.Name,
		Subject:    subject,
		Transition: transition,
		Severity:   severity,
		Summary:    summary,
		Detail:     detail,
	}
	if allowed && transition != TransitionRecovered && !e.stormRoomLocked(severity, now) {
		allowed, event.Transition = false, TransitionSuppressed
		reason = fmt.Sprintf("more than %d notifications in %d minutes", StormMaxNotifications, StormWindowSeconds/60)
	}
	key := [2]string{rule.Name, subject}
	if !allowed {
		event.DeliveryError = reason
		last, seen := e.withheld[key]
		// A condition that goes on is reported every minute or two: one row
		// per repeat interval says it, more push real history out.
		if transition == TransitionRepeated && seen && last.reason == reason && now-last.ts < int64(e.config.SettingsFor(rule).RepeatAfter) {
			return nil
		}
		e.withheld[key] = withheldRow{now, reason}
		store.AddEvent(event)
		return nil
	}
	delete(e.withheld, key)
	eventID := store.AddEvent(event)
	mailSubj, body := e.Render(rule, subject, transition, severity, summary, detail, now)
	return &preparedDelivery{eventID: eventID, mailSubject: mailSubj, body: body}
}

// stormRoomLocked takes a place under the storm limit for a message, when
// there is one. Only messages that are sent count, and only those of the same
// or a higher severity: notices about banned addresses, which an attacker can
// cause at will, never use up the room of a critical alert.
func (e *Engine) stormRoomLocked(severity string, now int64) bool {
	rank, taken := SeverityRank(severity), 0
	e.sent = slices.DeleteFunc(e.sent, func(m sentMessage) bool { return m.ts < now-StormWindowSeconds || m.ts > now })
	for _, m := range e.sent {
		if m.rank >= rank {
			taken++
		}
	}
	if taken >= StormMaxNotifications {
		return false
	}
	e.sent = append(e.sent, sentMessage{now, rank})
	return true
}

// Deliver sends a message across all available channels.
func (e *Engine) Deliver(ctx context.Context, subject, body, recipient string) ([]string, []string) {
	e.mu.Lock()
	cfg := e.config.Clone()
	channels := e.channels
	e.mu.Unlock()
	if recipient != "" {
		cfg.Recipient = recipient
	}

	delivered := []string{}
	errs := []string{}
	for _, ch := range channels {
		if !ch.Available(cfg) {
			continue
		}
		ok, errMsg := ch.Send(ctx, cfg, subject, body)
		if ok {
			delivered = append(delivered, ch.Name())
		} else {
			errs = append(errs, fmt.Sprintf("%s: %s", ch.Name(), errMsg))
		}
	}
	if len(delivered) == 0 && len(errs) == 0 {
		errs = append(errs, "no channel is configured")
	}
	return delivered, errs
}

// Render formats the notification subject and body matching easy-ha-proxy-alertd.py.
func (e *Engine) Render(rule Rule, subject, transition, severity, summary, detail string, now int64) (string, string) {
	verb := "ALERT"
	switch transition {
	case TransitionRepeated:
		verb = "STILL"
	case TransitionEscalated:
		verb = "WORSE"
	case TransitionRecovered:
		verb = "RESOLVED"
	}
	if severity == SeverityInfo && (transition == TransitionFired || transition == TransitionRepeated) {
		verb = "INFO"
	}
	title := rule.Title
	if transition == TransitionRecovered && rule.RecoveryTitle != "" {
		title = rule.RecoveryTitle
	}
	head := fmt.Sprintf("[%s] %s %s: %s", e.opts.GatewayName, verb, severity, title)
	if subject != "" && subject != "-" {
		head += fmt.Sprintf(" (%s)", subject)
	}
	if summary == "" {
		summary = rule.Title
	}
	lines := []string{
		summary,
		"",
		fmt.Sprintf("Condition : %s", rule.Name),
		fmt.Sprintf("Subject   : %s", subject),
		fmt.Sprintf("Severity  : %s", severity),
		fmt.Sprintf("State     : %s", strings.ToLower(verb)),
		fmt.Sprintf("Time      : %s", formatISOSec(now)),
		fmt.Sprintf("Gateway   : %s", e.opts.GatewayName),
	}
	if detail != "" {
		lines = append(lines, "", detail)
	}
	lines = append(lines, "", "Sent by easy-ha-proxy. Alert settings live on the Alerts page.")
	return head, strings.Join(lines, "\n")
}

// Sweep marks stale firing levels, closes expired stale alerts, clears aged events, and prunes hourly.
func (e *Engine) Sweep() (map[string]int, error) {
	store := e.store.operation()
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	stale, expired, cleared := 0, 0, 0

	if len(e.flights) == 0 { // a message on its way still has its row in this file
		e.store.operation().Recover(now)
	}
	open := store.OpenStates()
	e.forgetWithheldLocked(open)
	for _, row := range open {
		rule, ok := RulesByName[row.Rule]
		if !ok {
			store.DropState(row.Rule, row.Subject)
			continue
		}
		age := now - row.LastSeenTS
		if rule.Kind == KindEvent {
			if age >= int64(rule.AutoClear) {
				store.DropState(rule.Name, row.Subject)
				cleared++
			}
			continue
		}
		if age < int64(rule.StaleAfter) {
			continue
		}
		if row.State != StateFiring {
			store.DropState(rule.Name, row.Subject)
			cleared++
			continue
		}
		if row.StaleSinceTS == 0 {
			store.MarkStale(rule.Name, row.Subject, now)
			store.AddEvent(AlertEvent{
				TS:         now,
				Rule:       rule.Name,
				Subject:    row.Subject,
				Transition: TransitionStale,
				Severity:   row.Severity,
				Summary:    row.Summary,
				Detail: fmt.Sprintf(
					"No report since %s; the last reported state is kept until the source reports again.",
					formatISO(row.LastSeenTS),
				),
			})
			stale++
		} else if now-row.StaleSinceTS >= StaleCloseAfter {
			store.DropState(rule.Name, row.Subject)
			store.AddEvent(AlertEvent{
				TS:         now,
				Rule:       rule.Name,
				Subject:    row.Subject,
				Transition: TransitionExpired,
				Severity:   row.Severity,
				Summary:    row.Summary,
				Detail: fmt.Sprintf(
					"No report since %s; closed without a recovery.",
					formatISO(row.LastSeenTS),
				),
			})
			expired++
		}
	}
	if now-e.lastPrune >= 3600 {
		e.lastPrune = now
		store.Prune(now)
	}
	return map[string]int{"stale": stale, "expired": expired, "cleared": cleared}, store.TakeErr()
}

// forgetWithheldLocked drops the notes about conditions that are over.
func (e *Engine) forgetWithheldLocked(open []AlertState) {
	still := make(map[[2]string]bool, len(open))
	for _, row := range open {
		still[[2]string{row.Rule, row.Subject}] = true
	}
	maps.DeleteFunc(e.withheld, func(key [2]string, _ withheldRow) bool { return !still[key] })
	maps.DeleteFunc(e.told, func(key [2]string, _ string) bool { return !still[key] })
}

// Quieten acknowledges, mutes, or clears quiet state for an alert.
func (e *Engine) Quieten(payload map[string]any) (map[string]any, error) {
	ruleName := asString(payload["rule"])
	rule, ok := RulesByName[ruleName]
	if !ok {
		return nil, invalidErr("unknown rule")
	}
	subject := asString(payload["subject"])
	mode := asString(payload["mode"])
	actor := cleanText(asString(payload["by"]), 120)
	now := e.now()

	var ackTS, mutedUntil int64
	var ackBy string
	switch mode {
	case "acknowledge":
		ackTS, ackBy, mutedUntil = now, actor, 0
	case "mute":
		secs := clampInt(asInt(payload["seconds"], 3600), 300, MaxMuteSeconds)
		ackTS, ackBy, mutedUntil = now, actor, now+int64(secs)
	case "clear":
		ackTS, ackBy, mutedUntil = 0, "", 0
	default:
		return nil, invalidErr("mode must be acknowledge, mute or clear")
	}

	e.mu.Lock()
	found, err := e.store.SetQuiet(rule.Name, subject, ackTS, ackBy, mutedUntil)
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, notFoundErr("no such alert")
	}
	return map[string]any{
		"rule":            rule.Name,
		"subject":         subject,
		"acknowledged_ts": ackTS,
		"acknowledged_by": ackBy,
		"muted_until":     mutedUntil,
	}, nil
}

// Dismiss closes an event early or closes a stale level alert.
func (e *Engine) Dismiss(payload map[string]any) (map[string]any, error) {
	ruleName := asString(payload["rule"])
	rule, ok := RulesByName[ruleName]
	if !ok {
		return nil, invalidErr("unknown rule")
	}
	subject := asString(payload["subject"])
	actor := cleanText(asString(payload["by"]), 120)
	now := e.now()

	e.mu.Lock()
	defer e.mu.Unlock()
	store := e.store.operation()
	row, exists := store.GetState(rule.Name, subject)
	if err := store.TakeErr(); err != nil {
		return nil, err
	}
	if !exists {
		return nil, notFoundErr("no such alert")
	}
	if rule.Kind != KindEvent && row.StaleSinceTS <= 0 {
		return nil, invalidErr("a condition that still holds cannot be dismissed; mute it instead")
	}
	store.DropState(rule.Name, subject)
	detail := "dismissed"
	if actor != "" {
		detail = "dismissed by " + actor
	}
	store.AddEvent(AlertEvent{
		TS:         now,
		Rule:       rule.Name,
		Subject:    subject,
		Transition: TransitionDismissed,
		Severity:   row.Severity,
		Summary:    row.Summary,
		Detail:     detail,
	})
	if err := store.TakeErr(); err != nil {
		return nil, err
	}
	return map[string]any{"rule": rule.Name, "subject": subject, "dismissed": true}, nil
}

// DeleteHistory deletes selected, older, or all history rows.
func (e *Engine) DeleteHistory(payload map[string]any) (int, error) {
	if all, _ := payload["all"].(bool); all {
		return e.store.DeleteEvents(nil, true, 0)
	}
	if rawBefore, has := payload["before"]; has && rawBefore != nil {
		before := int64(clampInt(asInt(rawBefore, 0), 1, 2000000000))
		return e.store.DeleteEvents(nil, false, before)
	}
	rawIDs, ok := payload["ids"].([]any)
	if !ok || len(rawIDs) == 0 {
		return 0, invalidErr("ids, before or all is required")
	}
	ids := make([]int64, 0, len(rawIDs))
	for _, v := range rawIDs {
		switch n := v.(type) {
		case float64:
			ids = append(ids, int64(n))
		case int:
			ids = append(ids, int64(n))
		case int64:
			ids = append(ids, n)
		default:
			return 0, invalidErr("ids must be numbers")
		}
	}
	return e.store.DeleteEvents(ids, false, 0)
}

// Portal returns the header banner alerts that are unacknowledged and unmuted.
func (e *Engine) Portal() map[string]any {
	e.mu.Lock()
	cfg := e.config
	now := e.now()
	e.mu.Unlock()

	floor := SeverityRank(cfg.PortalMinSeverity)
	type portalItem struct {
		Rule     string `json:"rule"`
		Title    string `json:"title"`
		Subject  string `json:"subject"`
		Severity string `json:"severity"`
		Since    int64  `json:"since"`
		Summary  string `json:"summary"`
	}
	items := make([]portalItem, 0)
	quiet := 0
	for _, row := range e.store.ActiveAlerts() {
		if SeverityRank(row.Severity) < floor {
			continue
		}
		if row.MutedUntil > now || (row.AcknowledgedTS > 0 && row.MutedUntil == 0) {
			quiet++
			continue
		}
		title := row.Rule
		if r, ok := RulesByName[row.Rule]; ok {
			title = r.Title
		}
		items = append(items, portalItem{
			Rule:     row.Rule,
			Title:    title,
			Subject:  row.Subject,
			Severity: row.Severity,
			Since:    row.SinceTS,
			Summary:  row.Summary,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		ri, rj := SeverityRank(items[i].Severity), SeverityRank(items[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return items[i].Since > items[j].Since
	})
	critical := 0
	for _, it := range items {
		if it.Severity == SeverityCritical {
			critical++
		}
	}
	capped := items
	if len(capped) > 20 {
		capped = capped[:20]
	}
	return map[string]any{
		"items":        capped,
		"total":        len(items),
		"critical":     critical,
		"quiet":        quiet,
		"min_severity": cfg.PortalMinSeverity,
	}
}

// Health returns daemon status, channel availability, and store counts.
func (e *Engine) Health() map[string]any {
	e.mu.Lock()
	cfg := e.config
	channels := e.channels
	e.mu.Unlock()

	chMap := make(map[string]bool, len(channels))
	for _, ch := range channels {
		chMap[ch.Name()] = ch.Available(cfg)
	}
	stats := e.store.Stats()
	return map[string]any{
		"enabled":        cfg.Enabled,
		"hostname":       e.opts.GatewayName,
		"channels":       chMap,
		"rules":          len(Rules),
		"firing":         stats.Firing,
		"pending":        stats.Pending,
		"events":         stats.Events,
		"database_bytes": stats.DatabaseBytes,
	}
}

// Snapshot returns active alerts, pending alerts, history, rule catalogue, and redacted config.
func (e *Engine) Snapshot(limit int) map[string]any {
	e.mu.Lock()
	cfg := e.config.Clone()
	e.mu.Unlock()

	active := e.store.ActiveAlerts()
	pending := make([]AlertState, 0)
	for _, row := range e.store.OpenStates() {
		if row.State == StatePending {
			pending = append(pending, row)
		}
	}
	total, history := e.store.Events(EventFilter{Limit: limit})
	catalogue := make([]map[string]any, 0, len(Rules))
	for _, r := range Rules {
		s := cfg.SettingsFor(r)
		catalogue = append(catalogue, map[string]any{
			"name":          r.Name,
			"kind":          r.Kind,
			"title":         r.Title,
			"severity":      r.Severity,
			"enabled":       s.Enabled,
			"trigger_delay": s.TriggerDelay,
			"repeat_after":  s.RepeatAfter,
		})
	}
	return map[string]any{
		"active":        active,
		"pending":       pending,
		"history":       history,
		"history_total": total,
		"catalogue":     catalogue,
		"config":        cfg.Redacted(),
	}
}

// UpdateConfig validates, saves atomically to disk, and activates new settings.
func (e *Engine) UpdateConfig(ctx context.Context, payload map[string]any) (Config, error) {
	if payload == nil {
		return Config{}, invalidErr("a JSON object is required")
	}
	e.configMu.Lock()
	defer e.configMu.Unlock()

	e.mu.Lock()
	next := e.config.Clone()
	e.mu.Unlock()

	if v, ok := payload["enabled"]; ok {
		b, isBool := v.(bool)
		next.Enabled = !isBool || b
	}
	if v, ok := payload["email_enabled"]; ok {
		b, isBool := v.(bool)
		next.EmailEnabled = !isBool || b
	}
	if v, ok := payload["recipient"]; ok {
		raw := asString(v)
		rec := strings.TrimSpace(raw)
		if hasAnyControlChar(raw) || (rec != "" && !emailRe.MatchString(rec)) {
			return Config{}, invalidErr("the recipient is not a valid email address")
		}
		next.Recipient = rec
	}
	if v, ok := payload["min_severity"]; ok {
		s := strings.ToLower(strings.TrimSpace(asString(v)))
		if !ValidSeverity(s) {
			return Config{}, invalidErr("min_severity must be info, warning or critical")
		}
		next.MinSeverity = s
	}
	if v, ok := payload["portal_min_severity"]; ok {
		s := strings.ToLower(strings.TrimSpace(asString(v)))
		if !ValidSeverity(s) {
			return Config{}, invalidErr("portal_min_severity must be info, warning or critical")
		}
		next.PortalMinSeverity = s
	}
	if v, ok := payload["webhook_allow_private"]; ok {
		b, _ := v.(bool)
		next.WebhookAllowPrivate = b
	}
	if v, ok := payload["webhook_url"]; ok {
		u := strings.TrimSpace(asString(v))
		if u != "" {
			if _, err := ResolveWebhookTarget(ctx, u, next.WebhookAllowPrivate, e.lookupHook); err != nil {
				return Config{}, invalidErr(err.Error())
			}
		}
		next.WebhookURL = u
	}
	if v, ok := payload["webhook_header_name"]; ok {
		name := strings.TrimSpace(asString(v))
		if name != "" && !headerNameRe.MatchString(name) {
			return Config{}, invalidErr("the header name may use letters, digits and -")
		}
		next.WebhookHeaderName = name
	}
	if v, ok := payload["webhook_header_value"]; ok {
		val := asString(v)
		if val != "***" {
			if hasAnyControlChar(val) {
				return Config{}, invalidErr("the header value contains invalid characters")
			}
			if len(val) > 4096 {
				val = val[:4096]
			}
			next.WebhookHeaderValue = val
		}
	}
	if rawRules, has := payload["rules"]; has && rawRules != nil {
		rm, ok := rawRules.(map[string]any)
		if !ok {
			return Config{}, invalidErr("rules must be an object")
		}
		for name, val := range rm {
			rule, exists := RulesByName[name]
			if !exists {
				return Config{}, invalidErr("unknown rule: " + name)
			}
			obj, ok := val.(map[string]any)
			if !ok {
				return Config{}, invalidErr("rule " + name + " must be an object")
			}
			enabled := rule.Enabled
			if ev, hasEn := obj["enabled"]; hasEn {
				if b, isBool := ev.(bool); isBool {
					enabled = b
				}
			}
			next.Rules[name] = RuleSettings{
				Enabled:      enabled,
				TriggerDelay: clampInt(asInt(obj["trigger_delay"], rule.TriggerDelay), 0, 86400),
				RepeatAfter:  clampInt(asInt(obj["repeat_after"], rule.RepeatAfter), 300, 7*86400),
			}
		}
	}
	next.ConfigVersion = ConfigVersion

	if e.opts.ConfigPath != "" {
		if err := SaveConfig(e.opts.ConfigPath, next); err != nil {
			return Config{}, err
		}
	}
	e.mu.Lock()
	e.config = next
	e.mu.Unlock()
	return next, nil
}

// CheckMailQueue inspects mail_relay's Postfix queue and updates mail.delivery_failed.
func (e *Engine) CheckMailQueue(ctx context.Context) *bool {
	e.mu.Lock()
	cfg := e.config
	e.mu.Unlock()
	em := &EmailChannel{
		MailStatePath:      e.opts.MailStatePath,
		MailLockPath:       e.opts.MailLockPath,
		MailRelayContainer: e.opts.MailRelayContainer,
		DockerBin:          e.opts.DockerBin,
	}
	if !em.Available(cfg) {
		return nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, e.opts.DockerBin, "exec", e.opts.MailRelayContainer, "postqueue", "-j").Output()
	if err != nil {
		return nil
	}
	now := e.now()
	stuck := ParseMailQueueStuck(string(out), now)
	var oldest int64
	reason := ""
	for _, it := range stuck {
		if age := now - it.Arrival; age > oldest {
			oldest = age
		}
		if reason == "" && it.Reason != "" {
			reason = it.Reason
		}
	}
	active := len(stuck) > 0
	summary := "Mail is being delivered again"
	if active {
		summary = fmt.Sprintf("Mail cannot be delivered: %d message(s) waiting, the oldest for %d min", len(stuck), oldest/60)
	}
	detail := ""
	if reason != "" {
		detail = "The relay's last reason: " + reason
	}
	_, _ = e.Observe(ctx, map[string]any{
		"rule":    "mail.delivery_failed",
		"subject": "relay",
		"active":  active,
		"summary": summary,
		"detail":  detail,
	})
	return &active
}

// RetryMail flushes the Postfix queue via `postqueue -f` and schedules a recheck.
func (e *Engine) beginManualDelivery() (func(), error) {
	e.manualMu.Lock()
	defer e.manualMu.Unlock()
	if e.manualBusy || time.Now().Before(e.manualNext) {
		return nil, ErrBusy
	}
	e.manualBusy = true
	return func() {
		e.manualMu.Lock()
		defer e.manualMu.Unlock()
		e.manualBusy = false
		e.manualNext = time.Now().Add(10 * time.Second)
	}, nil
}

func (e *Engine) RetryMail(ctx context.Context) (map[string]any, error) {
	finish, err := e.beginManualDelivery()
	if err != nil {
		return nil, err
	}
	defer finish()
	cmdCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(cmdCtx, e.opts.DockerBin, "exec", e.opts.MailRelayContainer, "postqueue", "-f").Run(); err != nil {
		return nil, fmt.Errorf("the mail relay could not be asked to retry: %v", err)
	}
	e.retryMu.Lock()
	if !e.retryStopped {
		if e.retryTimer != nil {
			e.retryTimer.Stop()
		}
		delay := e.retryDelay
		if delay <= 0 {
			delay = MailRetryRecheckSec * time.Second
		}
		bgCtx := e.retryCtx
		e.retryTimer = time.AfterFunc(delay, func() {
			if bgCtx.Err() != nil {
				return
			}
			e.CheckMailQueue(bgCtx)
		})
	}
	e.retryMu.Unlock()
	return map[string]any{"retried": true, "recheck_in": MailRetryRecheckSec}, nil
}
