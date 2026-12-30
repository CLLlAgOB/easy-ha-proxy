package alertd

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// What keeps alerts working when alerts.db does not: a damaged file is moved
// aside and a new one started, and what the disk does not take stays in
// memory until it does. A broken disk is when alerts matter most.

// reopenSeconds is how often a file that could not be opened is tried again.
const reopenSeconds = 60

// damagedFile reports whether an error says the file itself is broken, not
// merely out of reach.
func damagedFile(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "malformed") || strings.Contains(text, "not a database")
}

// OpenStore opens the alert database and always returns a store that works:
// in memory when the file cannot be used.
func OpenStore(path string) (*Store, error) {
	store, err := openFile(path, time.Now().Unix())
	if err == nil {
		return store, nil
	}
	log.Printf("alert database %s cannot be used, alerts are kept in memory until it can: %v", path, err)
	store, memErr := NewStore("")
	if memErr != nil {
		return nil, err
	}
	store.path, store.memory, store.trouble = path, true, err.Error()
	return store, nil
}

func openFile(path string, now int64) (*Store, error) {
	store, err := NewStore(path)
	if !damagedFile(err) {
		return store, err
	}
	note, err := quarantine(path, err.Error(), now)
	if err != nil {
		return nil, err
	}
	if store, err = NewStore(path); err == nil {
		store.resetNote = note
	}
	return store, err
}

// quarantine moves a damaged database aside. Only the newest such copy is
// kept: older ones just fill the disk.
func quarantine(path, why string, now int64) (string, error) {
	aside := fmt.Sprintf("%s.damaged-%d", path, now)
	if err := os.Rename(path, aside); err != nil {
		return "", fmt.Errorf("%s, and the damaged file could not be moved aside: %w", why, err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Rename(path+suffix, aside+suffix)
	}
	copies, _ := filepath.Glob(path + ".damaged-*")
	for _, old := range copies {
		if !strings.HasPrefix(old, aside) {
			_ = os.Remove(old)
		}
	}
	log.Printf("alert database %s is damaged (%s); moved to %s, starting a new one", path, why, aside)
	return fmt.Sprintf("%s was damaged (%s) and was kept as %s. Earlier alert history, acknowledgements and mutes may be missing.", path, why, aside), nil
}

// Recover gets the store back onto the disk after a failure: it replaces a
// damaged file, tries one that could not be opened again, and writes what is
// only in memory.
func (s *Store) Recover(now int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return
	}
	if s.damage != "" || (s.memory && now-s.lastOpen >= reopenSeconds) {
		s.reopen(now)
	}
	if !s.memory {
		s.saveUnsaved()
	}
}

func (s *Store) reopen(now int64) {
	s.lastOpen = now
	open := s.openStates()
	var events []AlertEvent
	note := ""
	var err error
	if s.memory {
		_, events = s.events(EventFilter{Limit: 500})
	} else {
		_ = s.db.Close()
		note, err = quarantine(s.path, s.damage, now)
	}
	var next *Store
	if err == nil {
		next, err = openFile(s.path, now)
	}
	s.damage = ""
	if err != nil {
		s.trouble = err.Error()
		if s.memory {
			return
		}
		if next, err = NewStore(""); err != nil {
			return
		}
		s.memory = true
	} else {
		s.memory, s.trouble = false, ""
		note += next.resetNote
	}
	if note != "" {
		s.resetNote = note
	}
	_ = s.db.Close()
	s.db = next.db
	for key := range s.ended {
		s.unsaved[key] = AlertState{Rule: key[0], Subject: key[1], State: StateOK}
	}
	for _, st := range open {
		if known, ok := next.getState(st.Rule, st.Subject); ok && known.State == st.State && st.AcknowledgedTS == 0 && !s.ended[[2]string{st.Rule, st.Subject}] {
			st.FirstSeenTS = known.FirstSeenTS
			st.AcknowledgedTS, st.AcknowledgedBy, st.MutedUntil = known.AcknowledgedTS, known.AcknowledgedBy, known.MutedUntil
		}
		s.unsaved[[2]string{st.Rule, st.Subject}] = st
	}
	clear(s.ended)
	for _, ev := range slices.Backward(events) {
		_, _ = s.insertEvent(ev)
	}
}

// saveUnsaved writes the states kept in memory; what fails stays there.
func (s *Store) saveUnsaved() {
	s.trouble = ""
	for key, st := range s.unsaved {
		var err error
		if st.State == StateOK {
			_, err = s.db.Exec("DELETE FROM alert_state WHERE rule = ? AND subject = ?", st.Rule, st.Subject)
		} else {
			var trigger any
			if st.TriggerDelay != nil {
				trigger = *st.TriggerDelay
			}
			_, err = s.db.Exec("INSERT OR REPLACE INTO alert_state ("+stateColumns+") VALUES (?"+strings.Repeat(", ?", 16)+")",
				st.Rule, st.Subject, st.State, st.Severity, st.SinceTS, st.FirstSeenTS, st.LastSeenTS, st.LastNotifiedTS,
				st.NotifyCount, st.Summary, st.Detail, trigger, st.Recipient, st.AcknowledgedTS, st.AcknowledgedBy,
				st.MutedUntil, st.StaleSinceTS)
		}
		if err != nil {
			s.trouble = err.Error()
			if damagedFile(err) {
				s.damage = err.Error()
			}
			return
		}
		delete(s.unsaved, key)
	}
}

// Trouble returns why alerts cannot be saved now ("" when they can) and, once,
// what became of a damaged file.
func (s *Store) Trouble() (reset, trouble string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reset, s.resetNote = s.resetNote, ""
	return reset, s.trouble
}

// NoteEnded tells the store that an alert it does not have is over.
func (s *Store) NoteEnded(rule, subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteEnded([2]string{rule, subject})
}

func (s *Store) noteEnded(key [2]string) {
	if s.memory && len(s.ended) < MaxStateRows {
		s.ended[key] = true
	}
}

func (s *Store) holdUnsaved(key [2]string, st AlertState) {
	if _, held := s.unsaved[key]; held || len(s.unsaved) < MaxStateRows {
		s.unsaved[key] = st
	}
}

// follow makes the change of one statement on the state kept in memory: it is
// there already, or the statement failed.
func (s *Store) follow(err error, rule, subject string, change func(*AlertState)) {
	key := [2]string{rule, subject}
	if _, held := s.unsaved[key]; err == nil && !held {
		return
	}
	if st, ok := s.getState(rule, subject); ok {
		change(&st)
		s.holdUnsaved(key, st)
	}
}

// withUnsaved puts the states kept in memory in place of the file's.
func (s *Store) withUnsaved(rows []AlertState, wanted func(state string) bool) []AlertState {
	if len(s.unsaved) == 0 {
		return rows
	}
	rows = slices.DeleteFunc(rows, func(st AlertState) bool {
		_, held := s.unsaved[[2]string{st.Rule, st.Subject}]
		return held
	})
	for _, st := range s.unsaved {
		if wanted(st.State) {
			rows = append(rows, st)
		}
	}
	slices.SortStableFunc(rows, func(a, b AlertState) int { return int(b.SinceTS - a.SinceTS) })
	return rows
}
