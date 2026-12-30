package fullbackup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// quiescer stops what writes the archived state while a backup or restore
// works, and starts it again afterwards.
type quiescer interface {
	enter() error
	releaseContainers(names ...string)
	resumeUnits()
	exit()
}

// quiesce: units are stopped; containers are paused for a backup and
// stopped for a restore.
type quiesce struct {
	enabled, stopContainers bool
	configurationOnly       bool
	units, containers       []string
	authelia                []string
	// released were unpaused early; exit still waits for their health.
	released []string
}

// newQuiesce is replaced by the tests.
var newQuiesce = func(enabled, stopContainers bool) quiescer {
	return &quiesce{enabled: enabled, stopContainers: stopContainers}
}

var newConfigurationQuiesce = func() quiescer {
	return &quiesce{enabled: true, stopContainers: true, configurationOnly: true}
}

func (q *quiesce) enter() (err error) {
	if !q.enabled {
		return nil
	}
	// A request to stop ends this between two commands, never inside one:
	// what a cut command left stopped would not be known.
	run := func(argv []string, o runOptions) (runResult, error) {
		if err := checkInterrupt(); err != nil {
			return runResult{}, err
		}
		defer finish()()
		return run(argv, o)
	}
	defer func() {
		// A failure half-way must not leave the installation stopped when
		// no backup or restore work has begun.
		if err != nil {
			q.exit()
		}
	}()
	if which("systemctl") {
		units := quiesceUnits
		if q.configurationOnly {
			units = []string{"haproxy-controld.service", "haproxy-certd.service", "snap.certbot.renew.timer", "certbot.timer", "snap.certbot.renew.service", "certbot.service"}
		}
		for _, unit := range units {
			r, err := run([]string{"systemctl", "is-active", "--quiet", unit}, runOptions{})
			if err != nil {
				return err
			}
			if r.Code != 0 {
				continue
			}
			if _, err := run([]string{"systemctl", "stop", unit}, runOptions{check: true}); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					q.units = append(q.units, unit)
				}
				return err
			}
			if !contains(q.units, unit) {
				q.units = append(q.units, unit)
			}
		}
	}
	if which("docker") {
		containers := quiesceContainers
		if q.configurationOnly {
			containers = []string{"haproxy-admin", "authelia"}
		} else {
			_, _ = run([]string{"docker", "exec", "authelia-redis", "redis-cli", "SAVE"}, runOptions{})
		}
		// The Compose service can use a custom container name. Discover it
		// from the active stack instead of assuming config still matches it.
		q.authelia = nil
		if isDir(authStackPath) {
			listed, err := run([]string{"docker", "ps", "--all", "--filter", "label=com.docker.compose.project=authelia",
				"--format", "{{.Names}} {{.Image}}"}, runOptions{capture: true, check: true})
			if err != nil {
				return fmt.Errorf("list Authelia stack containers: %w", err)
			}
			for _, line := range strings.Split(listed.Stdout, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && autheliaImage(fields[1]) && !contains(containers, fields[0]) {
					q.authelia = append(q.authelia, fields[0])
				}
			}
		}
		containers = append(append([]string(nil), containers...), q.authelia...)
		for _, container := range containers {
			result, err := run([]string{"docker", "inspect", "-f", "{{.State.Running}} {{.State.Restarting}} {{.State.Paused}}", container}, runOptions{capture: true})
			if err != nil {
				return err
			}
			state := strings.Fields(result.Stdout)
			if len(state) == 0 || (state[0] != "true" && !(q.stopContainers && len(state) > 1 && state[1] == "true")) {
				continue
			}
			if !q.stopContainers && len(state) > 2 && state[2] == "true" {
				continue
			}
			verb := "pause"
			if q.stopContainers {
				verb = "stop"
			}
			if _, err := run([]string{"docker", verb, container}, runOptions{check: true}); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					q.containers = append(q.containers, container)
				}
				return err
			}
			if !contains(q.containers, container) {
				q.containers = append(q.containers, container)
			}
		}
	}
	return nil
}

// autheliaImage reports whether a docker image reference is the Authelia
// image, whatever registry prefix (a mirror, ghcr.io) and tag or digest it
// carries, so a custom image does not skip the backup quiesce.
func autheliaImage(ref string) bool {
	repo, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	if host, rest, ok := strings.Cut(repo, "/"); ok &&
		(strings.ContainsAny(host, ".:") || host == "localhost") {
		repo = rest
	}
	return repo == "authelia/authelia"
}

// releaseContainers unpauses the named containers before the rest of a
// backup is archived. Sign-in stops answering while Authelia is paused: every
// request to a protected site waits and ends in 503, so it stays paused only
// while its own directory is copied. A restore stops its containers instead
// and keeps them stopped until exit.
func (q *quiesce) releaseContainers(names ...string) {
	if q.stopContainers {
		return
	}
	defer finish()()
	var kept, release []string
	for _, container := range q.containers {
		if contains(names, container) || contains(names, "authelia") && contains(q.authelia, container) {
			release = append(release, container)
		} else {
			kept = append(kept, container)
		}
	}
	q.containers = kept
	for i := len(release) - 1; i >= 0; i-- {
		if _, err := run([]string{"docker", "unpause", release[i]}, runOptions{check: true}); err != nil {
			q.containers = append(q.containers, release[i])
		} else {
			q.released = append(q.released, release[i])
		}
	}
}

// resumeUnits restarts the stopped units before their state is inspected:
// restore reconciliation runs its status check while the quiesce is still
// open, and timers stopped here must be active again by then.
func (q *quiesce) resumeUnits() {
	defer finish()()
	units := q.units
	q.units = nil
	for i := len(units) - 1; i >= 0; i-- {
		_, _ = run([]string{"systemctl", "start", units[i]}, runOptions{})
	}
}

func (q *quiesce) exit() {
	defer finish()()
	containers := q.containers
	q.containers = nil
	verb := "unpause"
	if q.stopContainers {
		verb = "start"
	}
	for i := len(containers) - 1; i >= 0; i-- {
		_, _ = run([]string{"docker", verb, containers[i]}, runOptions{})
	}
	if !q.stopContainers {
		waitForSettledHealth(append(q.released, containers...))
	}
	q.released = nil
	q.resumeUnits()
}

// The wait after an unpause; tests shorten it.
var (
	healthSettleTimeout = 45 * time.Second
	healthSettleStep    = 2 * time.Second
	healthSettleNow     = time.Now
	healthSettleSleep   = time.Sleep
)

// waitForSettledHealth waits, for a bounded time, until each unpaused
// container's health has a verdict again. Docker marks a container
// "unhealthy" when docker pause stops its health monitor and keeps that after
// the unpause until the next probe, up to one interval (30 s) later. Without
// the wait every status check, the OS maintenance guard and the health page
// saw healthy containers as unhealthy right after each backup, and a restore
// started then failed and rolled back. A container that really fails its
// checks has a failing streak and is not waited for.
func waitForSettledHealth(containers []string) {
	deadline := healthSettleNow().Add(healthSettleTimeout)
	pending := containers
	for len(pending) > 0 {
		var settling []string
		for _, name := range pending {
			fields := strings.Fields(commandOutput("docker", "inspect", "-f",
				"{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}} {{.State.Health.FailingStreak}}{{end}}", name))
			if len(fields) == 3 && fields[0] == "running" &&
				(fields[1] == "starting" || (fields[1] == "unhealthy" && fields[2] == "0")) {
				settling = append(settling, name)
			}
		}
		if len(settling) == 0 || !healthSettleNow().Before(deadline) {
			return
		}
		healthSettleSleep(healthSettleStep)
		pending = settling
	}
}
