package stages

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/appliedstate"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

// The Authelia container owns /opt/authelia and can replace any file there.
// What root runs (the Compose file, its .env, the mail relay's scripts) is
// therefore kept in a directory of root's own that no container mounts, and
// Compose is always told which file to read.

// autheliaCompose is a docker compose command on the stack's own file.
func (b *Builder) autheliaCompose(args ...string) []string {
	return append([]string{"docker", "compose", "-f", b.S("{{ authelia_docker_compose_file }}")}, args...)
}

// autheliaValidate checks a configuration file in /opt/authelia with the
// Authelia release about to run.
func (b *Builder) autheliaValidate(name string) []string {
	argv := []string{"docker", "run", "--rm"}
	if b.Bool("{{ easy_ha_proxy_offline_restore | default(false) | bool }}") {
		argv = append(argv, "--pull=never")
	}
	return append(argv, "-v", "/opt/authelia:/config", "authelia/authelia:"+b.S("{{ authelia_version | default('4.39.28') }}"),
		"authelia", "config", "validate", "--config", "/config/"+name)
}

var autheliaValidateDelay = 20 * time.Second

// acceptedByAuthelia is asked before a new configuration.yml replaces the one
// in use: a file Authelia refuses would stop it at its next start.
func (b *Builder) acceptedByAuthelia(sys *engine.System, tmp string) error {
	argv := append([]string{"-c", `exec "$@" 2>&1`, "sh"}, b.autheliaValidate(filepath.Base(tmp))...)
	for attempt := 1; ; attempt++ {
		out, code, err := sys.Exec("/bin/sh", argv...)
		if err == nil && code == 0 {
			return nil
		}
		// 125 and above are Docker's own failures, such as a registry that
		// did not answer.
		if err == nil && code < 125 {
			return fmt.Errorf("Authelia refused the new configuration.yml, the one in use was kept. "+
				"Its answer (credential-related lines omitted):\n%s", withoutCredentials(out))
		}
		if attempt == 4 {
			if err == nil {
				err = fmt.Errorf("exit %d: %s", code, withoutCredentials(out))
			}
			return fmt.Errorf("the new Authelia configuration.yml could not be checked, the one in use was kept: %w", err)
		}
		time.Sleep(autheliaValidateDelay)
	}
}

func withoutCredentials(out string) string {
	var kept []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line != "" && !authCredential.MatchString(line) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// autheliaOwedPath exists while files of the Authelia stack are newer than
// what its containers have read. A run that stops between the two would
// otherwise look finished to the next one, which finds the files right.
const autheliaOwedPath = appliedstate.AutheliaNotReloaded

// owedToAuthelia leaves that note before it changes a file.
type owedToAuthelia struct{ engine.Resource }

func (o *owedToAuthelia) Apply(sys *engine.System, c engine.Change) error {
	if err := engine.WriteNote(sys.Path(autheliaOwedPath), []byte("The next update restarts Authelia.\n")); err != nil {
		return fmt.Errorf("remember to restart Authelia: %w", err)
	}
	return o.Resource.Apply(sys, c)
}

func owed(build func(*engine.Run) (engine.Resource, error)) func(*engine.Run) (engine.Resource, error) {
	return func(r *engine.Run) (engine.Resource, error) {
		resource, err := build(r)
		if err != nil {
			return nil, err
		}
		return &owedToAuthelia{resource}, nil
	}
}

func (b *Builder) autheliaLoaded() engine.Step {
	return fact("Note that Authelia has read its files", func(r *engine.Run) bool { return r.Mode == engine.Apply }, func() error {
		if err := os.Remove(b.Sys.Path(autheliaOwedPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// autheliaStackFiles are the files root runs the stack from.
func autheliaStackFiles(b *Builder) []engine.Step {
	dir := b.S("{{ authelia_stack_dir }}")
	trustSrc := filepath.Join(b.RoleDir, "files", "mail_relay.d", "10-trust.sh")
	return []engine.Step{
		{Name: "Create the directory of the Authelia Compose stack", Resource: b.Dir(dir, "root", "root", "0755")},
		{Name: "Render .env file for Authelia docker stack", Register: "authelia_env_t",
			Build: owed(b.Template("authelia.env.j2", "{{ authelia_env_file }}", "root", "root", "0600"))},
		{Name: "Create the mail relay start-up scripts directory", Resource: b.Dir(dir+"/mail_relay.d", "root", "root", "0755")},
		{Name: "Install the mail relay trust settings", Register: "authelia_mail_relay_trust",
			Build: b.CopyFile("mail_relay.d/10-trust.sh", dir+"/mail_relay.d/10-trust.sh", "root", "root", "0644")},
		fact("Remember the mail relay scripts' checksum", nil, func() error {
			raw, err := os.ReadFile(trustSrc)
			if err != nil {
				return err
			}
			sum := sha1.Sum(raw) // the copy module's checksum
			b.Set.SetFact("authelia_mail_relay_scripts_digest", hex.EncodeToString(sum[:]))
			return nil
		}),
		{Name: "Deploy Authelia docker-compose.yml", Register: "authelia_compose_t",
			Build: owed(b.Template("docker-compose.yml.j2", "{{ authelia_docker_compose_file }}", "root", "docker", "0640"))},
	}
}

// autheliaFormerRelay takes away a mail_relay container that still mounts its
// start-up scripts from /opt/authelia. Compose leaves the container alone while
// mail is off, yet the mail page and Docker itself may start it again, and it
// runs those scripts as root beside the mail password. One left running to
// deliver its queue goes on from the new place; the queue is a volume.
const autheliaFormerRelay = `set -euo pipefail
mounts="$(docker inspect --format '{{ '{{' }}range .Mounts{{ '}}' }}{{ '{{' }}.Source{{ '}}' }} {{ '{{' }}end{{ '}}' }}' mail_relay 2>/dev/null)" || exit 0
case " ${mounts} " in *" "{{ (authelia_root_dir ~ '/mail_relay.d') | quote }}" "*) ;; *) exit 0 ;; esac
lock_file=/run/easy-ha-proxy/authelia-mail.lock
install -d -m 0750 "${lock_file%/*}"
umask 077
exec 9>"${lock_file}"
flock --exclusive --wait 30 9
if [ "$(docker inspect --format '{{ '{{' }}.State.Running{{ '}}' }}' mail_relay)" = true ]; then
  docker compose -f {{ authelia_docker_compose_file | quote }} --profile mail-relay up -d --no-deps --force-recreate{% if easy_ha_proxy_offline_restore | default(false) | bool %} --pull never{% endif %} mail_relay
else
  docker rm mail_relay
fi
echo moved
`

// autheliaFormerStack removes the stack's files from /opt/authelia, where
// earlier releases kept them. Not before the containers run from the new
// place: until then they are the only record of what is running.
func autheliaFormerStack(b *Builder) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	moved := func() bool { return !b.Exists(autheliaOwedPath, true) }
	script := b.S(autheliaFormerRelay)
	steps := []engine.Step{{Name: "Take the former start-up scripts from a relay that is switched off",
		// Not only while mail_relay.d is there: Authelia could hide it.
		When: func(r *engine.Run) bool { return r.Mode == engine.Apply && moved() },
		Resource: &engine.Command{Argv: []string{"/bin/bash", "-c", script}, Retries: 2, Delay: 10 * time.Second,
			ChangedWhen: func(out string, _ int) bool { return strings.HasSuffix(trimmed(out), "moved") }}}}
	for _, name := range []string{"docker-compose.yml", ".env", "mail_relay.d"} {
		path := filepath.Join(root, name)
		steps = append(steps, engine.Step{Name: "Remove the former copy of the Authelia stack's files",
			When: func(r *engine.Run) bool {
				return b.Exists(path, true) && (r.Mode == engine.Plan || moved())
			},
			Resource: &engine.Absent{Path: path}})
	}
	return steps
}
