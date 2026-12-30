# easy-ha-proxy — full guide

[English](guide.md) | [Русский](guide.ru.md) · [Back to README](../README.md)

Start with the [Quick Start guide](quickstart.md).

Alpha qualification of HAProxy 3.4 on Ubuntu 24.04 ARM64 and AMD64 is described
in the [migration plan](haproxy-3.4-migration.md). Existing installations retain
their distribution package; ordinary updates do not switch package providers.

easy-ha-proxy is a production-oriented, single-server stack for HAProxy, Let's
Encrypt, GeoIP ACLs, Authelia, and a web administration UI. It installs and
maintains the host services, container workloads, certificates, access rules,
and encrypted disaster-recovery backups from one assistant.

## What it provides

- HAProxy for HTTP/HTTPS and TCP proxying, health checks, rate limits, bans,
  maintenance pages, and optional GeoIP filtering. One local DB-IP Country Lite
  database supplies both UI country lookups and the IPv4/IPv6 HAProxy ACL;
  country flags are bundled, so neither feature calls a public API at runtime.
- Kernel-NAT UDP forwarding (iptables DNAT) for services HAProxy cannot proxy,
  such as WireGuard, honoring the same ban set and an optional zero-trust
  (authorized-IP) access control.
- Automatic Let's Encrypt issuance and renewal, an internal CA with a
  downloadable public root certificate, and verified external CA chains.
- Authelia authentication with Redis and a file-backed user database, and
  optional per-site client certificates (mTLS) as an independent layer in
  front of it.
- A web UI for sites, TCP proxies, UDP forwarding, certificates, Authelia users
  and policies, runtime bans, health information, and safe HAProxy configuration
  changes.
  The interface supports English and Russian and remembers the selected
  language.
- Optional backend sets: named address lists with a primary or backup role,
  kept once and picked by sites, TCP proxies and UDP forwards.
- A local and SSH-based installer with inspection, check mode, targeted updates,
  repair, domain migration, and legacy-configuration migration. An argument-free
  start asks for English or Russian; English is the default.
- Encrypted full backup and restore for disaster recovery.

The UI and Authelia are intended to be reached through HAProxy. Their internal
ports must not be exposed directly to untrusted networks.

## Architecture

    Clients
       |
       v
    HAProxy on the host (:80/:443 and configured TCP ports)
       |-- HTTP/HTTPS application backends
       |-- configured TCP frontends --> TCP application backends
       |-- authentication request --> Authelia (127.0.0.1:9091) --> Redis
       \-- administration domain --> UI (127.0.0.1:5000)
                                      |
                                      \-- constrained UNIX-socket helpers

    Clients (UDP) --> iptables DNAT (kernel) --> UDP application backends

The host agent (`/usr/local/sbin/easy-ha-proxy-agent`) applies the playbook in
`ansible/`: host packages, systemd units, HAProxy configuration, certificates,
and Docker Compose services. Nothing on the host runs Python. The
unprivileged UI uses the HAProxy runtime socket for runtime operations and
constrained helper APIs under `/run/easy-ha-proxy` for host/configuration
changes.

## Requirements

The managed server must have:

- Debian 12 or newer, or Ubuntu 24.04 or newer;
- systemd;
- an `amd64` or `arm64` CPU;
- root access, or a user with working `sudo`;
- inbound TCP ports 80 and 443, plus every configured TCP proxy port and UDP
  forward port;
- production DNS A/AAAA records resolving the administration and Authelia
  domains to this server;
- outbound access to the configured OS package repositories, GitHub (the
  source and the host agent's release downloads), container registry, Snap,
  Let's Encrypt, and the DB-IP GeoIP data source during installation and
  monthly updates.

For remote installation, the workstation only needs `bash`, `curl`, `ssh`, and
`scp`. The managed server needs no Python: the installer fetches the host
agent built for its source and runs it.

## Quick start

Download the installer to a file so it can be inspected before execution:

```bash
installer="$(mktemp -d)/install.sh"
curl -fsSLo "$installer" \
  https://raw.githubusercontent.com/CLLlAgOB/easy-ha-proxy/main/install.sh
bash "$installer"
```

The first prompt selects English or Russian. Press Enter to keep English. For
non-interactive or explicit commands, set `EASY_HA_PROXY_LANGUAGE=en` or `ru`.
You can also pass `--language ru` after `local` or `remote`.

Inspect the saved script with your preferred editor or pager before the last
command.

The assistant detects whether the machine is clean, partially configured, or
already managed, then offers only the applicable actions. After installation,
the same menu is available as:

```bash
sudo easy-ha-proxy-assistant
```

Detailed installer, migration, backup, and recovery behavior is documented in
[installer guide](installer.md).

### Install or manage the current server

```bash
bash "$installer" local
```

On a clean server, the assistant offers production mode and test mode. On an
existing installation, its primary action checks source, helper daemons,
Docker image digests, and cached OS updates, then offers only the updates it
found. Component-specific operations are kept in an advanced submenu.

### Manage a remote server

Using normal SSH configuration:

```bash
bash "$installer" remote admin@server.example.com
```

Using an SSH password prompt:

```bash
bash "$installer" remote \
  --host 192.0.2.10 --user admin --ask-pass
```

The password is read by OpenSSH from a hidden terminal prompt. There is
deliberately no command-line password option.

Using a private key:

```bash
bash "$installer" remote \
  --host 192.0.2.10 --user admin \
  --port 2222 --identity ~/.ssh/server
```

Using an Ansible INI inventory:

```bash
bash "$installer" remote \
  --inventory ./ansible/inventory.ini --limit proxy01
```

The inventory parser supports `ansible_host`, `ansible_user`, `ansible_port`,
`ansible_ssh_port`, and `ansible_ssh_private_key_file`. It intentionally ignores
`ansible_password`; use `--ask-pass` instead. Resolve the connection without
opening SSH by adding `--dry-run`.

### Test mode without public DNS

Test mode uses the internal CA for the initial control-plane certificate and
skips only public DNS validation and initial Let's Encrypt issuance. Certbot,
its renewal timer, deploy hooks, and notifications remain installed so sites
can be switched to Let's Encrypt later:

```bash
sudo easy-ha-proxy install --test-mode
```

For the first installation, it can also be selected through the downloaded
assistant:

```bash
bash "$installer" local --test-mode
```

Or on a remote test machine:

```bash
bash "$installer" remote \
  --test-mode admin@192.0.2.10
```

Test mode uses `ha.easy-ha-proxy.test` and `aut.easy-ha-proxy.test`, creates a
local CA and SAN certificate, skips public DNS checks, and prints a ready-to-use
hosts-file entry. Copy `/opt/easy-ha-proxy/internal-ca.crt` from the server and
import it only on clients that should trust this CA. Its private key remains
root-only under `/etc/haproxy/certificate-authorities/internal`.

A successful test installation can be promoted without reinstalling. The
promotion backs up the managed configuration, migrates control-plane and site
domains, preserves users, secrets, backends, and TCP proxies, runs check mode,
and applies only after `PROMOTE` confirmation:

```bash
sudo easy-ha-proxy promote-production --new-domain example.com \
  --certificate-source internal --image latest
```

Use `letsencrypt` instead of `internal` when public DNS and ports 80/443 are
ready. Missing DNS records produce a warning and skip initial ACME issuance;
they no longer abort installation.

## Initial configuration

The wizard asks for:

- the initial certificate source: public **Let's Encrypt** or the built-in
  **internal CA**;
- the root, administration, and Authelia domains;
- a Let's Encrypt or administrator email address and timezone;
- optional allowed IP/CIDR ranges and GeoIP countries;
- the first `superadmin` login, display name, email, and password;
- optional email notifications through the managed internal mail relay; one
  upstream SMTP configuration is shared by Authelia and certificate-renewal
  notifications.

The administrator password is stored as an Argon2id hash. Generated Authelia
secrets, the internal proxy secret, and an optional SMTP password are written to
`/etc/easy-ha-proxy/secrets.yml` with mode `0600`.

Authelia and Certbot never connect to the upstream SMTP server directly. They
submit messages to the internal Postfix relay, whose persistent queue absorbs
temporary upstream network failures. The upstream host, credentials, TLS mode,
sender, and notification recipient can later be changed from **Authelia
settings** in the administration UI. Its test action queues a message locally;
receipt in the destination inbox confirms the external path.

When email delivery is disabled, Authelia keeps only its latest local
notification. A `superadmin` can reveal and copy that notification from
**Authelia settings** after verifying the requester through a trusted channel.
The next request overwrites it and an Authelia restart can clear it; the contained
reset link or one-time code is short-lived and must be completed by the user,
not approved by the administrator on the user's behalf.

The installer downloads DB-IP Country Lite to
`/etc/haproxy/geoip/releases/` and atomically activates a matching MMDB and
HAProxy country ACL. A systemd timer checks daily but downloads at most once per
published month. Failed downloads, validation, reloads, or control-plane checks
leave the last working release active. GeoIP is an approximate access signal,
not a substitute for authentication.

The same choice can be supplied explicitly with
`--certificate-source letsencrypt` or `--certificate-source internal`. This
selects only the initial certificate for the administration UI and Authelia.
The internal option skips public DNS validation and initial public issuance,
but Certbot is installed and remains available. If you use a corporate/external CA,
complete the first installation with either initial source, then import its
public root/intermediate bundle on `/haproxy/certs` and upload/select the
matching server certificate in the site editor.

## Day-to-day management

The local GeoIP updater can be run and inspected independently:

```bash
sudo systemctl start easy-ha-proxy-geoip-update.service
sudo journalctl -u easy-ha-proxy-geoip-update.service -n 50 --no-pager
sudo cat /etc/haproxy/geoip/current/state.json
```

The database is used by the UI even when HAProxy GeoIP access filtering is
disabled. No visitor IP address is sent to an external geolocation or flag
service.

UDP forwards are edited on **UDP forwarding**. Saving is synchronous: the page
reports success only after the systemd loader has installed the complete
iptables ruleset; a failed apply restores the previous `udp.yml` and active
rules. A rule accepts either one port or paired inclusive ranges of the same
size, for example `19999-20010` to `9999-10010` (up to 1024 ports per rule).
IPv4 backends must be on another LAN address or in a container; loopback
addresses (`127.0.0.0/8`) are intentionally rejected. Backends see the proxy
address because of MASQUERADE. For a one-host smoke test, place the echo
backend in a temporary container or network namespace so the test exercises
the real routed path. GeoIP filtering is not currently applied to UDP, and
neither is the hard floor of the new ban policy: the kernel forwards these
packets without a per-address rate or connection limit, so a UDP forward
needs its own consideration. Two saves at once are taken one after the
other, and an edit form that is out of date is refused.

A forward may name a **backup backend** -- with its own port or range if it
listens elsewhere -- and how its main backend is checked: ping, or a
connection to a TCP port the service also opens (DNS on 53/tcp, SIP on
5060/tcp). `haproxy-controld` checks both every five seconds. After three
missed checks in a row the forward sends to the backup, provided the backup
answers; it comes back once the main backend has answered for thirty seconds
in a row, so a backend that answers one check in two does not make it flap,
and at once if the backup stops answering while the main one answers. On a
switch the rules are installed again and the conntrack entries of flows to
the backend left behind are removed, so clients already sending move at once
instead of after the UDP timeout. The alert **A UDP forward runs on its
backup backend** is raised once the backup has been in use for five minutes
(the delay is on the Alerts page) and stays open while it is; a shorter case
only goes into the alert history. The list on the page says which backend is
in use. The switch lives in
`/run/easy-ha-proxy/udp-failover.json`: after a reboot every forward starts
on its main backend and is checked again. A backup whose name does not
resolve leaves the forward on its main backend.

When a forward gets another backend or is removed, the conntrack entries of
its listen ports are removed as well, so a client that keeps sending (a
WireGuard keepalive, a SIP phone) moves at once; other forwards are not
touched. A backend given by name must resolve when you save. At boot the
resolver can come up later than the gateway: a forward whose name does not
resolve yet is left out, the others start, and `haproxy-controld` tries the
name again every half minute. While the gateway runs, a DNS outage changes
nothing: the last known address stays in use. The list shows such a forward as not running, and
the alert **A UDP forward has no address for its backend** is raised after two
minutes.

On hosts where Docker uses iptables-nft while UDP NAT uses iptables-legacy,
the loader installs the scoped forwarding permits in both filter backends.
Only the configured UDP DNAT flows and their replies are accepted; Docker's
FORWARD policy and rules for other traffic stay unchanged. DOCKER-USER hooks
keep these permits reachable when Docker prepends its own forwarding jumps.
Deleting a forward removes its permits from both backends. The integration
test `.tests/integration/udp_forward_smoke.py` runs only in a disposable privileged
container and exercises real UDP replies, bans, authorization and removal.

Every full install or update has two independent channels:

- `--source github|local` selects GitHub `main` or the source already
  synchronized to `/opt/easy-ha-proxy/source`;
- `--image latest|alpha` selects the release or test HAProxy Admin image.

The interactive update menu asks for both. To atomically upload uncommitted
controller changes and apply them with the test image in one operation:

```bash
./install.sh remote --inventory ./inventory.ini --limit my_server \
  --sync-source . --apply --image alpha
```

For a normal release update, use `--action update --source github --image
latest`. The selected channels are saved and can be changed by the next
update. The `alpha` image must already exist in the configured container
registry; source synchronization does not build or publish an image.

```bash
sudo easy-ha-proxy status
sudo easy-ha-proxy-assistant inspect
sudo easy-ha-proxy-assistant check-updates
sudo easy-ha-proxy-assistant smart-update
sudo easy-ha-proxy plan
sudo easy-ha-proxy update
sudo easy-ha-proxy update --component changes
sudo easy-ha-proxy update --component daemons
sudo easy-ha-proxy update --component services
sudo easy-ha-proxy update --ui-only
sudo easy-ha-proxy configure
sudo easy-ha-proxy configure --apply
sudo easy-ha-proxy language --language ru --apply
```

From the controller repository, the equivalent remote command is:

```bash
./install.sh remote --language ru --inventory ./inventory.ini \
  --limit my_server --action language
```

For this action the controller first replaces the managed source atomically
with the current local tree and keeps the previous tree as a server-side
backup. This also upgrades older installations whose CLI predates the
`language` command.

- `status` checks current service health; it does not query registries for new
  Docker images.
- `check-updates` compares source, daemons, Docker registry digests, and cached
  OS updates without applying them.
- `smart-update` performs the same checks and offers the updates it found.
- `plan` runs Ansible check mode without applying changes.
- `update` refreshes the managed checkout, dependencies, and complete stack.
- `update --component changes` refreshes the checkout and runs only the
  playbook steps the changed files need, measured against the last complete
  update: a changed daemon redeploys that daemon, a changed HAProxy template
  re-renders the configuration, documentation and tests deploy nothing. A file
  it cannot place -- the playbook, a role's defaults or handlers, the Python
  requirements -- runs the complete stack instead. Container images are not
  touched; update them as their own components. The web interface offers it as
  "Only what changed" and lists the steps before anything runs.
- `update --component daemons` updates only managed helper daemons.
- `update --component services` applies the host-side service layer without
  refreshing container images.
- `update --ui-only` updates the UI and its compatible HAProxy/helper security
  layer while preserving sites, users, and certificates.
- Normal updates replace source/runtime artifacts, not the root-owned managed
  YAML. Missing options use code defaults until explicitly changed.
- `configure` reruns the wizard, backs up the previous configuration, and
  preserves values outside the fields explicitly changed by the wizard.
- `language --language en|ru --apply` saves and applies the assistant language,
  default UI language, and Authelia notification language.

### Software updates from the web interface

A `superadmin` can open **Software updates** in HAProxy Admin. The page runs an
explicit read-only check and separates updates for the managed source/full
stack, host services, helper daemons, Authelia containers, the HAProxy Admin
container itself, and cached operating-system packages. Nothing is installed
merely by opening the page. After a check the recommended set is ticked --
"Only what changed" and the containers, never the OS packages -- and one dialog
lists what will restart before anything runs. While a job runs the page shows a
progress bar with the current step and an estimate of the time left (from how
long each part took before); the log is behind "Show details", and the history
and release channel are folded away. A "What's new" list shows the commit
subjects between the installed and the available revision.

The broker also runs the same read-only check on a schedule -- once a day by
default (`updates_auto_check_hours`), and the **Settings** fold on the page
changes it (off, 6 h, 12 h, a day, 3 days, a week) without Ansible -- and keeps
the `update.available` alert in step: raised when something can be installed,
resolved by the check after it was.

With separate schedules, automatic installation is off until a `superadmin` turns it on in the same
**Settings** fold, per gateway. It installs easy-ha-proxy's own updates --
the host, the panel and the Authelia images, as the project tested them --
once a night inside a window of the gateway's local hours (03:00-05:00 unless
changed), through the same plan, selection, guards and worker as the Install
button. A second box, also off by default, adds the operating-system
packages, installed after easy-ha-proxy's own. HAProxy packages are held on
Debian and Ubuntu, independently of the controlled updater's platform support.
Automatic Docker, containerd and runc updates are limited to patch updates in
the installed major/minor release line and require verified Docker live-restore.
A new runtime release line, an unverified version or missing HAProxy protection
refuses the OS installation and raises an alert; review and install those
updates manually. Docker live-restore reduces downtime for supported patch
updates; it does not guarantee uninterrupted operation for every package.
Other packages may restart services, and package upgrades have no automatic
rollback. Every ordinary APT installation attempt invalidates earlier service
restart checks, including partially failed installations, so the next permitted
restart pass checks the new state.
It never updates HAProxy and never reboots: a reboot the packages ask for is
left to the automatic reboot setting on the OS security page, or to you. A
failure or a refusal (pending HAProxy changes, say) raises `update.failed`,
which closes by itself when a later attempt succeeds. A candidate that changed
between the check and the installation raises nothing: check again. The page shows the last outcome. A check also reports, as information only, when Redis has
released a newer version upstream than the one the project pins -- nothing is
pulled or re-pinned for it -- and an image counts as current only when its
container actually runs the same layers, not merely when the tag was pulled.

**HAProxy on other platforms.** Package protection also applies outside the
qualified Ubuntu 24.04 ARM64/AMD64 platform. Both manual and automatic OS
package installation in the panel exclude HAProxy; neither is a workaround
for its hold. The HAProxy card explains the separate manual procedure.
Use SSH or the server console during maintenance, pause automatic maintenance,
back up the configuration and arrange package recovery. An ordinary package
installation may interrupt connections and has no controlled automatic rollback.

For the distribution package `haproxy`, review `apt-cache policy haproxy` and
`apt-get -s install --only-upgrade haproxy=VERSION`. Replace `VERSION` with the
exact reviewed version from the existing provider; a branch/provider change
requires a separate migration plan. On a host with the default maintenance
lock path, the following operator command temporarily releases only this hold
and restores it on shell exit, including an installation failure:

```bash
sudo flock -n /run/easy-ha-proxy/easy-ha-proxy-backupd.operation.lock /bin/bash -c '
  trap "apt-mark hold haproxy" EXIT
  apt-mark unhold haproxy &&
  apt-get install --no-remove --only-upgrade haproxy=VERSION
'
```

Use the configured lock path if it was customized. Review the interactive APT
proposal before accepting it. For `haproxy-awslc`, follow the installed
vendor's platform-specific procedure and restore holds on it and `libssl-awslc`;
do not substitute the distribution package. Afterwards validate the HAProxy
configuration, check `haproxy.service` and sites, and reload if replaced libraries
still require it. Run a fresh panel check before resuming automatic maintenance.
The panel does not run these commands or release holds automatically.

The **Unified maintenance window** option uses one pair of hours for automatic
project/OS installation, eligible controlled HAProxy patches, service restarts
and any necessary reboot. Enable managed OS security first (notification mode
is sufficient); native Linux management must not run an independent installer.
Select the unified option and enable automatic maintenance on the Software
updates page. The initial suggested window is **01:00–02:00 in the server's
time zone**. A newly saved policy starts with the next full window. Individual
security/restart/reboot schedules are inactive while this mode is selected;
their saved settings resume when it is deselected. Read-only update checks,
backups, certificate renewal and GeoIP timers retain their own schedules.

The cycle installs the project and OS updates, checks and installs security
fixes, rechecks HAProxy after library changes, applies an eligible HAProxy
patch/reload through the controlled path, restarts services and finally
requests a reboot only when Linux or verified deferred services require it.
It does not perform a distribution upgrade or an unsupported HAProxy provider
migration. A cycle's outcome is persistent, so a broker restart does not repeat
an installation that already ran that night.

Every new stage rechecks the window and consent. At 02:00 no new stage starts:
an active package installation and restoration of stopped containers finish,
but a reboot not yet begun waits for the next window. Even the final reboot
executor rechecks the policy, clock, APT locks and need for reboot. A short
window can therefore leave installation/application pending for the next night;
the interface reports this as deferred rather than fully applied.

The additional **Allow Docker and containerd release changes with container
downtime** option authorizes cold runtime upgrades. Packages are downloaded
before downtime, running containers and configuration backups are recorded,
and at least ten minutes must remain before starting a release change. The
host systemd job stops the running containers, upgrades packages, restarts
exactly that set and verifies their running/health states. Containers that
were stopped by the operator are left stopped. All Docker services on this
host, including sign-in and the panel, may be unavailable; closing the browser
does not cancel the host job. Configuration backups are not VM/data snapshots,
and runtime package downgrades are not attempted automatically.

An unsuccessful runtime upgrade still attempts to restore containers and
records a failure. If installation has not started and the original containers
are restored successfully, the next window can retry without manual recovery.
An installation failure or a failed recovery blocks the next automatic cycle for
review. After a power cut or a killed job the update broker starts the recorded
containers by itself, with up to five attempts, and raises an alert if that does
not succeed. After a broker crash, surviving systemd jobs are allowed to
finish, including container restoration. The update API remains unavailable
while the broker waits; new operations cannot overlap the surviving job.
The interrupted broker job retains the child's output for operator review.
To restore the recorded container set without installing or
downgrading packages, after resolving any package-manager problem run:

```bash
sudo easy-ha-proxy-agent os-upgrade-guard --recover-runtime
```

Recovery attempts every recorded container even if another is missing or fails
to start, with up to three start attempts and a health-check wait. If an old ID
has disappeared, an already running replacement with the exact recorded name
can satisfy recovery; a stopped replacement is never started from a stale ID.
Unresolved containers and command errors remain in the maintenance journal,
and further automatic runtime upgrades stay blocked until recovery succeeds.

Every page's footer names the host build and the panel build -- each as its
commit's time and short hash -- and warns when the panel was built from other
web files than the host has.

The host and the web application are installed as one version. The web
application talks to the host's daemons and renders HAProxy's configuration
from the host's template, so one without the other can break the panel. Each
published image is labelled `io.easy-ha-proxy.go-panel-tree` with the sha256 of
`git ls-tree` over its build inputs (`VERSION` and `go/panel`, which holds the
templates and static files in `go/panel/web`); Git objects are the same on every machine, so a gateway
computes the same value from the source it would install. When that source
has other web files than the running image, the host update is offered only
together with the web application ("Installed together with"), and only once
the matching image is published -- until then it waits, and says so. An image
built from source the gateway cannot install is not offered; one rebuilt from
the same files, and a host update that leaves the web files alone, go by
themselves. The broker enforces the pairs as well as the page. Images without
the label (published before it) are simply paired with any source update
available at the same time.
 The scheduled check never holds the
maintenance lock, so it cannot make a nightly backup fail as busy, and a
scheduled check that fails (no network, say) is not reported as a failed update.

Applying selected components creates a durable job in
`easy-ha-proxy-updated.service`. The root broker accepts only fixed component
IDs; the browser cannot supply commands, Ansible tags, paths, repository URLs,
or image references. Progress survives recreation of the web container and the
page reconnects automatically after a self-update. Source/host updates are
blocked while HAProxy configuration changes are pending, and update jobs share
a maintenance lock with full backup/restore. OS packages run last; a required
reboot is reported but never started automatically from the browser.

Docker live restore is enabled by default (`docker_live_restore_enabled: true`).
The Docker role merges it into the existing `daemon.json`, validates the result,
and reloads Docker without restarting containers. The OS upgrade role applies
the same setting **before** APT can update Docker. A failed apply restores the
previous configuration and stops the upgrade. Existing Docker settings and file
permissions are preserved. Set `docker_live_restore_enabled: false` in the
gateway's `vars.yml` to disable it. Active Swarm nodes must use that setting;
a command-line live-restore option is verified rather than duplicated in JSON.

Live restore reduces downtime during short daemon restarts and supported patch
upgrades. Host reboots, container recreation, major Docker upgrades and changes
to daemon network/storage settings still require planning for interruption.
The update page warns that OS updates can interrupt sites and sign-in even
when live restore is enabled. See the
[Docker live-restore documentation](https://docs.docker.com/engine/daemon/live-restore/).

An installation that predates this page needs one normal full controller/CLI
update first so the host broker and its socket are installed. A locally
synchronized source tree cannot be copied from a workstation by the web page;
run `./install.sh remote --sync-source . --apply ...` for that workflow.

Certificate sources are selected per site in the web UI:

- **Let's Encrypt** issues and renews the public certificate automatically.
- **External certificate authority** requires importing the public root and
  intermediate CA bundle on `/haproxy/certs`, then uploading a matching server
  certificate, private key, and chain from the site editor.
- **Internal certificate authority** creates a root CA once and issues a
  private certificate by button. Download its public root from
  `/haproxy/certs` and install it only in the client trust stores you control.

#### DNS-01 and wildcard certificates

A Let's Encrypt site answers the ACME challenge over HTTP-01 on port 80 by
default. Where that port is unreachable -- and always for a wildcard -- the
site can validate over **DNS-01** instead.

Save the provider credentials once on `/haproxy/certs/dns-providers` as a named
profile. Cloudflare, DigitalOcean, Route 53, and RFC 2136 are supported.
Credentials are written root-only under `/etc/easy-ha-proxy/dns-providers` and
are never sent back to the browser: to change one, enter it again. Each
provider needs its Certbot plugin, which is a snap here because Certbot itself
is; list the ones you use in `dns_plugins_enabled` and the installer adds them.

Then, in the site editor, switch **Validation** to DNS-01 and pick the profile.
Two name lists apply:

- **Alt names (SAN)** are routing names. HAProxy matches them literally, so a
  wildcard is refused here -- it would build a configuration that validates and
  then routes nothing.
- **Extra certificate names** only widen the certificate. `*.example.com`
  belongs here, and afterwards new subdomains can be added to alt names without
  reissuing anything.

Certbot records the chosen plugin and credentials path in its own renewal
configuration, so renewals continue unattended. The install-time Ansible path
only knows HTTP-01; it leaves DNS-01 sites to the gateway, which issues them
when you press the button or apply the configuration.

For installations created before 2026-07-04, perform one complete
`sudo easy-ha-proxy update` before using targeted updates.

### Alerts

Every part of the gateway reports what it sees; one daemon decides what is
worth telling you about. Before it existed, a full metrics disk or the security
engine starting to ban people was something you found by reading the journal.

A condition is either a **level** or an **event**, and the difference is what
makes the rest work. A backend being down is a level: it stays true, it can
recover, and waiting five minutes before shouting is right. A failed backup is
an event: it already happened, there is no "still failing" to observe and no
recovery to wait for.

What the engine holds back is the point:

- nothing is sent until a level has held for its delay;
- a firing condition stays quiet until its repeat window;
- a burst is capped at eight messages in five minutes, so one bad minute cannot
  become forty messages -- the held-back ones stay in the history. Only messages
  that are sent count, and less severe ones never use up the room of more
  severe ones: notices about banned addresses cannot hold back a critical alert;
- recovery is announced, and is never held back by the cap;
- a condition that gets worse than the messages already said does not wait: it
  says so at once, but only once however often it comes and goes. A reminder
  that says it is less severe by now starts that over.

A level still inside its delay is listed as **waiting** on the Alerts page
only: most of them pass by themselves, so the monitoring page and the header
show what is confirmed.

A level nobody reports any more is treated as resolved. A producer that dies
must not leave an alert pinned open.

Delay and recipient can also belong to the object rather than the rule: a site
keeps its own `alert_after` and `alert_email` from its settings.

Every rule on the page has something that raises it. Among them: Authelia
not answering (from HAProxy's view of its backend), a site whose server
errors or average response time cross a threshold for five minutes
(`metricsd_alert_error_ratio_percent`, default 10;
`metricsd_alert_slow_response_ms`, default 3000; a minute with fewer than
`metricsd_alert_min_requests`, default 20, says nothing either way), and a
wave of adaptive bans -- 15 addresses within five minutes, at most once an
hour.

Email uses the same notification settings as certificate notices. The optional
**webhook** posts one JSON object per notification over HTTPS only. The host is
resolved once and the connection is made to exactly that address, so a name
that answers differently on the second lookup cannot redirect the request into
your network; loopback and link-local are refused, private addresses only with
an explicit switch, and redirects are never followed. The URL and the secret
header are stored root-only and are never sent back to the browser.

Reporting is best effort by contract. A stopped alert daemon costs a
notification -- never a metrics sample, a ban, or a reload.

A damaged alert database is moved aside as `alerts.db.damaged-<time>` (the
newest copy is kept) and a new one is started. While the disk takes no writes,
the alerts go on from memory: each message is still sent once, and the state is
saved when the disk works again. **The alert history could not be kept** tells
of both.

### Off-host backup copies

An encrypted archive sitting on the server it would be used to rebuild is not
a backup of that server. A **destination** on `/system/backups` pushes the
finished archive somewhere else over SFTP. Only the already-encrypted file
moves: the passphrase stays on the gateway and nothing is unpacked on the way.

Two rules make this safe rather than merely convenient.

The far end must be the one you pinned. The host key is saved with the
destination and strict checking stays on -- copying to whoever answers on that
address is a way to hand someone an archive to attack at their leisure. Saving
a destination without a host key is refused, not defaulted. Take it from
`ssh-keyscan` and check it against what the far end reports.

Nothing older is deleted until the new copy is proven. Verification asks the
far end to hash the file, and falls back to reading it back and hashing it
here when there is no shell there. If neither works, the copy is reported as
unverified and the retention policy does not run at all. The archive is also
uploaded under a `.part` name and renamed, so an interrupted transfer cannot
look like a finished backup to whatever prunes next.

At least one daily, weekly or monthly copy has to be kept, and the copy just
uploaded is never removed. Several gateways can share a folder: each name
carries a mark of its gateway, and a gateway counts and removes only its own
copies. This holds once every gateway that uses the folder runs release 1.3.5
or newer and has sent a copy: until then give each its own folder. Copies
without the mark, from older releases, then stay in a shared folder, and so do
the copies of a gateway that was moved to another machine, because the mark
follows the machine. Remove them by hand once they are no longer needed.

A **schedule** can make and send a backup unattended. That needs a passphrase
stored on this host, which is a real weakening and is treated as one: the
schedule refuses to arm without it rather than quietly producing a weaker
archive, and it protects the archive wherever it is sent rather than against
someone who already owns the gateway. The timer only asks the daemon to run,
so a scheduled backup takes the same maintenance lock as everything else and
cannot race a restore or an update.

**S3-compatible storage** works the same way, with a better proof. The
upload carries the archive's SHA-256 inside its SigV4 signature, so the
storage service refuses a body that does not hash to it -- a successful upload
is already evidence the far end holds exactly these bytes, with no second
transfer. Signing is done against the standard library rather than by adding
an SDK to the gateway, and it is verified against a real S3 implementation
rather than only against itself. A plain `http://` endpoint needs an explicit
opt-in.

### Access-page instructions and downloads

**Routing → Service sites** is a separate mode for local sign-in and support
pages, not a feature added to every proxied site. Create one or several pages
using their DNS names. New service sites have no upstream, always require
Authelia, terminate HTTPS, and authorize the visitor IP for zero-trust services.
Existing Authelia MFA/access rules are preserved; a missing login rule is added
using the existing gate mechanism. Creating a gate or changing its DNS name
may restart Authelia immediately, before the HAProxy configuration is applied.

When a site or a service site gets a new name, its Authelia access rules go
along: the same level, groups, users, networks and paths. Rules for the new name
are added at once, and the ones the running site goes by stay as they are until
the configuration is applied. If another running site still uses the new name,
its rule waits for the apply as well. After an apply the panel removes the rule
of the name that is gone; rules it does not own stay on the access rules page.
**Discard changes** removes what was added. Turning Authelia off for a site works
the same way. A change of the sign-in level or the groups alone takes effect at
once and is not undone by a discard. When the rules cannot be copied, for example
because the site's names have different ones, the new name gets a deny rule and
the save says so. Rules for a new name that are edited on the access rules page
before the apply stay as edited, and a discard leaves them there.

Their compact editor offers DNS name, publication pause, language, optional
plain-text instructions, and up to ten files with separate titles/descriptions.
Certificate status links to the existing certificate management page. Backend,
balancing, TCP mode and per-site protection controls belong to proxy sites.
Existing gate links open the compact editor; legacy proxy overrides are retained
when saving its DNS/publication fields. A gate made before the split that
proxies to a single backend of its own also shows that backend's address and
port there, so it can still be changed; a service site without a backend cannot
be given one. Limits are 128 MiB per file and 512 MiB
per site.

Choose **Access-page language** to show every built-in message in Russian or
English, or follow the visitor's browser language. This includes the sign-in
confirmation and download buttons. Instructions, attachment titles, and
descriptions remain exactly as entered. Language changes need no proxy reload
once the customized page is active; instructions and attachments are optional.

Downloads require a verified Authelia user and belong to that gate's host and
aliases. An IP allow list alone grants no download access. File bodies stream
to/from disk, are served as attachments, and are never executed. They persist in
the panel's data volume and are included in a full backup. Configuration-only
restore does not include this data volume.
Two concurrent downloads per web worker leave administration threads available;
extra downloads receive HTTP 429 with a ten-second retry hint.

The first deployment needs both the updated panel image and HAProxy configuration.
New service sites set the `access_portal_enabled` routing flag at creation;
saving the content of an older static gate also opts it in. Apply this through
the usual guarded HAProxy configuration page. Only `/` and `/downloads/` use
the managed page; other paths keep their existing routing.
The proxy checks the panel's access-page capability; an older or unavailable
panel leaves the original static landing page available. Later text and file
changes need no HAProxy reload. Leave the instructions and attachment list empty
to keep only the sign-in confirmation.

### Request identifier

Every request gets one identifier, minted at the edge. It is written to the
access log, forwarded upstream as `X-Request-ID`, and returned to the client
in the same header -- so a user can quote one string from a failed page and it
can be found in the log and in the application behind it.

A client-supplied `X-Request-ID` is discarded, not echoed. Trusting it would
let anyone make two unrelated requests share an identifier, and a log search
that returns two different requests is worse than one that returns none.

The identifier is placed before the request line in the log format on purpose:
the adaptive protection engine anchors its parser on the request line at the
end, so this stays out of its way. Set `request_id_enabled: false` to turn the
whole thing off.

The User-Agent header is logged the same way, as a `ua=` field before the
request line, reduced to one word and cut to 128 characters. Attack tools that
name themselves there (sqlmap, nikto, nuclei and the like) are banned on one
request; internet-wide survey scanners only count towards a ban. It makes the
log roughly a fifth to a half larger; `log_user_agent: false` leaves it out.

### Log Explorer

Live activity, the request log and the authorized-IP list show verified Authelia usernames (the admin panel also supports Basic Auth). Identity belongs to an individual request. A current IP grant is shown separately from users observed at that address in the past 24 hours: NAT can contain several accounts, and an IP grant does not prove a current browser session. Old records and names not yet observed stay unknown. Apply the HAProxy template and update guardd and the panel together; names appear on new verified requests.

Off by default, with **Start recording** on the page itself -- no
configuration apply and no restart. The choice is kept in the engine's own
state, so it outlives both a restart and Ansible re-rendering its
configuration file, and `guardd_request_log_enabled` remains the shipped
default it starts from. When it is on, the security engine writes every request it
already reads into a separate bounded store, and the **Request log** page
searches it by time, status, client address, host, backend, path prefix and
request identifier -- so a user quoting one `X-Request-ID` is enough to find
what happened.

It is a window, not a log pipeline, and the numbers say why: a day of traffic
on a small production gateway is about 310,000 records. The size cap is
therefore what actually holds the store down, not the retention window, and
the oldest rows are dropped to stay inside it. Below that sits the same rule
the metrics collector follows -- writing stops before the filesystem
free-space reserve is touched, because diagnostics must never be the reason
the gateway runs out of disk.

What is never stored: the query string, which the engine drops before anything
reaches the store, and any header, cookie or body, which the access log does
not contain in the first place. There is no list of sensitive parameters to
keep up to date because there are no parameters. The security engine does
match the query against its injection rules, but that happens in memory on the
way past; what it records is the name of the rule, never the value that
matched it.

The store rides on the same read of the same file the security engine already
does, so it costs no extra I/O -- but it is independent of it: requests from
allow-listed addresses are excluded from scoring and still recorded here, and
the explorer keeps working with adaptive protection switched off.

With recording off, the page searches what the engine keeps in memory instead:
the latest requests, the same ones the live page reads. By default that is
100,000 requests or one hour, whichever comes first -- on real traffic the
hour decides, at about 500 bytes a request. **Latest requests in memory** on
the same page turns that into a memory budget: a slider in MB that says
roughly how many hours it holds at the current traffic (measured over the last
hour), applied only on **Apply**. With a budget the age limit becomes a day.
The engine refuses more than 128 MB, and less when its service memory limit or
the machine's free memory would not leave room; a smaller budget drops the
oldest requests at once, and the page says how many hours would remain before
anything is applied; the engine reuses the memory freed that way, but the
operating system gets it back only when the engine restarts. Measured on a
4-core ARM board at 96 MB: about 200,000 requests held, the process about as
large as the estimate, a search under half a second and the overview about
two (it stops at three seconds and says how far back it got). The choice is
kept in the engine's own state and outlives
restarts and updates. After a restart the memory is filled again from the
access log: the last 16 MB at once, the rest in the background a piece at a
time -- each followed by a pause as long as it took -- up to the budget or a
day, from the current file only (not one already rotated). If two administrators
change it at the same time, the second is refused and shown the setting in
force.

### Prometheus export

Off by default, because Prometheus is not a required service here. When it is
switched on, `/metrics` on the administration domain serves what the gateway
already knows: backend health, monitoring storage state, adaptive protection
counts, alert state, certificate days remaining, and whether the last backup
and update succeeded.

A scraper cannot complete an Authelia login, so this is the only path besides
the local readiness probe that HAProxy lets past it -- and it is let past only
for an address in `metrics_scrape_sources`, which defaults to this host alone.
That is one gate. The endpoint itself demands a bearer token, which is the
other, and enabling the export without setting one stops the installation
rather than quietly publishing the metrics. The request is marked with a
least-privilege identity that the application accepts for that single GET and
refuses everywhere else.

No visitor address appears anywhere in the output. Adaptive protection is
exported as counts -- the addresses it tracks, the bans it holds, the events
recorded since it started -- and every label is bounded and stripped of anything
that could end a line.

`easy_ha_proxy_job_last_failed{job="backup"}` is 1 when the backup that finished
last failed or was cut short, or when its copy did not reach every destination.
`{job="update"}` says the same of the last installation; checks for updates do
not count. `easy_ha_proxy_job_last_success_timestamp_seconds` is when each last
succeeded; for a backup that is the archive on this gateway, copied elsewhere or
not. OS security updates are installed by jobs of their own and are not counted
here: their failures raise an alert. A kind of job that has never run is left out.

A daemon that is not answering costs its own metrics and nothing else;
`easy_ha_proxy_source_up` says which one it was.

### Configuration history

Applying a configuration change is already guarded: the gateway snapshots the
running configuration, applies the candidate, verifies that the control plane
still answers, and restores the previous one automatically if anything fails --
with a confirmation window, after which an unconfirmed change rolls itself
back. **Configuration history** adds the part that was missing: every confirmed
version is kept, so a change from last week can still be inspected.

What is compared is the managed model -- sites, TCP proxies and variables --
not the generated HAProxy file. A moved backend reads as

```text
site  shop      modified
        backend_ip: 192.168.1.10 → 192.168.1.11
site  docs      added
```

rather than as a thousand-line diff of generated output. Reordering entries in
a file is not reported as a change, because the order carries no meaning and
would bury the edit that does.

Versions live in `/var/lib/easy-ha-proxy/config-history/`, each holding the
three managed YAML files plus metadata: when, which transaction, the parent
version and a content hash. The last 50 are kept. Recording is best-effort --
a change that already succeeded is never undone because its history could not
be written -- and confirming a change that altered nothing adds no duplicate.

Restoring a version puts its files back and applies them through the ordinary
guarded path -- nothing about the restore is special. The configuration is
rendered and validated, the guard that stops you removing your own
administrative access runs against your current address, and the change still
has to be confirmed before its deadline or it rolls itself back. If any of that
refuses, the managed files are returned to exactly what they were, so a
rejected restore leaves nothing behind.

A change that was rolled back is not lost. The files that held it are kept as a
version marked **rolled back, not in effect**; the last five are kept, apart
from the 50 above. Sign-in levels are not part of a version: check them for the
sites it changes. **Only load into the editors** puts a version's files back without
applying them, so the change can be corrected first.

Nothing writes or deletes history itself: a version exists because a change was
confirmed.

### Trash

Deleting something used to be final. Now what a deletion removes is kept on
**Configuration → Trash**, from where it can be put back or deleted for good.
By default items stay until the trash is emptied; under **Keeping** on the same
page a term can be set instead (for example 30 days), after which items are
deleted for good automatically -- checked hourly, and an item past its term
can no longer be restored. Items already older than a new term go as soon as it
is saved.

- HTTP and service sites, TCP proxies and UDP forwards -- kept by the panel in
  `/var/lib/haproxy-admin/trash/`, one file per deleted entry. A service site
  takes its access page and attachments along and gets them back on restore;
  deleting the site for good deletes them too.
- HAProxy certificates, Let's Encrypt certificates (the whole lineage: live
  links, every archived copy and the renewal settings), standby certificates,
  external and internal certificate authorities, DNS profiles and certificate
  delivery targets -- kept by the certificate daemon on the host in
  `/var/lib/easy-ha-proxy/cert-trash/`, root-only, with owners and modes
  recorded so files go back exactly as they were.

The copy is taken before the deletion; if it cannot be taken, nothing is
deleted. It is dropped again only when a failed deletion removed nothing, so the
trash never holds something still in service, and a deletion that stopped
part-way (certbot, for one, removes the renewal settings first) keeps its copy,
and restoring it puts the whole copy back over exactly what was left behind.
Emptying the trash in the middle of a deletion cannot take the copy: it is
listed only once the deletion has gone through. A restored file never replaces
one created meanwhile.
Files are restored under a temporary name and renamed into place only when
whole. Restoring goes through the same
checks as creating: a site, proxy or forward whose name, domain or port has
been taken meanwhile stays in the trash, and so does a file whose place is
occupied. An entry that uses a backend set comes back with the addresses the set
has now, or, if the set is gone, with its own old addresses. A site whose client
authority is no longer trusted comes back paused. A restored site or TCP proxy
is saved but not yet in HAProxy -- apply the configuration afterwards; a restored UDP forward is applied at once, as
adding one is. A restored HAProxy certificate file is picked up at the next
apply or reload, just as its deletion was.

The page lists names and dates only; keys and credentials never leave the
daemon. Restoring, deleting for good and changing the term are superadmin-only
and recorded in the change log.

### Change log

**Change log** answers who changed what, when, from what to what, and whether
it worked. A record is written when the action is taken and is never edited
afterwards; the interface offers no way to write or delete one, because the API
has none.

Refused attempts are recorded too. An operator without the superadmin role who
tries to drain a server produces a `denied` record with their name on it --
that is precisely what the log exists for.

Secrets never reach the file. Values under key names that look sensitive --
password, token, secret, passphrase, private key, session, credential -- are
replaced before anything is stored, recursively, so a secret nested inside a
site definition is caught too. A changed password is recorded as
`password: changed`: the comparison is made on the real values so the change is
noticed, but only the fact is kept.

The log is stored at `/var/lib/easy-ha-proxy/audit/audit.db`, is included in
the encrypted disaster-recovery archive, and is kept for a year with a hard row
cap so it cannot grow without limit. If the log itself cannot be written the
operation still proceeds -- auditing must not become a way to break the
gateway -- and the change-log page says that new changes are not being
recorded, naming the file, its owner and its mode. Every configuration apply
gives the log directory and its database, WAL and SHM files back to the panel,
without changing unrelated files in a shared directory: a restore can leave the database owned by
root, and SQLite then opens it read-only without a word. Once the owner is put
right, the next entry is written without restarting the panel.

Every administrative change made through the interface is recorded: sites, TCP
proxies and UDP forwards; certificates, certificate authorities and DNS
provider profiles; Authelia users, settings and unbans; manual bans and
allow-list entries; GeoIP selection and schedule; the configuration apply,
confirm, rollback, revert and restore path; the vars editors; service
start/stop/restart; backup, restore and software-update jobs; and runtime
backend operations.

What is still outside the trail: actions the privileged helpers take on their
own timers rather than on an operator's request -- automatic certificate
renewal, the GeoIP update timer, and adaptive bans applied by the security
engine. Those have their own logs and, for bans, their own page.

### DNS-01 and wildcard certificates

A wildcard certificate cannot be validated over HTTP, and HTTP-01 is useless
when port 80 is unreachable. **DNS providers** holds the credentials that let
Certbot answer the DNS-01 challenge instead.

Certbot is installed from snap on this platform, so its DNS plugins are snaps
too and must be at the same version. List the providers you need in
`dns_plugins_enabled` (`cloudflare`, `digitalocean`, `route53`, `rfc2136`) and
apply; nothing is installed for a provider you have not asked for. The page
shows, per provider, whether Certbot can actually see its plugin, so a missing
one is visible before an issuance fails rather than after.

Credentials live in `/etc/easy-ha-proxy/dns-providers/`, directory `0700` and
files `0600`, written by the root certificate daemon. They are never returned
to the browser: the form always starts empty, and saving replaces what is
stored. A value containing a line break is refused, because the file is read by
Certbot as root and one value must not be able to introduce another directive.

Route53 profiles use the standard AWS shared-credentials format with a
`[default]` section. The selected profile is supplied to Certbot through its
environment, without putting keys in command-line arguments. Each issued
Route53 lineage keeps a private profile binding under
`/etc/letsencrypt/easy-ha-proxy-dns/`. The managed override for
`snap.certbot.renew.service` renews lineages separately so different AWS
accounts can be used on the same host; Certbot still decides which
certificates are due and runs their hooks. A profile used by a Route53
lineage cannot be deleted or changed to another provider until that lineage
has been reissued with a different profile or validation method.

Existing Route53 lineages without a binding keep the normal AWS credential
chain. Reissue them through the panel with the desired profile to record the
binding. A direct manual Certbot command also uses its normal credential
chain; to select a stored profile explicitly, set
`AWS_SHARED_CREDENTIALS_FILE=/etc/easy-ha-proxy/dns-providers/<profile>.ini`
and `AWS_PROFILE=default` in that command's environment. Older sectionless
Route53 files are converted on their first use through the panel or managed
renewal.

Only the profile name travels from the browser. The plugin name, the
credentials path and every Certbot argument come from a fixed table, and a
profile whose plugin is not installed is refused with the snap to install. A
wildcard name without a DNS profile is refused before Certbot runs, so it
cannot waste a rate-limited attempt discovering that HTTP-01 will not do.

### Restricting a site to named addresses

A site can be made private to a short list of addresses or networks, under
**Open only to these addresses** in the site editor. Anything else gets 403
before the request reaches a backend.

Naming the addresses is the whole access policy for such a site, so the gates
that exist to sort strangers out stop applying to it: the country filter,
Authelia, zero-trust, and the adaptive error and rate limits. Their rules are
not weakened for it -- they are not generated for it at all, so the configuration
says plainly that this site has one way in. A client certificate, if the site
also asks for one, still applies: that is a second lock you set deliberately,
not an ambient filter.

One thing this cannot undo. A ban is enforced per connection, before any host
name is known, so an address banned for what it did on another site is refused
here too. Put it in the global whitelist if that matters.

Turning Authelia off for the site also means the backend stops receiving the
`Remote-User` headers -- worth checking if it relies on them.

### Importing a certificate or an authority

There is one field for all of it, under **Certificates**. Give it a PEM, a DER
file, or a PKCS#12 bundle (`.p12`/`.pfx`, with its password) and it reads the
file to find out what is inside rather than trusting the extension.

Sorting is by the certificate's own Basic Constraints: `CA:TRUE` is an
authority and goes to the trust store, anything else is an end-entity
certificate and, if its private key came along, becomes a server certificate.
So a bundle holding a root, an intermediate, the server certificate and its key
-- which is what a certificate authority typically hands over -- can be
uploaded as it arrived.

Examining a file installs nothing. It reports what it found and what it would
do; only then does Install act. That is also why the same file is uploaded
twice: the gateway never holds an unexamined upload between two requests.

What HAProxy is given is the leaf and the intermediates, in order. The root is
deliberately left out: a client that does not already trust it will not start
trusting it because the server attached a copy.

When the same upload also carried the authority, the chain is verified against
it before anything is installed. An authority already stored under that name is
never silently overwritten -- identical content is accepted, different content
has to be confirmed.

With the domain field empty, the name comes from the certificate. If that would
replace a certificate that covers names the new one lacks -- `*.example.org` and
`example.org` share a file, and the wildcard does not cover the bare domain --
nothing is installed until you enter the domain.

**Certificate backup / restore** on the same page makes a ZIP of the deployed
certificates, the Let's Encrypt data, the certificate authorities and the list
of refused client certificates. A restore only adds to that list. The ZIP does
not contain standby certificates and holds, DNS profiles, delivery targets or
the choice of authorities trusted for client certificates; use the encrypted
full backup to carry those over. After a restore the page names the Let's
Encrypt certificates that will not be able to renew: delete each of them first,
then issue it again. A long list is cut short on the page and complete in the
log of the web interface.

### Client certificates (mTLS)

A site can require a client certificate before anything else runs. This is a
separate layer from Authelia, not a replacement for it: the certificate is
checked first, and a site may use either, both, or neither.

Importing a certificate authority does not make it a client authority. Tick it
under **Client certificate authentication** on the Certificates page, then
choose it on the site. The authority that signs this gateway's own server
certificates has no business deciding who may connect to it, so that decision
is always explicit.

Three modes per site:

- **Disabled** — nothing changes.
- **Optional** — a certificate that fails to verify is refused, a visitor
  without one is served. Useful while the certificates are still being handed
  out.
- **Required** — no certificate, no access.

One bind serves every site on port 443, so all of them share one CA bundle.
That is why a site names its authority: a certificate that is valid for the
gateway is still refused by a site that trusts a different authority. Sites are
told apart by the issuer's Common Name, and two authorities that share one are
refused at the moment you try to trust both — the point where it can still be
explained.

Enabling mTLS anywhere makes the handshake ask every connection for a
certificate. Only the trusted authorities' names are advertised, so a browser
holding nothing issued by them prompts for nothing. A certificate this gateway
does not know does not break the connection either: the TLS error is recorded
rather than fatal, and the decision is made per site — otherwise one site's
setting could cut off visitors to every other site on the same address.

**Refused client certificates** takes SHA-256 fingerprints, one per line, and
refuses exactly those without discarding the authority that signed them. Saving
reloads HAProxy, because that is when the list takes effect.

A verified certificate reaches the backend as `X-Client-Cert-Subject`,
`-Issuer`, `-Serial` and `-Fingerprint`. Like the Authelia headers, they are
stripped from every incoming request first, so a client cannot claim an
identity by sending one.

The administration domain is deliberately not offered here. The safety net for
a configuration change is a probe from the machine itself, which client
certificates would have to be exempt from — so the one check that guards an
apply could not see the setting most likely to lock you out.

### Backend sets

When the same servers stand behind many sites, TCP proxies or UDP forwards,
keep them once under **HAProxy → Backend sets** and pick the set instead of
typing the addresses again. Sets are optional: manual addresses stay the
default everywhere, and an entry can switch between a set and manual
addresses at any time.

A set has a name (up to 48 letters, digits, spaces, dots, dashes or
underscores, Cyrillic included) and up to 16 addresses. For each address:

| Field | Meaning |
|---|---|
| Address | IPv4/IPv6 address or host name, without a port |
| Role | `primary` takes traffic; `backup` takes it only when every primary is down. At least one primary is required |
| Weight | optional, 1–256; relative share of traffic, used by sites only |
| Note | optional, up to 64 characters, shown only in the panel |

The port is not part of the set: the same servers often listen on different
ports for different services, so each site or TCP proxy that uses a set gives
its own port next to it. Up to 50 sets can be kept.

How an entry uses a set:

- **Site** — every address becomes a server (`srv1`, `srv2`, … for primaries,
  `backup1`, … for backups) on the entry's port, with the weights.
- **TCP proxy** — the same, without weights.
- **UDP forward** — a forward has one main backend and at most one backup, so it
  takes the set's first primary and first backup; the port stays the forward's
  own.

The set is a reference, not a copy. It is stored in `vars.yml` under
`backend_presets`, and the entry keeps its name in `servers_preset` (and the
port in `servers_preset_port`). When the entry is saved the set is expanded
into ordinary servers, so HAProxy, the UDP rules and the daemons read exactly
what they read before. Saving a set expands it again in every entry that
names it: sites and TCP proxies take effect after the next validate and apply
of the HAProxy configuration, UDP forwards are applied at once. A set renamed
in the editor stays attached to its entries.

A set in use cannot be deleted; the panel lists the entries that name it,
switch them to another set or to manual addresses first. Health checks,
balancing algorithm and the other backend settings stay per entry.

### Backend maintenance

**Backends** lists every proxied backend and its servers with the current
state, weight and session count, and offers three operations per server:
Ready, Drain and Maintenance, plus a runtime weight. Drain stops new traffic
while existing work finishes; Maintenance takes the server out immediately.

The state survives. HAProxy keeps administrative server state only in the
running process, so before this existed a server put into maintenance quietly
returned to service the next time any unrelated site was saved -- saving
reloads HAProxy. The gateway now writes `show servers state` to
`/var/lib/haproxy/server-state` before every reload it performs, and on a
timer for anything it does not perform itself, and HAProxy reads it back at
startup.

The consequence is worth knowing: maintenance is now sticky **across a reboot
too**. A server left in maintenance stays there until someone puts it back.
Set `haproxy_server_state_enabled: false` to return to the old behaviour, where
every reload resets each server to the generated configuration.

The browser never sends runtime API command text. It names an operation and a
server, and the application re-validates both against what HAProxy currently
reports before assembling the command. Backends that keep the gateway
reachable -- the administration interface, Authelia, the ACME challenge and
maintenance responders, and the stick tables -- are not offered at all, because
draining the one serving the page you are clicking in would lock you out.
Changing a state requires the superadmin role.

### Adaptive protection

`easy-ha-proxy-guardd.service` watches for behaviour the existing rate limits
cannot see. HAProxy's stick tables measure intensity over short windows, so a
scanner that requests `/.env`, then `/.git/config`, then `/phpmyadmin` a few
minutes apart never trips them; the access log shows exactly that pattern. The
engine therefore reads both -- the log for what an address did, the runtime
tables for how hard it is pushing and whether it is already banned.

It ships observing. **Adaptive protection** offers three modes -- off, observe
and enforce -- and the choice made there overrides the deployed default and
survives a restart. Start in observe, read the shadow review below, and only
then decide.

Fresh findings enter a bounded check queue, with decisive scanner findings
given priority. Each enforcement cycle scores at most 200 addresses and
reserves at least 50 places for a background sweep. That sweep uses indexed
pages over a fixed time boundary, so new arrivals cannot keep pushing older
addresses out; its position survives a restart. The queue holds at most 4096
addresses (less when `max_tracked_ips` is lower). On overflow, the evidence
stays in SQLite for the sweep. `/api/v1/guard/health` reports pending checks,
overflows and the sweep position in `engine.enforcement_checks`. These are
work budgets for the engine, separate from HAProxy's traffic limits.

Enforcing bans through the same `tbl_ban` the HAProxy rules already use, with
its own reason code, so an adaptive ban appears in the existing ban list and
can be lifted with the existing unban button. Stick-table entries carry the
table's expiry rather than a per-key one, so the engine owns the schedule:
repeat findings escalate 5 minutes, 30 minutes, 6 hours, 24 hours, and each ban
is lifted when its time is up. An expired ban is not reapplied on the same
evidence -- fresh findings are required -- so the ladder counts repeat
behaviour rather than how long one scan stays in the window.

Four things are never banned automatically, whatever the score, and none of
them are configurable:

- an address someone is signed in from right now (an earlier sign-in spares
  only minor findings -- for seven days under `u02`, or for good under the
  legacy policy -- while a decisive attack still bans the address);
- anything the HAProxy ACLs already exempt (the global whitelist, the admin
  allow-list, and under the legacy policy the GeoIP whitelist);
- IPv6, because the ban path cannot reach it;
- an address whose ban HAProxy placed itself -- the engine re-reads the reason
  code before removing anything, so lifting an adaptive ban never clears a
  rate-limit one.

Turning enforcement back off lifts every ban the engine applied. Bans left
behind by a crash are swept up on the next cycle, because a stick-table entry
outlives the process that placed it.

The engine never acts on anything HAProxy already exempts. It mirrors the same
ACLs -- the global whitelist, the admin allow-list, addresses holding a live
Authelia sign-in, and under the legacy policy the GeoIP whitelist -- and it treats a 451 as
a request GeoIP already refused, and the gateway's own 401 as one a zero-trust
site refused for want of that authentication. Bans, when they eventually arrive, will be
IPv4 only: `tbl_ban` is an IPv4 stick table and the firewall ruleset is `inet`,
so addresses that cannot be acted upon are recorded as such instead of
accumulating a score nothing can use.

#### How the protection is doing

**How the protection is doing** on the Adaptive protection page shows the
last seven days from the engine's own records: bans and bans a day, how many
were decided within fifteen seconds of the address's first finding, how many
addresses came back after their ban ended, how many bans an operator lifted
(the sign of a false one), and how many probers brought a single probable
signature and were never banned. Networks with three or more banned addresses
are named with their counts -- the addresses themselves are not -- and the
card says how many signature candidates and trap-like host names wait for a
decision on the Detection rules page. `/api/v1/guard/quality?days=N` gives
the same for up to thirty days.

The same week is sent once, on Monday morning in the gateway's time, through
the alert channels as **Adaptive protection: the week**. It is a report
rather than an alarm, so it is sent whatever the minimum severity is; switch
the rule off on the Alerts page to stop it.

#### The first step: a page instead of silence

A dropped connection says nothing to the person behind it: a false positive
looked like "the site is down" and was only ever found by a complaint. So the
first step of the ladder no longer cuts the address off. The engine writes it
with its own reason code, 41, and HAProxy answers every request from the
address with a page that names the address, the time and the request code
(the same `X-Request-ID` that is in the log), in the panel's language. The
person can send that to you, and the unban button lifts it.

The firewall leaves these addresses out: every ban stays in the
`haproxy_ban` set, which the UDP forwards drop as before, and first steps are
also in `haproxy_ban_page`, which the rule for TCP 80 and 443 leaves out. A
passthrough site and a TCP proxy can show no page and refuse the address as
before. From the second step on, nothing changes: the address is cut off
before HAProxy.

A person shown the page stops, or tries the one thing again; a scanner goes
on down its list. An address that brings scanner signatures on two different
paths while it is shown the page is taken to the next step at once, and what
it did while it was shown the page does not count as fresh evidence once the
page has run its course -- a person who retried the request that got them
banned is not banned for a week for it.

**First step: a page instead of silence** on the Adaptive protection page
switches it off and on. Switching it off turns the first steps standing now
into cut-offs at once; switching it on changes the bans placed from then on.
A gateway that has not taken the whole update -- the firewall rule, controld
or the HAProxy configuration -- simply drops the address as before.

#### The first-request shield

A ban follows the log, so the request that earns it has been answered by the
time the ban lands. For a decisive signature that first request is the one
that matters: if a site really does serve its `.env`, the probe has it before
the address is banned -- and on a production gateway an address made up to
eleven findings in the ten seconds before its ban.

HAProxy therefore answers 404 to the decisive signatures itself. It reads
three lists at request time -- whole file and directory names in any case
after one decoding, whole paths exactly, and the sites left out -- and
adaptive protection fills them over the runtime socket and keeps them equal
to what it would ban one request for: the shipped and your own decisive
signatures whose rule is enforcing. The lists are empty unless the mode is
Enforce, so the shield never refuses what the engine would only observe. A
signed-in, whitelisted or admin address is not refused, as it is not banned;
a site with an exception for a decisive rule is left out as a whole, because
the exception is narrower than a site and the engine applies it exactly. The
refused request is still in the log, and the ban still follows.

The lists live in HAProxy's memory. The three files the configuration names
(`guardd-shield-*.lst` beside the whitelist) exist only so that it loads, and
stay empty; a reloaded HAProxy is filled again on the engine's next cycle, ten
seconds at most, and a list is always replaced whole. **First-request shield**
on the Adaptive protection page switches it off and on at once, without a
reload, and says what it holds; `/api/v1/guard/health` reports the same as
`engine.path_shield`. A gateway updated to this version gets the shield with
its next configuration apply; until then the page says the running
configuration does not have it. `guardd_shield: false` in the HAProxy
variables leaves the block out of the configuration altogether.

Every address flagged in `tbl_ban` -- whoever banned it -- is copied every ten
seconds into the `haproxy_ban` ipset, whose packets to ports 80 and 443 the
firewall drops before HAProxy sees them; a lifted ban leaves it on the next
pass, and a table that cannot be read changes nothing. A restarted HAProxy
starts with an empty table, so for the first minute after HAProxy starts (or
reloads) the copy only adds: the firewall goes on dropping while adaptive
protection puts its bans and the remembered manual ones back, and whatever is
still missing from the table after that minute is taken out on the next pass
(`HAPADM_BAN_RESTART_GRACE_SECONDS`, 60 by default; 0 turns the hold off).

Only significant events are stored, never the traffic itself. Paths are
normalised and length-capped before they reach the database, and the
per-address working set is bounded in both directions: a capped number of
addresses, and a capped path history each.

The query string is the one part of a request that is read but never kept. An
access log genuinely contains things like `?token=...`, so the value is
matched in memory and discarded; what reaches the database is the name of the
rule it matched and nothing else.

#### What counts as a finding

Findings come in two strengths, and the difference decides whether one request
is enough.

A **decisive** category is one no client has any business asking for. There is
no browser, no framework and no crawler that fetches an `.env` file, a git
object store or a database dump, so a single request is not a hint -- it is the
whole answer, and it reaches the ban line on its own. `secrets`, `vcs`,
`backup`, `rce-probe`, `shell`, `container-api`, `cloud-credentials` and
`known-exploit` are decisive.

A **probable** category is one a site might genuinely have. WordPress,
`/vendor`, `/server-status`, `phpMyAdmin` -- one hit there means little, and it
takes a spread across unrelated categories to mean anything. Each category is
capped, because fifty different WordPress URLs are one finding -- "looked for
WordPress" -- rather than fifty.

Two rules stop the engine reading a site's own traffic as an attack on itself.
A path the application actually **served** is not a probe: a real WordPress
installation answers `/wp-login.php`, and without this every one of its users
would be filed as scanning for WordPress. A 2xx or a 304 counts as served -- a
redirect is not the application serving the file, and a site that bounces every
unknown path to a login page would otherwise excuse every scanner on it. A site
that has itself answered with a page of that category within the last 30 days
is different: its redirects there, after a sign-in or a saved post, belong to
the application and are not findings. The exemption never applies to a
decisive category: nobody serves their own `.env` on purpose, so a 200 there is
either a catch-all page or a real leak, and neither is a reason to trust the
client asking.

Weaker signals are enumeration of distinct missing paths, repeated requests
with no valid host, and the short-window rate and error counters HAProxy
already keeps. A missing stylesheet or image is not a signal at all.
`LOW_AND_SLOW_SCANNER` is deliberately rate-blind: the slower a scan is, the
less the existing limits can see it.
`RECURRING_SCANNER` is the same idea across visits: a scanner signature again,
at least two hours and at most thirty days after an earlier one. The window
was a week until a production gateway showed probers that return every eight
to fourteen days and so were strangers each time. A redirect, or any answer
from a site that really has the application, does not count as coming back
while it is the only category the address asked for in the last six hours: a
sign-in challenge or a missing page there is an ordinary visit.

The gateway is moving to a ban policy in which an ordinary excess is answered
by refusing the excess, never by a ban. Under it the rate and error counters,
and the bans HAProxy writes for them, become **telemetry**: still recorded and
shown with each address, worth nothing. An address that stays over a hard
ceiling -- 1000 requests or 1000 new connections in 10 s, or 500 open at once,
on two reads in a row -- becomes the evidence of a flood in their place
(`HARD_FLOOR_EPISODE`; for a trusted address `HARD_FLOOR_TRUSTED`, which is
never weighed). Which weights apply is decided by the switch below.

The switch is **Ban policy** under *Rate and connection protection* in the
HAProxy settings (`site_defaults.ban_policy`). A new installation starts on
`u02`; a gateway installed before it stays on `legacy` until it is switched
here -- an update never switches it. Under `u02`
HAProxy writes no ban of its own: a stranger over a site's request or error
limit is refused on that site while it lasts (429), a signed-in, whitelisted or
admin address is let through and recorded as a warning, and `rate_ban` has no
effect. Adaptive protection follows what HAProxy runs: telemetry weighs
nothing, a sign-in spares an address minor findings for seven days after it
last held one (instead of for ever), and the GeoIP whitelist is no
exemption. Under either policy an address someone is signed in from right now
is never banned automatically, while one signed in from earlier is banned for
an attack -- a secrets or repository probe, an injection, a spray of user
names -- like any other address: a neighbour behind the same NAT gets no
pass from someone else's sign-in. On the switch it writes the whole ban table to
`ban-policy-u02-<time>.json` beside its database, then lifts the bans HAProxy
wrote under the old rules (codes 10, 20, 30) one address at a time; manual and
adaptive bans stay. Switching back restores none of the lifted bans.

A ban placed by hand (code 50) outweighs a sign-in: the address is refused by
the TLS router, the TCP proxies, the firewall and zero-trust UDP forwards even
while someone is signed in from it, and its open TCP proxy sessions are
closed. An automatic ban still lets a signed-in address through.

A ban placed by hand lives in HAProxy's ban table, which a restart
of HAProxy or a reboot empties. A ban placed from the panel is placed by
adaptive protection itself, which remembers it before the panel says
"banned" and does it under the same lock as its own changes to the table,
so an expiring adaptive ban cannot take it off; if the engine does not
answer, the panel bans in HAProxy alone and says the ban will not come back
after a restart. Adaptive protection also remembers each manual ban it sees
in the table, with the end the table gave it, and puts it back if HAProxy
started after the ban was last seen. A lift HAProxy refuses is not taken
for one: the ban stays on the schedule and is lifted on a later cycle.
A ban by hand ends when the table said it would, also after a restart, and
one placed again replaces the earlier one; a refused one leaves the earlier
ban remembered. An unban from the panel is done by the engine as a whole,
under the same lock; the panel writes to HAProxy itself only when the engine
does not answer. A table the engine cannot read whole -- an error in place
of the table, or an answer over 8 MiB -- is left out of that cycle instead
of being taken for empty, and its health says which. A manual ban that disappears while HAProxy keeps
running was lifted and is forgotten, so an unban never undoes itself. This
needs adaptive protection running (Observe or Enforce).

Every ban decision and every lift is kept with its reason as it stood when
it was made: for an adaptive ban, the findings that counted, heaviest first,
each with its site and detail. The findings themselves fade from the score
within hours and are swept with ordinary events; the decision is kept as long
as the ban records the strike ladder counts from, and a decision whose ban
is still in force is never swept, however many come after it. The full
backup carries them (the engine is stopped while its database is copied); the
request log stays out of it. If the engine cannot write to its database (for
example, a full disk), expiring bans are still lifted in HAProxy and the
firewall while scoring and recording pause; if the database is damaged, after an
unclean shutdown or while the engine runs, the engine moves the damaged file
aside the next time it starts, starts a fresh one and raises **Adaptive
protection started a new database**. When cycles keep failing,
the alert **Adaptive protection is not working** says so after five minutes, with the error, and closes once it works again. The
**Ban decisions** tab of the live page lists them for every address, newest
first, a page at a time, read from that database rather than from the stream
of requests. An address's page
(`/ip/<address>`) shows it as **Why it is banned**, with every decision about
the address below.

The bans HAProxy places on its own rules under the old ban policy (a site's
error or request-rate limit) are recorded too, as seen: HAProxy keeps no
record of when it decided or what tipped it over, so what is kept is when the
engine first saw the ban, its rule and expiry, and the site counters that held
the address at that moment -- the time of the decision is left unknown rather
than guessed. When the ban ends -- it runs out, HAProxy restarts, an operator
or the new ban policy lifts it -- that is recorded once.

An address Authelia has banned from signing in (its regulation, after too
many failed attempts) is shown on the same page, from the list on the
**Authelia bans** page, as what it is: a block on signing in only. HAProxy
does not refuse such an address, and sites that need no sign-in still answer
it, so it is kept apart from HAProxy's ban and never counted as one.

Query strings are checked separately, and by what the **value** looks like
rather than by the parameter it arrived under. That distinction is not
cosmetic: on one production gateway, 73 of the 74 addresses sending `?cmd=`
were 1C:Enterprise clients, whose web protocol puts `cmd=` in every single
request. A rule on the parameter name would have banned every 1C user on the
host. The rules match shapes with no legitimate reading -- a fetch-and-run, a
traversal chain, shell chaining, command substitution, an absolute path to an
interpreter -- and carry the same weight as a decisive path.

### Detection rules

**Detection rules** in the HAProxy navigation lists them as the running daemon
has them loaded: every category with its matched paths and segments, which of
them are decisive, what each is worth in points, and the names of the query
rules. Read with the score bands on the Adaptive protection page, a score of
60 on the reputation table can be traced back to the rule that produced it.

Each category says what one hit costs and what that buys. A decisive one is
worth the whole ban line, so a single request is enough. A probable one is
capped below it, and the page says how many different categories it therefore
takes -- three, at the shipped weights -- rather than leaving the operator to
work it out.

The page also shows the **version of the signature list in use**, which is
worth a glance: the list is a file on the gateway rather than something
compiled into the daemon, and a file that fails to load leaves the daemon on
its built-in rules quietly. A gateway running the built-in list says so there.

    /usr/local/sbin/scanner-signatures.json

Replacing it needs no rebuild -- the same arrangement the GeoIP database
already uses -- because the useful part of the list is the part that keeps up
with what is actually being probed, and that changes faster than releases. A
broken or empty file is refused and the previous rules stay in force;
protection that fails closed on a bad download would be worse than protection
running yesterday's list.

#### Adding and suppressing rules

The same page takes rules of your own. A signature beginning with `/` is
matched against the whole path; anything else is matched against one path
segment wherever it appears, so `acme-console` catches
`/x/acme-console/login` as well. Filing it under a decisive category makes one
request enough, which is the right choice for a path nothing on your gateway
would ever legitimately serve.

Any shipped signature can be switched off, and switched back on, from the same
list.

These do **not** go into the file above, and that is deliberate in both
directions. The file is a template Ansible owns and rewrites on every deploy,
so a rule typed into it would survive exactly until the next one. Worse, a
shipped signature deleted from it because it banned a real user would come
straight back with the next release, silently, and ban them again. So the
operator's rules live in guardd's own state -- the same place the enforcement
mode and the request-log switch live, for the same reason -- and are laid over
the shipped list every time it loads. Suppression is recorded by name rather
than by deletion, which is what makes it survive an update.

A change takes effect immediately; nothing needs restarting. The shipped list
and the operator's rules are merged and swapped in as one, because the log
reader looks them up on another thread and must never see a moment in which a
suppressed signature is live again.

Contributions fade with age rather than being decremented on a timer, so the
score is a pure function of the stored events. Retuning any weight re-scores
the whole history immediately instead of requiring another week of
observation.

Measured over one full day of real traffic on a two-core gateway -- 310,697 log
lines, 308,251 requests:

| | |
| --- | --- |
| Parsing and detection | 37.7 µs per request, 11.7 s of CPU for the day |
| Cost at 100 requests/second | 0.38% of one core |
| Peak memory | 26 MiB |
| Requests reduced to events | 308,251 → 285 (0.9 per 1000 requests) |
| Addresses that would reach HIGH_RISK | 1 of 90 scored |

That single address had tried two unrelated technology categories, probed
without a valid host, and matched the slow-scanner rule -- the profile the
engine exists to find.

#### Shadow review

Protection has an overview, a ban list and a page for one recorded decision:

- **Adaptive protection** (`/security/adaptive`) shows the mode and reputation.
  Normal addresses are hidden until **Show normal addresses** is checked;
  possible false positives remain visible. Reputation shows 10 addresses per
  page. The ladder, first-step page,
  shield and simulator are collapsed under **Protection settings and diagnostics**.
- **Adaptive bans** (`/security/adaptive/bans`) lists active bans and retained
  history with filters, sorting and 25 rows per page, without a separate
  vertical table scrollbar.
- Selecting an IP opens **Ban details**, with saved findings and the request
  log before that decision. **Back to bans** preserves the search, period,
  sorting and page. The ban step comes from the recorded decision rather than
  today's repeat counter. An older ban without a saved step shows “—”.

**Adaptive protection** in the HAProxy navigation is where that review happens.
It reports how many addresses were scored, how many enforcement *would* have
banned, and -- the number that decides whether enforcement is safe to enable --
how many of those later completed authentication. An address the engine wanted
to act on that turns out to belong to a real user is the failure mode worth
catching before anything is blocked.

Selecting an address shows every finding that contributed to its score, when it
happened, how many points it was worth and why: `counted`, `category cap
reached`, or `already refused by the gateway`. Read together with the
**Detection rules** card, a verdict on that page can be followed all the way
back: the finding names a category, the card says what that category matches
and what it is worth, and the bands say where the ban line falls.

A weight simulator re-scores the stored history against different weights,
caps and decay without saving anything, so a proposed change can be judged
against traffic that already happened instead of waiting another week. Lowering
the category cap below an event's own weight has no effect by design -- the cap
limits repetition of a finding, not the value of a single one.

### Monitoring page

**Monitoring** in the HAProxy navigation shows what the collector recorded.
The overview cards report requests per second, current connections, traffic,
the 2xx/3xx/4xx/5xx split and backend health for the selected period; below
them are graphs for requests, traffic, response classes, response time and
connections. Periods run from 1 hour to 1 year, and the site filter switches
between the edge totals -- every frontend added together -- and a single
backend.

Resolution is chosen server-side: minute rows for a day or less (hourly ones,
widened to whole hours, when its minute rows have expired), hourly rows
above that, grouped further for the longest periods so a chart never returns
more than 1500 points. The page states which resolution it is showing.

An availability section draws one bar per backend and per server: green while
up, red while down, amber for maintenance and drain states, with the current
state, availability percentage and total unavailable time for the period.
State changes are stored as transitions rather than as a sample per minute, so
a server that has been up for a month costs one row, and the bar still covers
the whole window.

A storage card reports the database, WAL and total size against the configured
limit, filesystem free space against the reserve, measured growth over the last
week and the retention currently in force. Growth is labelled as a measurement
of the past, not a forecast.

The page is read-only and degrades honestly: if the collector is not answering
it says so instead of drawing zeroes, and while history writes are paused it
shows why. Neither state affects HAProxy.

### Historical metrics collection

`easy-ha-proxy-metricsd.service` records how the gateway behaved over time. It
polls the HAProxy runtime socket every 10 seconds, keeps the samples in memory,
and writes one row per proxy object per minute to a local SQLite database. It
reads HAProxy and writes its own files -- nothing else -- so a collector that
is stopped, broken, or disabled has no effect on traffic.

Data is kept at two resolutions. Minute rows cover the last 7 days for
frontends and backends and the last 24 hours for individual servers; hourly
rollups cover a year. Server rows dominate the table on a host with many
backends, which is why they lose minute resolution first. Backend and server
`UP`/`DOWN` changes are stored as transitions rather than as a status sample
per minute.

Defaults live in the `metricsd_*` variables of the `haproxy-admin` role and are
rendered into `/opt/haproxy-admin/metricsd.json`. Setting `metricsd_enabled` to
`false` leaves the service installed and idle. The database is deliberately
outside the disaster-recovery archive: it can grow large and is not needed to
restore a working gateway.

The collector exposes a read-only Unix socket for the administration UI:

```text
/run/easy-ha-proxy/easy-ha-proxy-metricsd.sock
  GET /api/v1/metrics/health    collector and database status
  GET /api/v1/metrics/storage   sizes, limits, storage state and growth trend
```

#### Storage safety

Monitoring is never allowed to be the reason the disk fills up. Two limits are
enforced against the filesystem the database actually sits on, which may be a
dedicated volume rather than the root filesystem:

- a cap on everything monitoring owns -- the database, its write-ahead log and
  its shared-memory file together. `auto` resolves to the smaller of 5 GiB and
  a tenth of the filesystem;
- a free-space reserve that is enforced even when the cap is lifted. `auto`
  resolves to at least 2 GiB, at most 10 GiB, otherwise a tenth of the
  filesystem.

As either limit is approached the collector reports `WARNING`, then
`PRESSURE`. When the pressure lasts for three maintenance passes in a row (a
quarter of an hour), it trims retention by one step, and by the next one only
after three more -- minute rows down to 3 days and then 1 day, hourly rows down
to 180, 90 and finally 30 days -- always rolling minutes up into hours before
deleting them. Losing resolution comes before losing long-term visibility. When
something else fills the disk and the database is too small to help, nothing is
trimmed.

If trimming is not enough, or does not help, the state becomes `CRITICAL` and history writes stop:

```text
Historical monitoring paused.
Disk free-space safety threshold reached.
HAProxy traffic is not affected.
```

While paused the collector keeps polling and keeps counting in memory, so no
traffic is double-counted when it resumes; the affected minutes are dropped
rather than queued. Writing resumes only once free space is back above the
reserve by a clear margin, so the collector cannot flap around the threshold.

Reclaiming space always uses incremental vacuum. A full `VACUUM` is never
issued: it needs room for a second copy of the database, which is exactly what
is missing when the disk is under pressure.

The service is reported on the **Health** page like every other helper. A
collector whose last successful poll is too old is shown as degraded even while
the process itself is running.

### Important paths

- `/etc/easy-ha-proxy` — managed configuration and secrets;
- `/opt/easy-ha-proxy/source` — managed source checkout;
- `/usr/local/sbin/easy-ha-proxy-agent` — the host agent: installer, brokers
  and host tools;
- `/etc/haproxy` — HAProxy configuration and certificates;
- `/etc/haproxy/certificate-authorities` — imported CA bundles and the
  root-only internal CA private key;
- `/opt/authelia` and `/opt/haproxy-admin` — container configuration and data;
- `/opt/easy-ha-proxy/authelia` — the Compose file of Authelia, Redis and the
  mail relay, its `.env` and the relay's start-up scripts. The Authelia
  container can write to `/opt/authelia`, so root no longer runs anything from
  there: a `docker-compose.override.yml` or `compose.yaml` left in it has no
  effect. Name the file when you run Compose by hand:
  `docker compose -f /opt/easy-ha-proxy/authelia/docker-compose.yml ps`;
- `/run/easy-ha-proxy` — constrained helper sockets;
- `/run/haproxy/admin.sock` — HAProxy runtime socket;
- `/var/lib/easy-ha-proxy/metrics/metrics.db` — historical metrics, excluded
  from the encrypted backup.

### Encrypted backup and restore

Superadmins can open **Backup & restore** in the web interface to create,
download, verify, and restore a full encrypted snapshot. A snapshot retained on
the same server can be selected with **Restore** directly; on another server,
upload the downloaded `.enc` file. Backup and restore run
as durable host jobs, so the page can reconnect after the application container
is briefly paused or recreated. Restore always performs a read-only archive
inspection first and requires the exact `RESTORE` confirmation before managed
configuration, secrets, Authelia users/data, certificates, and application data
are replaced. The inspection measures expanded payload size and checks capacity
for extraction plus automatic rollback before services are stopped. SSH keys
remain excluded unless they are enabled separately when the backup is made, and
the web interface never restores them: use `sudo easy-ha-proxy restore-full` on
the server.

A restore over an installed gateway, from the web interface or the command line,
brings the domains, sites, users, secrets, mail and access settings of the
backup. Keys that say where this gateway takes its software from, which paths,
sockets and accounts it uses, and any other key outside the known settings keep
the gateway's own value. The job log names every key of the backup that was not
taken, so a custom key in `vars.yml` can be added again by hand.

Web restore is intended for the current server or another server where a fresh
easy-ha-proxy stack is already installed. For a completely empty Debian/Ubuntu
host, use the controller workflow below. If extraction or reconciliation fails,
the protected pre-restore snapshot is applied automatically. This short-lived
local safety snapshot is removed after a successful restore or rollback and is
retained only when automatic rollback itself fails.

From a controller checkout:

```bash
bash ./install.sh backup-full inventory.ini proxy01
bash ./install.sh restore-full \
  /path/to/easy-ha-proxy-full-YYYYMMDDTHHMMSSZ.tar.gz.enc \
  inventory-new.ini proxy-new fresh
```

SSH keys are included, and restored from the command line, only after separate
confirmations. Even an
encrypted backup contains sensitive production material and must not be
committed or placed in a public artifact store. The passphrase is never stored;
download the `.enc` archive and its `.sha256` file, and keep the passphrase in a
separate password manager.

## Running playbook entries by hand

The supported assistant is the preferred interface. The installer agent runs
the playbook on the server itself, and a targeted run takes the playbook's
tags directly ([ansible/README.md](../ansible/README.md) lists them):

```bash
sudo easy-ha-proxy-agent apply playbook --check --tags status \
  --source /opt/easy-ha-proxy/source --config /etc/easy-ha-proxy
sudo easy-ha-proxy-agent apply playbook --tags ha-adm-daemons,aut-daemons,status \
  --source /opt/easy-ha-proxy/source --config /etc/easy-ha-proxy
```

`--check` shows what would change and changes nothing. An untagged run
includes OS package upgrades and never reboots: the assistant asks after an
upgrade and defaults to deferring the reboot.

## Development checks

Every Python and JavaScript test lives in `.tests/`, outside the Docker
build context, so none of it reaches the runtime image; the Go and Rust tests
sit beside their code (`go test ./...` in `go/agent` and `go/panel`, `cargo
test` in `rust/guardd`). The Python tests check templates, scripts and the
workflow, not code a host runs, so `.github/workflows/ci.yml` runs the
commands below on one interpreter, 3.12.

```bash
pip install -r .tests/requirements.txt
python3 -m unittest discover -s .tests -p 'test_*.py'

bash -n install.sh install-local.sh install-remote.sh \
  easy-ha-proxy-helper.sh installer/easy-ha-proxy installer/agent-fetch.sh
shellcheck -S warning install.sh install-local.sh install-remote.sh \
  easy-ha-proxy-helper.sh installer/easy-ha-proxy installer/agent-fetch.sh
ruff check .   # mistakes only, see ruff.toml

for script in go/panel/web/static/js/*.js; do node --check "$script"; done
node --test .tests/js/*.test.js
```

Page logic that decides something lives in a script without the DOM that the
page and Node load alike, and is tested by behaviour in `.tests/js/`:
`updates_core.js` (what an update installs together, how far a job is and how
long it has left), `monitoring_core.js` (chart scales, legend readings, the
availability bar, zoom), `live_activity_core.js` (saved choices, filters,
sorting, badges, which ban control a row gets), `adaptive_core.js` (the weight
simulator, the ban ladder, what a mode switch will do, score bands) and the
translator's rules in `i18n.js`, which are also run against the real Russian
catalogue. New page logic of that kind
belongs there too, rather than in a test that searches the source for a line.

After the checks pass, a push to `alpha` or `main` publishes the web panel
image (`go-alpha`, or `go-latest`) and the native host binaries
(`native-<channel>-<commit>`) from that commit, each labelled with what it was
built from so gateways can pair it with their source. This needs the
repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`; without them
the jobs publish nothing and say so. A pull request builds the panel image
without publishing it.

Dependabot proposes updates for the installer's requirements, the Go modules,
the Rust crate, the panel's Dockerfile and the workflows against `alpha`. It
does not offer what cannot be taken: the installer's ranges move only when a
release falls outside them. The weekly **Dependencies** workflow reports
known vulnerabilities (pip-audit) and keeps one issue open while a version
pinned in an Ansible role (Authelia, Redis, the mail relay, the GeoIP packages)
or a Galaxy collection has a newer release; for a collection, only releases
that support the ansible-core of the CI syntax check count. Gateways do not
run Ansible: the installer agent runs the playbook.

UI translations are JSON catalogs under
[`go/panel/web/translations/`](../go/panel/web/translations/README.md).
Adding a catalog automatically adds its language to the interface selector;
templates do not need to be copied. English is the canonical source language;
other languages map English strings to translations.

## Security notes

- Do not expose UI port `5000` or Authelia port `9091` directly.
- Keep `/etc/easy-ha-proxy` root-owned and preserve `0600` on `secrets.yml`.
- Restrict administrative access with Authelia and, where practical, IP/CIDR
  allowlists.
- Review downloaded installation scripts and planned Ansible changes before
  applying them to production.
- If a private key or credential leaks, rotate it. Removing the file from the
  latest commit is not sufficient.
- The local test CA is for isolated testing only.

No automated check replaces a deployment-specific security review.

## License

Unless a file states otherwise, the project's original code and documentation
are licensed under the [GNU General Public License v3.0 or later](../LICENSE)
(`GPL-3.0-or-later`).

Vendored Lua files retain their own notices, as summarized in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md):

- `ansible/roles/authelia/files/lua/auth-request.lua` — MIT;
- `ansible/roles/authelia/files/lua/json.lua` — MIT;
- `ansible/roles/authelia/files/lua/http.lua` — Apache-2.0;
- adapted Authelia notification templates under
  `ansible/roles/authelia/templates/` — Apache-2.0.

External packages and container images are distributed under their respective
licenses and are not relicensed by this repository.
