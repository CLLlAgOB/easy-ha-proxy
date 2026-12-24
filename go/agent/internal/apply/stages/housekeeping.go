package stages

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/haproxymigrate"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// Housekeeping removes what earlier updates left on the disk: the project's
// superseded Docker images, settled HAProxy package transactions and the
// packages apt-get downloaded. It runs after the whole playbook, the health
// check included, has succeeded: a failed update keeps everything it might
// need. Nothing here fails the update; what could not be done is a warning
// and is tried again by the next one.

const (
	nativeStagingDir = "/var/lib/easy-ha-proxy/native-staging"
	// managedImagesFile records the third-party images the gateway ran, so a
	// later update knows which superseded ones are its own. It lives in the
	// staging directory, which backups leave out and restores keep.
	managedImagesFile = nativeStagingDir + "/managed-images.json"
	aptArchives       = "/var/cache/apt/archives"

	defaultPanelRepo = "clllagob/haproxy-admin-ui"
	imageSourceLabel = "org.opencontainers.image.source"
)

// imageCleanupBudget bounds the image removal: a slow disk with a year of
// images continues at the next update instead of holding this one.
var imageCleanupBudget = 5 * time.Minute

// commandLimit is how many seconds one command of the cleanup may take: a hung
// Docker daemon must not hold an update that has already succeeded.
const commandLimit = "120"

func limited(sys *engine.System, argv ...string) (string, int, error) {
	return sys.Exec("timeout", append([]string{"--kill-after=10", commandLimit}, argv...)...)
}

// pruneTransactions is replaced by the tests.
var pruneTransactions = haproxymigrate.Prune

// formerImages are the third-party images earlier releases pinned. Only these
// exact tags and the recorded ones are removed: another tag of redis or
// postfix may belong to a stack of the operator's own.
var formerImages = []string{
	"authelia/authelia:4.39.20",
	"juanluisbaptiste/postfix:1.9.0", "juanluisbaptiste/postfix:1.11.0",
	"redis:7.4.9-alpine", "redis:7.4.12-alpine", "redis:8.10.3-alpine", "redis:8.12.0-alpine", "redis:8.12.1-alpine",
}

// The parts after which there is something to clean: they pull images or
// install packages. A configuration-only run leaves the disk alone.
var (
	imageParts   = []string{"native", "start", "update_haproxy_admin", "authelia/install", "authelia/reconcile", "authelia/update"}
	packageParts = []string{"update_packages/upgrade", "haproxy/install", "docker/docker", "packages"}
)

// Housekeeping cleans up after the parts that ran and returns the lines for
// the run's log.
func Housekeeping(ctx Context, mode engine.Mode, ran []string) []string {
	didAny := func(parts []string) bool {
		return slices.ContainsFunc(ran, func(p string) bool { return slices.Contains(parts, p) })
	}
	images, packages := didAny(imageParts), didAny(packageParts)
	if mode != engine.Apply || !images && !packages {
		return nil
	}
	b, err := builder(ctx, Part{Name: "housekeeping", Role: "haproxy-admin"}, "")
	if err != nil {
		return []string{"cleanup skipped: " + err.Error()}
	}
	// An offline restore cannot download anything again.
	if b.Bool("{{ easy_ha_proxy_offline_restore | default(false) | bool }}") || b.err != nil {
		return nil
	}
	var lines []string
	note := func(what string, removed int, err error) {
		if removed > 0 {
			lines = append(lines, fmt.Sprintf("cleanup: removed %d %s", removed, what))
		}
		if err != nil {
			lines = append(lines, fmt.Sprintf("cleanup warning: %s: %v", what, err))
		}
	}
	if images {
		wanted, err := wantedImages(ctx, b)
		removed := 0
		if err == nil {
			removed, err = cleanImages(ctx.Sys, wanted)
		}
		note("superseded Docker images", removed, err)
	}
	removed, err := pruneTransactions()
	note("settled HAProxy package transactions", removed, err)
	if packages {
		removed, err := cleanApt(ctx.Sys)
		note("downloaded packages", removed, err)
	}
	return lines
}

// imageSet is what the current configuration runs.
type imageSet struct {
	keep       []string // references, as Docker shows them
	thirdParty []string // the ones of keep that are not the project's builds
	repos      []string // configured repositories of the project's builds
	owners     []string // containers of the project that run the third-party ones
}

// wantedImages reads the configured images and the staged native bundle's.
func wantedImages(ctx Context, b *Builder) (imageSet, error) {
	panel := b.S("{{ haproxy_admin_go_image }}")
	native := b.S("{{ native_release_image | default('') }}")
	set := imageSet{keep: []string{shortRef(panel)}, repos: []string{repoOf(panel)}}
	if b.err != nil {
		return set, b.err
	}
	if native != "" {
		set.repos = append(set.repos, repoOf(native))
		var staged struct{ Image, Digest string }
		raw, err := os.ReadFile(ctx.Sys.Path(nativeStagingDir + "/image.json"))
		if err == nil {
			err = json.Unmarshal(raw, &staged)
		}
		if err != nil || staged.Image == "" {
			// Without it the image an offline restore needs is unknown.
			return set, fmt.Errorf("the staged native bundle is not recorded: %v", err)
		}
		set.keep = append(set.keep, shortRef(native), shortRef(staged.Image), shortRef(staged.Digest))
		// The offline restore asks for the image of the checked-out revision,
		// which a targeted update may have left without a native stage.
		out, code, err := limited(ctx.Sys, "/bin/bash", "-c",
			`source "$1/installer/agent-fetch.sh" && easy_ha_proxy_source_revision "$1"`, "source-revision", ctx.SourceDir)
		if rev := strings.TrimSpace(out); err == nil && code == 0 && len(rev) >= 12 {
			set.keep = append(set.keep, shortRef(native)+"-"+rev[:12])
		}
	}
	a, err := builder(ctx, Part{Name: "housekeeping", Role: "authelia"}, "")
	if err != nil {
		return set, err
	}
	for _, expr := range []string{"authelia/authelia:{{ authelia_version }}", "{{ authelia_redis_image }}", "{{ mail_relay_image }}"} {
		set.thirdParty = append(set.thirdParty, shortRef(a.S(expr)))
	}
	set.keep = append(set.keep, set.thirdParty...)
	set.owners = []string{a.S("{{ authelia_container_name }}"), "authelia-redis", "mail_relay"}
	return set, a.err
}

// shortRef is a reference as Docker lists it, without the default registry.
func shortRef(ref string) string {
	ref = strings.TrimSpace(ref)
	for _, prefix := range []string{"index.docker.io/", "docker.io/", "library/"} {
		ref = strings.TrimPrefix(ref, prefix)
	}
	return ref
}

// repoOf is a reference without its tag and digest.
func repoOf(ref string) string {
	ref, _, _ = strings.Cut(shortRef(ref), "@")
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	return ref
}

type localImage struct {
	ID          string `json:"Id"`
	RepoTags    []string
	RepoDigests []string
	Config      struct {
		Labels           map[string]string
		User, WorkingDir string
	}
}

// projectBuild recognizes the project's own image without its name: with the
// containerd image store an image whose tag moved on keeps neither tag nor
// digest. CI labels every build; the panel images made before CI built them
// have no labels, only the user and directory no other image has.
func (img localImage) projectBuild() bool {
	return strings.HasSuffix(strings.ToLower(img.Config.Labels[imageSourceLabel]), "/clllagob/easy-ha-proxy") ||
		img.Config.User == "haproxyadmin" && img.Config.WorkingDir == "/opt/haproxy-admin"
}

type managedImage struct {
	Ref string `json:"ref"`
	ID  string `json:"id"`
}

// dockerLines runs a docker command that must succeed.
func dockerLines(sys *engine.System, args ...string) ([]string, error) {
	out, code, err := limited(sys, append([]string{"docker"}, args...)...)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("docker %s: exit %d %s", strings.Join(args[:min(2, len(args))], " "), code, strings.TrimSpace(out))
	}
	return strings.Fields(out), nil
}

func localImages(sys *engine.System) ([]localImage, error) {
	ids, err := dockerLines(sys, "image", "ls", "--all", "--quiet", "--no-trunc")
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	out, code, err := limited(sys, append([]string{"docker", "image", "inspect"}, ids...)...)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("docker image inspect: exit %d", code)
	}
	var images []localImage
	if err := json.Unmarshal([]byte(out), &images); err != nil {
		return nil, fmt.Errorf("docker image inspect: %w", err)
	}
	return images, nil
}

// usedImages are the images of every container, stopped ones included, and
// the image IDs of the named containers.
func usedImages(sys *engine.System, owners []string) (used, own map[string]bool, err error) {
	used, own = map[string]bool{}, map[string]bool{}
	containers, err := dockerLines(sys, "ps", "--all", "--quiet", "--no-trunc")
	if err != nil || len(containers) == 0 {
		return used, own, err
	}
	fields, err := dockerLines(sys, append([]string{"container", "inspect", "--format", "{{.Name}} {{.Image}} {{.Config.Image}}"}, containers...)...)
	if err != nil {
		return used, own, err
	}
	if len(fields)%3 != 0 {
		return used, own, fmt.Errorf("docker container inspect: unexpected output")
	}
	for c := range slices.Chunk(fields, 3) {
		used[shortRef(c[1])], used[shortRef(c[2])] = true, true
		if slices.Contains(owners, strings.TrimPrefix(c[0], "/")) {
			own[c[1]] = true
		}
	}
	return used, own, nil
}

func readManagedImages(sys *engine.System) []managedImage {
	var recorded []managedImage
	if raw, err := os.ReadFile(sys.Path(managedImagesFile)); err == nil && json.Unmarshal(raw, &recorded) != nil {
		return nil
	}
	return recorded
}

// cleanImages removes the project's images that no container uses and the
// configuration does not name. Docker is never forced: what it refuses to
// remove stays.
func cleanImages(sys *engine.System, wanted imageSet) (int, error) {
	used, own, err := usedImages(sys, wanted.owners)
	if err != nil {
		return 0, err
	}
	images, err := localImages(sys)
	if err != nil {
		return 0, err
	}
	recorded := readManagedImages(sys)
	removed, left := 0, 0
	var errs []error
	deadline := time.Now().Add(imageCleanupBudget)
	for _, img := range images {
		refs := supersededRefs(img, wanted, used, recorded)
		if len(refs) == 0 {
			continue
		}
		if time.Now().After(deadline) {
			left++
			continue
		}
		var failure error
		for _, ref := range refs {
			out, code, err := limited(sys, "docker", "image", "rm", ref)
			if err == nil && code != 0 {
				err = fmt.Errorf("docker image rm %s: exit %d %s", ref, code, strings.TrimSpace(out))
			}
			if err != nil {
				failure = err
			}
		}
		if failure != nil {
			errs = append(errs, failure)
			continue
		}
		removed++
	}
	if left > 0 {
		errs = append(errs, fmt.Errorf("%d more are left for the next update", left))
	}
	if n := len(errs); n > 3 {
		errs = append(errs[:3], fmt.Errorf("and %d more", n-3))
	}
	return removed, errors.Join(append(errs, recordManagedImages(sys, wanted, own, recorded))...)
}

// supersededRefs is what to pass to "docker image rm" for an image: its tags
// that are the project's, or its ID when it has no tag left; nothing for an
// image that is used, wanted or not the project's.
func supersededRefs(img localImage, wanted imageSet, used map[string]bool, recorded []managedImage) []string {
	var tags []string
	for _, tag := range img.RepoTags {
		if tag = shortRef(tag); !strings.Contains(tag, "<none>") {
			tags = append(tags, tag)
		}
	}
	if img.ID == "" || used[img.ID] {
		return nil
	}
	names := slices.Clone(tags)
	ours := img.projectBuild()
	// The project's own repository holds nothing else. A configured one, such
	// as a company registry, may: there the image itself has to say so.
	fromProject := func(repo string) bool {
		return repo == defaultPanelRepo || ours && slices.Contains(wanted.repos, repo)
	}
	for _, digest := range img.RepoDigests {
		names = append(names, shortRef(digest))
		ours = ours || repoOf(digest) == defaultPanelRepo
	}
	for _, name := range names {
		if used[name] || slices.Contains(wanted.keep, name) {
			return nil
		}
	}
	if len(tags) == 0 {
		if ours || slices.ContainsFunc(recorded, func(m managedImage) bool { return m.ID == img.ID }) {
			return []string{img.ID}
		}
		return nil
	}
	var refs []string
	for _, tag := range tags {
		if fromProject(repoOf(tag)) || slices.Contains(formerImages, tag) ||
			slices.ContainsFunc(recorded, func(m managedImage) bool { return m.Ref == tag }) {
			refs = append(refs, tag)
		}
	}
	return refs
}

// recordManagedImages writes down the third-party images the project's own
// containers run now, and the recorded ones that are still on the disk.
func recordManagedImages(sys *engine.System, wanted imageSet, own map[string]bool, recorded []managedImage) error {
	images, err := localImages(sys)
	if err != nil {
		return err
	}
	var now []managedImage
	for _, img := range images {
		for _, tag := range img.RepoTags {
			if tag = shortRef(tag); own[img.ID] && slices.Contains(wanted.thirdParty, tag) {
				now = append(now, managedImage{Ref: tag, ID: img.ID})
			}
		}
		for _, old := range recorded {
			if old.ID == img.ID && !slices.Contains(now, old) {
				now = append(now, old)
			}
		}
	}
	if slices.Equal(now, recorded) {
		return nil
	}
	raw, err := json.Marshal(now)
	if err != nil {
		return err
	}
	return hostfile.WriteAtomic(sys.Path(managedImagesFile), append(raw, '\n'), 0o600)
}

// cleanApt is "apt-get clean" when there is something to clean: apt-get,
// unlike apt, keeps every package it downloaded.
func cleanApt(sys *engine.System) (int, error) {
	debs, _ := filepath.Glob(sys.Path(aptArchives) + "/*.deb")
	if len(debs) == 0 {
		return 0, nil
	}
	out, code, err := limited(sys, "apt-get", "clean")
	if err == nil && code != 0 {
		err = fmt.Errorf("apt-get clean: exit %d %s", code, strings.TrimSpace(out))
	}
	if err != nil {
		return 0, err
	}
	return len(debs), nil
}
