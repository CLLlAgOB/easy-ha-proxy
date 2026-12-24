package stages

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/vars"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/cli"
)

// fakeDocker answers the docker calls of the cleanup from a list of images.
type fakeDocker struct {
	images     []map[string]any
	containers [][3]string // name, image ID, configured reference
	removed    []string
	refuse     map[string]bool
	psFails    bool
}

func (d *fakeDocker) exec(name string, args ...string) (string, int, error) {
	call := name + " " + strings.Join(args, " ")
	call, bounded := strings.CutPrefix(call, "timeout --kill-after=10 "+commandLimit+" ")
	if !bounded {
		return "", 1, fmt.Errorf("a command without a time limit: %s", call)
	}
	switch {
	case strings.HasPrefix(call, "docker ps"):
		if d.psFails {
			return "Cannot connect to the Docker daemon", 1, nil
		}
		var ids []string
		for i := range d.containers {
			ids = append(ids, fmt.Sprintf("c%d", i))
		}
		return strings.Join(ids, "\n"), 0, nil
	case strings.HasPrefix(call, "docker container inspect"):
		var out []string
		for _, c := range d.containers {
			out = append(out, "/"+c[0]+" "+c[1]+" "+c[2])
		}
		return strings.Join(out, "\n"), 0, nil
	case strings.HasPrefix(call, "docker image ls"):
		var ids []string
		for _, img := range d.images {
			ids = append(ids, img["Id"].(string))
		}
		return strings.Join(ids, "\n"), 0, nil
	case strings.HasPrefix(call, "docker image inspect"):
		raw, err := json.Marshal(d.images)
		return string(raw), 0, err
	case strings.HasPrefix(call, "docker image rm"):
		ref := args[len(args)-1]
		if d.refuse[ref] {
			return "conflict: unable to remove", 1, nil
		}
		d.removed = append(d.removed, ref)
		d.images = slices.DeleteFunc(d.images, func(img map[string]any) bool {
			tags, _ := img["RepoTags"].([]string)
			tags = slices.DeleteFunc(slices.Clone(tags), func(t string) bool { return t == ref })
			img["RepoTags"] = tags
			return img["Id"] == ref || len(tags) == 0 && slices.Contains(d.removed, ref) && img["last"] == ref
		})
		return "", 0, nil
	}
	return "", 1, fmt.Errorf("unexpected call: %s", call)
}

func dockerImage(id string, tags, digests []string, labels map[string]string) map[string]any {
	last := ""
	if len(tags) > 0 {
		last = tags[len(tags)-1]
	}
	return map[string]any{"Id": id, "RepoTags": tags, "RepoDigests": digests, "Config": map[string]any{"Labels": labels}, "last": last}
}

const panelRepo = "clllagob/haproxy-admin-ui"

func housekeepingSystem(t *testing.T, d *fakeDocker) *engine.System {
	t.Helper()
	sys := &engine.System{Root: t.TempDir(), Exec: d.exec}
	if err := os.MkdirAll(sys.Path(nativeStagingDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return sys
}

func TestCleanImagesRemovesOnlySupersededProjectImages(t *testing.T) {
	source := map[string]string{imageSourceLabel: "https://github.com/CLLlAgOB/easy-ha-proxy"}
	d := &fakeDocker{
		containers: [][3]string{
			{"haproxy-admin", "sha256:panel", panelRepo + ":go-alpha"},
			{"authelia-redis", "sha256:redis-now", "redis:8.12.2-alpine"},
			{"held", "sha256:held", "sha256:held"},
		},
		images: []map[string]any{
			dockerImage("sha256:panel", []string{panelRepo + ":go-alpha"}, nil, source),
			dockerImage("sha256:native-now", []string{panelRepo + ":native-alpha-222222222222"}, nil, source),
			dockerImage("sha256:native-old", []string{panelRepo + ":native-alpha-111111111111"}, nil, source),
			dockerImage("sha256:python", []string{panelRepo + ":alpha", panelRepo + ":latest"}, nil, nil),
			dockerImage("sha256:dangling-digest", nil, []string{panelRepo + "@sha256:aa"}, nil),
			dockerImage("sha256:dangling-label", nil, nil, source),
			{"Id": "sha256:before-ci", "Config": map[string]any{"User": "haproxyadmin", "WorkingDir": "/opt/haproxy-admin"}},
			dockerImage("sha256:held", nil, nil, source),
			dockerImage("sha256:redis-now", []string{"redis:8.12.2-alpine"}, nil, nil),
			dockerImage("sha256:redis-old", []string{"redis:8.12.1-alpine"}, nil, nil),
			dockerImage("sha256:relay-now", []string{"juanluisbaptiste/postfix:1.12.0"}, nil, nil),
			dockerImage("sha256:relay-recorded", []string{"registry.example/relay:3"}, nil, nil),
			dockerImage("sha256:authelia-rebuilt", nil, []string{"authelia/authelia@sha256:bb"}, nil),
			// Not the project's.
			dockerImage("sha256:other-redis", []string{"redis:7"}, nil, nil),
			dockerImage("sha256:other-dangling", nil, []string{"redis@sha256:cc"}, nil),
			dockerImage("sha256:dockhand", []string{"fnsys/dockhand:latest"}, nil, nil),
			dockerImage("sha256:registry-app", []string{"registry.example/infra:billing"}, nil, nil),
			dockerImage("sha256:registry-dangling", nil, []string{"registry.example/infra@sha256:dd"}, nil),
			dockerImage("sha256:registry-panel", []string{"registry.example/infra:native-old"}, nil, source),
			dockerImage("sha256:shared", []string{"redis:8.12.0-alpine", "mine/cache:1"}, nil, nil),
		},
	}
	sys := housekeepingSystem(t, d)
	recorded := `[{"ref":"registry.example/relay:3","id":"sha256:relay-recorded"},{"ref":"authelia/authelia:4.39.28","id":"sha256:authelia-rebuilt"}]`
	if err := os.WriteFile(sys.Path(managedImagesFile), []byte(recorded), 0o600); err != nil {
		t.Fatal(err)
	}
	third := []string{"authelia/authelia:4.39.28", "redis:8.12.2-alpine", "juanluisbaptiste/postfix:1.12.0"}
	wanted := imageSet{repos: []string{panelRepo, "registry.example/infra"}, thirdParty: third,
		owners: []string{"authelia", "authelia-redis", "mail_relay"},
		keep:   append([]string{panelRepo + ":go-alpha", panelRepo + ":native-alpha", panelRepo + ":native-alpha-222222222222"}, third...)}

	n, err := cleanImages(sys, wanted)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{panelRepo + ":native-alpha-111111111111", panelRepo + ":alpha", panelRepo + ":latest",
		"sha256:dangling-digest", "sha256:dangling-label", "sha256:before-ci", "redis:8.12.1-alpine", "registry.example/relay:3",
		"sha256:authelia-rebuilt", "registry.example/infra:native-old", "redis:8.12.0-alpine"}
	if !slices.Equal(d.removed, want) {
		t.Fatalf("removed %v\nwant    %v", d.removed, want)
	}
	if n != 10 {
		t.Fatalf("counted %d images", n)
	}
	got := readManagedImages(sys)
	// The relay image is there, but no container of the project runs it: it may
	// be the operator's.
	if !slices.Equal(got, []managedImage{{"redis:8.12.2-alpine", "sha256:redis-now"}}) {
		t.Fatalf("recorded %v", got)
	}
	d.removed = nil
	if n, err := cleanImages(sys, wanted); err != nil || n != 0 || len(d.removed) != 0 {
		t.Fatalf("second run: %d %v %v", n, err, d.removed)
	}
}

func TestCleanImagesDoesNothingWhenContainersAreUnknown(t *testing.T) {
	d := &fakeDocker{psFails: true, images: []map[string]any{dockerImage("sha256:x", []string{panelRepo + ":alpha"}, nil, nil)}}
	if n, err := cleanImages(housekeepingSystem(t, d), imageSet{repos: []string{panelRepo}}); err == nil || n != 0 || len(d.removed) != 0 {
		t.Fatalf("%d %v %v", n, err, d.removed)
	}
}

func TestCleanImagesGoesOnPastARefusal(t *testing.T) {
	d := &fakeDocker{refuse: map[string]bool{panelRepo + ":a": true}, images: []map[string]any{
		dockerImage("sha256:a", []string{panelRepo + ":a"}, nil, nil), dockerImage("sha256:b", []string{panelRepo + ":b"}, nil, nil)}}
	n, err := cleanImages(housekeepingSystem(t, d), imageSet{repos: []string{panelRepo}})
	if n != 1 || err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("%d %v", n, err)
	}
}

// What the cleanup keeps must cover what an offline restore asks for.
func TestWantedImagesCoverTheOfflineRestore(t *testing.T) {
	const revision = "1d91160cd3700000000000000000000000000000"
	root := repoRoot(t)
	source, config := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "ansible"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"ansible/roles", "installer"} {
		if err := os.Symlink(filepath.Join(root, dir), filepath.Join(source, dir)); err != nil {
			t.Fatal(err)
		}
	}
	playbook, err := os.ReadFile(filepath.Join(root, vars.Playbook))
	if err != nil {
		t.Fatal(err)
	}
	sys := &engine.System{Root: t.TempDir(), Exec: engine.Host().Exec}
	files := map[string]string{
		filepath.Join(source, vars.Playbook):                    string(playbook),
		filepath.Join(source, ".easy-ha-proxy-source-revision"): "revision=" + revision + "\n",
		filepath.Join(config, "inventory.ini"):                  "[easy_ha_proxy]\nlocalhost ansible_connection=local\n",
		filepath.Join(config, "vars.yml"):                       "haproxy_admin_image: clllagob/haproxy-admin-ui:alpha\n",
		filepath.Join(config, "authelia.yml"):                   "authelia_enabled: true\nmail_relay_server: true\nmail_relay_image: registry.example/relay:3\n",
		sys.Path(nativeStagingDir + "/image.json"):              `{"image": "clllagob/haproxy-admin-ui:native-alpha-000000000000", "digest": "clllagob/haproxy-admin-ui@sha256:00"}`,
	}
	for _, name := range []string{"authelia_users_initial.yml", "websites.yml", "tcp.yml", "secrets.yml"} {
		files[filepath.Join(config, name)] = "{}\n"
	}
	for path, body := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := Context{SourceDir: source, ConfigDir: config, Sys: sys, Facts: testFacts}
	b, err := builder(ctx, Part{Name: "housekeeping", Role: "haproxy-admin"}, "")
	if err != nil {
		t.Fatal(err)
	}
	wanted, err := wantedImages(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	required, err := cli.OfflineRestoreRequiredImages(config, source)
	if err != nil {
		t.Fatal(err)
	}
	if len(required) != 5 {
		t.Fatalf("the offline restore asks for %v", required)
	}
	for ref := range required {
		if !slices.Contains(wanted.keep, shortRef(ref)) {
			t.Errorf("%s would be removed; kept: %v", ref, wanted.keep)
		}
	}
	for _, ref := range []string{"clllagob/haproxy-admin-ui:native-alpha-000000000000", "clllagob/haproxy-admin-ui@sha256:00"} {
		if !slices.Contains(wanted.keep, ref) {
			t.Errorf("the staged %s would be removed", ref)
		}
	}
}

func TestRepoOf(t *testing.T) {
	for ref, want := range map[string]string{
		"docker.io/library/redis:8": "redis", "localhost:5000/panel": "localhost:5000/panel",
		"localhost:5000/panel:go-alpha": "localhost:5000/panel", "a/b@sha256:00": "a/b", "a/b:1@sha256:00": "a/b",
	} {
		if got := repoOf(ref); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
}

func TestCleanAptRunsOnlyWithDownloads(t *testing.T) {
	var calls []string
	sys := &engine.System{Root: t.TempDir(), Exec: func(name string, args ...string) (string, int, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", 0, nil
	}}
	if n, err := cleanApt(sys); n != 0 || err != nil || len(calls) != 0 {
		t.Fatalf("%d %v %v", n, err, calls)
	}
	dir := sys.Path(aptArchives)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a_1_amd64.deb"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := cleanApt(sys); n != 1 || err != nil || !slices.Equal(calls, []string{"timeout --kill-after=10 " + commandLimit + " apt-get clean"}) {
		t.Fatalf("%d %v %v", n, err, calls)
	}
}

// A plan and a configuration-only run leave the disk alone.
func TestHousekeepingRunsOnlyAfterPullsAndInstalls(t *testing.T) {
	orig := pruneTransactions
	t.Cleanup(func() { pruneTransactions = orig })
	pruneTransactions = func() (int, error) { t.Fatal("pruned"); return 0, nil }
	ctx := Context{Sys: &engine.System{Exec: func(string, ...string) (string, int, error) { t.Fatal("ran a command"); return "", 0, nil }}}
	if lines := Housekeeping(ctx, engine.Plan, []string{"start"}); lines != nil {
		t.Fatal(lines)
	}
	if lines := Housekeeping(ctx, engine.Apply, []string{"config", "haproxy/config", "healthcheck/status"}); lines != nil {
		t.Fatal(lines)
	}
}
