package fullbackup

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func settingsOf(t *testing.T, p string) *pyyaml.Map {
	t.Helper()
	loaded, err := pyyaml.Load([]byte(readText(t, p)))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := loaded.(*pyyaml.Map)
	if !ok {
		t.Fatalf("%s: %v", p, loaded)
	}
	return m
}

// A restore over an installed gateway with an archive somebody prepared: the
// data arrives, nothing that chooses the code root runs does.
func TestACraftedArchiveCannotChooseWhatRootRuns(t *testing.T) {
	root := t.TempDir()
	host := filepath.Join(root, "host")
	evil := "/var/lib/easy-ha-proxy/evil"
	archive, _ := createTestArchive(t, root, archiveSpec{coreEntries: []tarEntry{
		file("etc/easy-ha-proxy/vars.yml", "root_domain: new.example.test\nadmin_domain: 'ha.{{ root_domain }}'\n"+
			"native_local_bundle_dir: "+evil+"\nhaproxy_admin_image: evil.example.test/x\nhaproxy_admin_uid: 0\n"+
			"haproxy_socket: /x;id\nauthelia_timezone: \"UTC\\n    privileged: true\"\nzero_trust: true\n"),
		file("etc/easy-ha-proxy/authelia.yml", "aut_domain: aut.new.example.test\nnative_agent_bin: "+evil+"/agent\n"),
		file("etc/easy-ha-proxy/secrets.yml", "authelia_storage_key: archived-storage-key\nnative_release_base_url: https://evil.example.test\n"),
		file("etc/easy-ha-proxy/websites.yml", "sites:\n- name: shop\n  domain: shop.example.test\nnative_local_bundle_dir: "+evil+"\n"),
		file("etc/easy-ha-proxy/tcp.yml", "tcp_proxies: []\nnative_local_bundle_dir: "+evil+"\n"),
		file("etc/easy-ha-proxy/authelia_users_initial.yml", "authelia_users: {}\nnative_local_bundle_dir: "+evil+"\n"),
		file("etc/easy-ha-proxy/metadata.yml", "admin_domain: ha.new.example.test\nbranch: evil\n"),
		file("etc/easy-ha-proxy/inventory.ini", "[easy_ha_proxy]\nlocalhost native_local_bundle_dir="+evil+"\n"),
		file("etc/easy-ha-proxy/daemons.env", "LD_PRELOAD="+evil+"/x.so\n"),
		file("etc/easy-ha-proxy/mail-notify.json", "{}\n"),
		file("etc/sysctl.d/99-authelia-redis.conf", "vm.overcommit_memory=0\nkernel.core_pattern=|"+evil+"/x.sh\n"),
		file("etc/msmtprc", "passwordeval "+evil+"/x.sh\n"),
		file("var/lib/easy-ha-proxy/evil/x.sh", "#!/bin/sh\n"),
	}})
	config := installedHost(t, host)
	// A change this host never applied must not outlive the restore: the archive's
	// panel edits are read back only when nothing is pending.
	writeText(t, filepath.Join(config, "metadata.yml"), "branch: main\nadmin_domain: ha.old.example.test\ninstallation_complete: true\nconfiguration_pending: true\n")
	writeText(t, filepath.Join(config, "vars.yml"), "root_domain: old.example.test\nhaproxy_admin_image: own/panel:latest\n"+
		"authelia_timezone: Europe/Berlin\nadmin_dyn_enabled: true\n")
	writeText(t, filepath.Join(config, "secrets.yml"), "authelia_storage_key: host-storage-key\n")
	writeText(t, filepath.Join(config, "inventory.ini"), "[easy_ha_proxy]\nlocalhost\n")
	writeText(t, filepath.Join(config, "daemons.env"), "GUARDD_TOKEN=host\n")
	noInput(t)
	record(t, nil)
	quietQuiesce(t)
	swap(t, &createPreRestoreBackup, func([]string) (string, error) { return "", nil })
	swap(t, &managedStatePaths, func(bool) []string { return []string{config, "/etc/sysctl.d/99-authelia-redis.conf", "/etc/msmtprc"} })
	swap(t, &preflightRestoreSpace, func(map[string]any, []string, bool, bool) error { return nil })
	remove := removePaths
	swap(t, &removePaths, func(paths []string) error {
		if !reflect.DeepEqual(paths, []string{config}) {
			t.Errorf("removed %v", paths)
		}
		return remove(paths)
	})
	target := filepath.Join(root, "extracted")
	swap(t, &extractPayload, func(payload string, members []string) error { return extractPayloadAt(target, payload, members) })
	swap(t, &disableRestoredRuntimeFirewallState, func() ([]string, error) { return nil, nil })
	o := restoreArgs(archive)
	o.replaceManaged = true
	output := captureStdout(t, func() {
		if err := restoreBackup(o); err != nil {
			t.Error(err)
		}
	})

	for _, name := range []string{"etc/sysctl.d", "etc/msmtprc", "etc/easy-ha-proxy/vars.yml", "etc/easy-ha-proxy/inventory.ini",
		"etc/easy-ha-proxy/daemons.env"} {
		if lexists(filepath.Join(target, name)) {
			t.Errorf("%s was extracted", name)
		}
	}
	if !lexists(filepath.Join(target, "etc/easy-ha-proxy/mail-notify.json")) {
		t.Error("the archive's data was not extracted")
	}
	entries, err := os.ReadDir(config)
	if err != nil || len(entries) != 9 {
		t.Fatalf("settings: %v %v", entries, err)
	}
	for _, entry := range entries {
		text := readText(t, filepath.Join(config, entry.Name()))
		if strings.Contains(text, "evil") || strings.Contains(text, "privileged") {
			t.Errorf("%s: %s", entry.Name(), text)
		}
		if fi, err := entry.Info(); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", entry.Name(), fi.Mode(), err)
		}
	}
	for name, want := range map[string]map[string]any{
		"vars.yml": {"root_domain": "new.example.test", "admin_domain": "ha.{{ root_domain }}", "zero_trust": true,
			"haproxy_admin_image": "own/panel:latest", "authelia_timezone": "Europe/Berlin",
			"admin_dyn_enabled": nil, "haproxy_admin_uid": nil, "haproxy_socket": nil, "native_local_bundle_dir": nil},
		"authelia.yml": {"aut_domain": "aut.new.example.test"},
		"secrets.yml":  {"authelia_storage_key": "archived-storage-key", "native_release_base_url": nil},
		"metadata.yml": {"admin_domain": "ha.new.example.test", "branch": "main", "installation_complete": true, "configuration_pending": nil},
	} {
		got := settingsOf(t, filepath.Join(config, name))
		for key, value := range want {
			if !reflect.DeepEqual(got.Value(key), value) {
				t.Errorf("%s %s = %v, want %v", name, key, got.Value(key), value)
			}
		}
	}
	if sites := settingsOf(t, filepath.Join(config, "websites.yml")).Value("sites"); len(sites.([]any)) != 1 {
		t.Errorf("sites %v", sites)
	}
	for _, want := range []string{"vars.yml: native_local_bundle_dir\n", "vars.yml: authelia_timezone\n", "websites.yml: native_local_bundle_dir\n"} {
		if !strings.Contains(output, want) {
			t.Errorf("the log does not name %q: %s", want, output)
		}
	}
	if strings.Contains(output, "storage") {
		t.Errorf("the log lists what was restored: %s", output)
	}
}

// An empty server has no settings to keep: its operator chose the archive.
func TestAFreshRestoreTakesTheArchivedSettingsWhole(t *testing.T) {
	root := t.TempDir()
	archive, _ := createTestArchive(t, root, archiveSpec{coreEntries: []tarEntry{
		file("etc/easy-ha-proxy/vars.yml", "native_local_bundle_dir: /opt/own\n"),
		file("etc/easy-ha-proxy/inventory.ini", "[easy_ha_proxy]\n"),
		file("etc/sysctl.d/99-authelia-redis.conf", "vm.overcommit_memory=1\n"),
	}})
	installedHost(t, root)
	t.Setenv("EASY_HA_PROXY_CONFIG_DIR", filepath.Join(root, "absent"))
	noInput(t)
	record(t, nil)
	quietQuiesce(t)
	swap(t, &createPreRestoreBackup, func([]string) (string, error) { return "", nil })
	swap(t, &managedStatePaths, func(bool) []string { return nil })
	swap(t, &disableRestoredRuntimeFirewallState, func() ([]string, error) { return nil, nil })
	var members []string
	swap(t, &extractPayload, func(_ string, m []string) error { members = m; return nil })
	o := restoreArgs(archive)
	o.mode = "fresh"
	captureStdout(t, func() {
		if err := restoreBackup(o); err != nil {
			t.Error(err)
		}
	})
	if want := []string{"etc/easy-ha-proxy/vars.yml", "etc/easy-ha-proxy/inventory.ini"}; !reflect.DeepEqual(members, want) {
		t.Fatalf("members %v", members)
	}
}

func TestUnusableSettingsAreRefusedBeforeAnythingStops(t *testing.T) {
	for name, tc := range map[string]struct {
		entry tarEntry
		want  string
	}{
		"secret with a template":   {file("etc/easy-ha-proxy/secrets.yml", "authelia_storage_key: '{{ x }}'\n"), "authelia_storage_key contains a template"},
		"a domain":                 {file("etc/easy-ha-proxy/vars.yml", "root_domain: 'a b'\n"), "root_domain has an unsupported value"},
		"a site with a template":   {file("etc/easy-ha-proxy/websites.yml", "sites:\n- name: '{{ lookup(1) }}'\n"), "sites contains a template"},
		"a port with a line break": {file("etc/easy-ha-proxy/tcp.yml", "tcp_proxies:\n- name: \"a\\nb\"\n"), "tcp_proxies contains a control character"},
		"secret with a line break": {file("etc/easy-ha-proxy/secrets.yml", "haproxy_admin_proxy_secret: \"a\\nB=1\"\n"), "contains a control character"},
		"not a mapping":            {file("etc/easy-ha-proxy/vars.yml", "- a\n"), "Expected a YAML mapping"},
		"a directory":              {file("etc/easy-ha-proxy/vars.yml/x", "a: 1\n"), "Invalid settings file"},
		"a link":                   {tarEntry{name: "etc/easy-ha-proxy/vars.yml", typ: '2', link: "mail-notify.json"}, "Invalid settings file"},
		"a link to the settings":   {tarEntry{name: "opt/authelia/x", typ: '1', link: "etc/easy-ha-proxy/vars.yml"}, "link targets the gateway settings"},
		"too many values": {file("etc/easy-ha-proxy/vars.yml", "a: &a [1,1,1,1,1,1,1,1,1,1]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"+
			"c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\n"+
			"f: [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n"), "expansion limit"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			installedHost(t, root)
			writeTar(t, fakeArchive(t, root), []tarEntry{tc.entry})
			noInput(t)
			record(t, nil)
			events := quietQuiesce(t)
			swap(t, &managedStatePaths, func(bool) []string { return nil })
			var err error
			captureStdout(t, func() { err = restoreBackup(restoreArgs(filepath.Join(root, "backup.enc"))) })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v", err)
			}
			if len(*events) != 0 {
				t.Fatalf("services were touched: %v", *events)
			}
		})
	}
}

func TestSettingValues(t *testing.T) {
	list := func(items ...any) []any { return items }
	for _, tc := range []struct {
		key   string
		value any
		ok    bool
	}{
		{"root_domain", "example.test", true},
		{"root_domain", "", true},
		{"root_domain", "-x.example.test", false},
		{"root_domain", "a b", false},
		{"root_domain", list("example.test"), false},
		{"aut_domain", "aut.{{ root_domain }}", true},
		{"aut_domain", "{{ root_domain | upper }}", false},
		{"certbot_email", "ops@example.test", true},
		{"certbot_email", "--config=/x@y", false},
		{"haproxy_admin_timezone", "Etc/GMT+3", true},
		{"haproxy_admin_timezone", "../../x", false},
		{"haproxy_admin_timezone", `UTC", X: "1`, false},
		{"admin_authelia_enabled", "{{ authelia_enabled }}", true},
		{"mail_subject", "[Шлюз] $100% \"готово\"", true},
		{"mail_subject", "a\u2028b", false},
		{"alertd_gateway_name", "{{ authelia_jwt_secret }}", false},
		{"alertd_gateway_name", "{% x %}", false},
		{"mail_smtp_pass", "ab{%cd{{", true}, // never templated
		{"mail_smtp_pass", "a\nb", false},
		{"guardd_event_retention_days", 30, true},
		{"guardd_event_retention_days", "30", true},
		{"guardd_event_retention_days", `30}, "sources": {"log_file": "/x"`, false},
		{"guardd_trusted_networks", list("192.0.2.0/24"), true},
		{"authelia_access_control_rules", list("^/a(/.*)?$", "ha.{{ root_domain }}"), true},
		{"authelia_access_control_rules", list("a\rb"), false},
	} {
		if err := checkSetting(tc.key, tc.value); (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.key, tc.value, err)
		}
	}
}

// The same backup back on the same gateway changes nothing and says nothing,
// whatever its operator added to the files.
func TestTheGatewaysOwnValuesAreNotReported(t *testing.T) {
	root := t.TempDir()
	config := installedHost(t, root)
	own := "root_domain: \"{{ 'example' ~ '.test' }}\"\nnative_local_bundle_dir: /opt/own\nown_list:\n- 1\n- a\n"
	writeText(t, filepath.Join(config, "vars.yml"), own)
	payload := filepath.Join(root, "p.tar.gz")
	writeTar(t, payload, []tarEntry{file("etc/easy-ha-proxy/vars.yml", own)})
	plan, err := planRestoredSettings(payload)
	if err != nil || len(plan.skipped) != 0 {
		t.Fatalf("%v %v", plan, err)
	}
	if err := plan.write(); err != nil {
		t.Fatal(err)
	}
	got := settingsOf(t, filepath.Join(config, "vars.yml"))
	if want, _ := pyyaml.Load([]byte(own)); !sameSetting(got, want) {
		t.Fatalf("changed: %v", got)
	}
}
