package contract

import (
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/jinja"
)

// A value interpolated into a root unit's Environment="VAR=value" must not be
// able to end the assignment and inject another environment variable (say
// LD_PRELOAD) into the daemon. The panel cannot currently carry these keys
// into the managed config (the sync allowlist excludes them), so the escape
// is the render-boundary defense that keeps that invariant local.
func TestSystemdEnvironmentEscapesHostileValues(t *testing.T) {
	src := read(t, "ansible/roles/authelia/templates/authelia-usersd.service.j2")
	env := jinja.NewEnvironment(nil)
	env.Autoescape = false
	env.TrimBlocks = true
	env.StrictUndefined = true
	jinja.AddAnsibleFilters(env)
	tmpl, err := env.FromString("usersd", src)
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]any{
		"authelia_log_reader_group":    "haproxy",
		"authelia_users_file":          "/opt/authelia/users_database.yml",
		"authelia_users_socket":        "/run/easy-ha-proxy/authelia-usersd.sock",
		"authelia_docker_compose_file": "/opt/easy-ha-proxy/authelia/docker-compose.yml",
		"authelia_config_path":         "/opt/authelia/configuration.yml",
		"authelia_container_name":      `authelia" LD_PRELOAD="/tmp/evil.so`,
	}
	out, err := env.RenderTemplate(tmpl, vars)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `AUTHELIA_CONTAINER_NAME=authelia" `) {
		t.Fatalf("a double quote ended the Environment assignment:\n%s", out)
	}
	if !strings.Contains(out, `Environment="AUTHELIA_CONTAINER_NAME=authelia\" LD_PRELOAD=\"/tmp/evil.so"`) {
		t.Fatalf("the hostile value is not C-escaped:\n%s", out)
	}

	vars["authelia_container_name"] = "authelia"
	out, err = env.RenderTemplate(tmpl, vars)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `Environment="AUTHELIA_CONTAINER_NAME=authelia"`) {
		t.Fatalf("a plain value must render unchanged:\n%s", out)
	}
}
