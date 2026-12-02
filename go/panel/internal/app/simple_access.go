package app

// The simple "Access" page: the people who may sign in to closed sites, with
// the three things one does with them -- add, new password, remove.

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"regexp"
	"strings"
	"unicode/utf8"
)

var simpleUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

const simpleMinPassword = 10

func simpleIsAdmin(groups any) bool {
	list, _ := pycompat.AsList(groups)
	for _, g := range list {
		if s := pyStr(g); s == "superadmin" || s == "admins" {
			return true
		}
	}
	return false
}

func (a *App) registerSimpleAccess() {
	a.Handle("simple.access", func(c *Ctx) error {
		if err := c.simpleDenied(); err != nil {
			return err
		}
		users, _, errV := a.Deps.GetAutheliaUsers()
		for _, u := range users {
			m := asMapOr(u)
			m.Set("admin", simpleIsAdmin(m.Value("groups")))
			m.Set("me", strings.EqualFold(pycompat.OrStr(m.Value("username")), c.User()))
		}
		cv, _ := haproxy.LoadYAML(a.Deps.ConfigYAML)
		portal := ""
		if cv != nil {
			if d := pycompat.OrStr(cv.Value("aut_domain")); d != "" {
				portal = "https://" + d + "/settings"
			}
		}
		return c.Render("simple_access.html", map[string]any{
			"users": users, "error": errV, "message": c.QueryStr("msg"), "failed": c.QueryStr("failed") != "",
			"portal": portal, "min_password": simpleMinPassword,
		})
	})

	a.Handle("simple.access_action", func(c *Ctx) error {
		if err := c.simpleDenied(); err != nil {
			return err
		}
		back := func(msg string, failed bool) error {
			args := []any{"msg", msg}
			if failed {
				args = append(args, "failed", "1")
			}
			return c.Redirect(c.URLFor("simple.access", args...), 303)
		}
		username := c.FormStrip("username")
		password, _ := c.Form("password")
		switch c.FormStrip("action") {
		case "add":
			displayname := c.FormStrip("displayname")
			email := c.FormStrip("email")
			switch {
			case !simpleUsernameRe.MatchString(username):
				return back("The sign-in name may contain Latin letters, digits and . _ @ - (up to 64 characters).", true)
			case displayname == "":
				return back("Enter the person's name.", true)
			case !strings.Contains(email, "@"):
				return back("Enter the person's email address: Authelia sends sign-in codes there.", true)
			case utf8.RuneCountInString(password) < simpleMinPassword:
				return back("The password must be at least 10 characters long.", true)
			}
			groups := []any{}
			if c.FormStr("admin") != "" {
				groups = []any{"superadmin"}
			}
			fields := pycompat.NewMap("displayname", displayname, "email", email, "disabled", false, "groups", groups)
			if e := a.Deps.usersdWrite("create", username, fields, password, true); e != "" {
				c.RecordRequest("user.create", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
				return back("The person could not be added: "+e, true)
			}
			after := pycompat.CopyMap(fields)
			after.Set("password", "set")
			c.RecordRequest("user.create", AuditEntry{ObjectType: "user", ObjectID: username, Summary: AuditSummarize(pycompat.NewMap(), after)})
			return back("The person was added. Tell them the sign-in name and the password.", false)
		case "password":
			if utf8.RuneCountInString(password) < simpleMinPassword {
				return back("The password must be at least 10 characters long.", true)
			}
			user, e := a.Deps.GetAutheliaUser(username)
			if e != "" {
				return back("The person was not found: "+e, true)
			}
			fields := pycompat.NewMap("displayname", user.Value("displayname"), "email", user.Value("email"),
				"disabled", user.Value("disabled"), "groups", user.Value("groups"))
			if e := a.Deps.usersdWrite("update", username, fields, password, true); e != "" {
				c.RecordRequest("user.update", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
				return back("The password could not be changed: "+e, true)
			}
			c.RecordRequest("user.update", AuditEntry{ObjectType: "user", ObjectID: username, Summary: "password: changed"})
			return back("The password was changed.", false)
		case "delete":
			if strings.EqualFold(username, c.User()) {
				return back("You cannot remove yourself.", true)
			}
			if e := a.Deps.deleteAutheliaUser(username); e != "" {
				c.RecordRequest("user.delete", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
				return back("The person could not be removed: "+e, true)
			}
			c.RecordRequest("user.delete", AuditEntry{ObjectType: "user", ObjectID: username})
			return back("The person was removed.", false)
		}
		return Abort(400, "")
	})

	a.Handle("simple.system", func(c *Ctx) error {
		if err := c.simpleDenied(); err != nil {
			return err
		}
		cv, _ := haproxy.LoadYAML(a.Deps.ConfigYAML)
		portal := ""
		if cv != nil {
			if d := pycompat.OrStr(cv.Value("aut_domain")); d != "" {
				portal = "https://" + d + "/settings"
			}
		}
		return c.Render("simple_system.html", map[string]any{"portal": portal})
	})
}
