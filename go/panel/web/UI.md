# Console UI

The server-rendered console uses local CSS, JavaScript and system fonts. It
does not require a frontend framework, a build step or a font CDN.

## Structure

- `templates/base.html` owns the sidebar, header, page actions and footer.
  Pages fill `header_title`, `header_buttons` and `content`. Page actions
  render inside the main content. Navigation is included once by the shell.
- `templates/_haproxy_nav.html` defines the navigation groups and the parent
  destinations for detail and edit pages. Keep its destination list aligned
  with the Flask routes. Administrative navigation follows `g.is_superadmin`;
  server-side access checks remain authoritative.
- `static/css/styles.css` owns theme tokens, the shell, shared components and
  small layout utilities. `static/css/pages.css` owns page-specific layouts
  and states. Both follow the declared CSS layer order. Add page rules to the
  `pages` layer and explicit utility overrides to `utilities`.
- `static/js/theme.js` applies the theme before CSS loads. It follows the OS
  until the user chooses a theme, and keeps the existing `theme` storage key.
  Storage is optional. Theme-aware charts use CSS variables for their colors.
- `static/js/nav.js` manages persisted disclosure groups and the mobile drawer.
  The drawer traps keyboard focus, makes the background inert and closes with
  Escape or a backdrop click. Native disclosure navigation also works without
  JavaScript.

## Conventions

Use the shared tokens for text, surfaces, borders and semantic status colors.
Keep status text or icons alongside colors. Use `hidden` for visibility state;
the shared reset deliberately makes it stronger than component display rules.
Keep wide data and editing tables inside a scrolling wrapper, rather than
letting the whole page scroll horizontally. Menus inside a table expand in
the row so the table's scrolling boundary cannot clip their actions.

Keep IDs, field names, action values and `data-*` bindings stable when changing
markup: the existing scripts and forms depend on them. Decorative inline CSS
and template-local style blocks have been removed. Dynamic geometry, chart
colors and progress widths may still be set by scripts.

## Verification

Run the Python regression suite, JavaScript behavior tests and ESLint. The
shell tests cover role visibility, safe account text, current edit-page
navigation and placement of page actions. Theme behavior tests cover the OS
default, saved choices and unavailable storage.

For visual changes, inspect light and dark themes at desktop and phone widths.
Exercise the drawer with Tab, Shift+Tab and Escape; resize while it is open;
check long tables, confirmation cancellation, conditional form sections and
populated charts. Also check empty and unavailable states. Shared static URLs
already include content versions, so updated styles do not need a manual cache
version. The HAProxy statistics frame continues to display HAProxy's own UI.

The dashboard uses two independent columns and bounded list regions. Address
filters survive data refreshes; its bans-only API view avoids reading unused
error tables. Invalidate both table caches when changing a ban. Keep the SVG
histogram fill rules and icon stroke rules: verify computed colors with real
bars and populated service rows, as empty fixtures cannot expose a lost rule.

Monitoring charts share a cursor by timestamp, including when bucket sizes or
SVG viewBox scaling differ. Hover updates the visible lines' legend readings;
leaving restores period summaries. Gaps stay missing. Pointer work is limited
to one animation frame and uses cached data. Automatic refresh pauses during
inspection or drag selection; a manual view change clears the cursor. Verify
linked cursors, null readings, touch inspection, drag zoom and full screen in
both themes, with populated charts.

## Simple mode

A superadmin can switch between the simple and the advanced layout with the
control in the header. The choice is kept per person in
`/var/lib/haproxy-admin/ui-preferences.json`; someone who never chose gets
`panel_default_ui_mode` from vars.yml, which only a new installation writes
(`simple`), so gateways installed earlier keep the advanced pages. Switching
changes nothing on the gateway.

The simple pages (`simple_*.html`, `static/js/simple.js`) are a view over the
same configuration. The publish and site forms also offer the backend sets
that hold addresses: a site on a set keeps the set's name and its own port,
and the set supplies the servers; the page checks the set's first primary
address the way it checks a typed one. A simple save edits the raw site entry
in place and keeps every field it does not show; a site with features the
simple pages do not offer (several servers typed by hand, passthrough, client
certificates, an address list, a hand-written sign-in rule) is shown as configured by hand and
those parts stay read-only there. The server decides this, not the page: the
sign-in rule is rewritten only when the access or its level changes, always
with its groups, and never when it cannot be read. A save that leaves out
`access` or `two_factor` keeps them. Access is one of three choices: everyone,
any address signed in on the access page (`zero_trust`), or only after sign-in.
The middle one is offered once a working access page exists (an `access_gate`
site, not paused, with sign-in on); a site already behind the access page
keeps showing it. Zero trust together with sign-in has no simple choice and
stays with the advanced editor. The Access page sets up the access page in one
step, as publishing does for a site, with `access.<root_domain>` suggested. `_haproxy_nav.html` hands the sidebar to
`_simple_nav.html` in simple mode, so the shell still includes one navigation.

Every simple change is put into effect at once through the same confirmable
transaction as the configuration page. The browser confirms automatically as
soon as it reaches the panel through the candidate configuration, which is the
check the advanced page asks a person to make; otherwise the gateway rolls the
change back by itself. A transaction left pending by a closed tab is finished
by the next simple page.
