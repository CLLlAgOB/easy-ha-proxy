package app

import (
	"strings"

	"easy-ha-proxy/panel/internal/difflib"
)

// MakeCfgHTMLDiff is make_cfg_html_diff.
func MakeCfgHTMLDiff(c *Ctx, serverCfg, renderedCfg string) string {
	from := pySplitlines(configForOperationalComparison(serverCfg))
	to := pySplitlines(configForOperationalComparison(renderedCfg))
	if len(from) == 0 && len(to) == 0 {
		return "<div class='mono notranslate' translate='no' data-i18n-skip>" + c.T("Both configurations are empty.") + "</div>"
	}
	table := difflib.HTMLTable(from, to, c.T("/etc/haproxy/haproxy.cfg (on server)"), c.T("haproxy.cfg (rendered from templates)"))
	return strings.Replace(table, `<table class="diff"`, `<table class="diff notranslate" translate="no" data-i18n-skip`, 1)
}
