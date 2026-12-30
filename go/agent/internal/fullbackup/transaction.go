package fullbackup

import (
	"encoding/json"
	"fmt"
	"os"
)

// configTransaction is where controld keeps an HAProxy change it has not
// finished.
var configTransaction = "/var/lib/easy-ha-proxy/haproxy-config-guard/transaction.json"

// setAsideTransaction takes an unfinished HAProxy change out of controld's
// sight. When it starts, controld ends such a change by putting back the files
// from before it, which would replace the restored ones. The returned function
// puts the change back for a restore that is itself rolled back.
func setAsideTransaction() (func() error, error) {
	nothing := func() error { return nil }
	raw, err := os.ReadFile(configTransaction)
	if os.IsNotExist(err) {
		return nothing, nil
	}
	if err != nil {
		return nothing, err
	}
	var change struct {
		State string `json:"state"`
	}
	if json.Unmarshal(raw, &change) == nil && (change.State == "confirmed" || change.State == "rolled_back") {
		return nothing, nil
	}
	aside := configTransaction + ".superseded"
	if err := os.Rename(configTransaction, aside); err != nil {
		return nothing, err
	}
	fmt.Println("An unfinished HAProxy configuration change was set aside: the restored configuration replaces it.")
	return func() error { return os.Rename(aside, configTransaction) }, nil
}
