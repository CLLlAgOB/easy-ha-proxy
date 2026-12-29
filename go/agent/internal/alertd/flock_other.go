//go:build !unix

package alertd

import (
	"context"
	"os"
)

func lockFileShared(_ context.Context, _ *os.File) error { return nil }
func unlockFile(_ *os.File)                              {}
