//go:build android || ios

package loadjson

import (
	"os"
	"path/filepath"
)

func GetLogPath() string {
	return filepath.Join(os.TempDir(), "App.log")
}
