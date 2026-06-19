//go:build !android && !ios

package loadjson

import "path/filepath"

func GetLogPath() string {
	return filepath.Join("logs", "App.log")
}
