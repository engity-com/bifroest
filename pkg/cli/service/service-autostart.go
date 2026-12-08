package service

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

func parseLaunchdEnabled(output, label string) (bool, error) {
	if !strings.Contains(output, "disabled services = {") || !strings.Contains(output, "}") {
		return false, fmt.Errorf("unexpected launchctl print-disabled response")
	}
	pattern := regexp.MustCompile(`(?m)^\s*"` + regexp.QuoteMeta(label) + `"\s*=>\s*([^\r\n]+)$`)
	matches := pattern.FindAllStringSubmatch(output, -1)
	if len(matches) > 1 {
		return false, fmt.Errorf("duplicate launchd autostart override")
	}
	if len(matches) == 1 {
		value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(matches[0][1]), ";"))
		// launchctl has emitted both disabled booleans and literal states.
		switch value {
		case "false", "enabled":
			return true, nil
		case "true", "disabled":
			return false, nil
		default:
			return false, fmt.Errorf("invalid launchd disabled override %q", value)
		}
	}
	// Our generated plist has no Disabled key: no override means enabled.
	return true, nil
}

// launchd cannot bootstrap a disabled label. Temporarily grant start
// permission, then restore the autostart policy without unloading the job.
func startWithLaunchdPolicy(enabled bool, setEnabled func(bool) error, start func() error) (err error) {
	if !enabled {
		defer func() { err = errors.Join(err, setEnabled(false)) }()
		if err := setEnabled(true); err != nil {
			return err
		}
	}
	return start()
}
