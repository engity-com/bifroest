package service

import (
	"errors"
	"reflect"
	"testing"
)

func TestLaunchdAutostartOverrides(t *testing.T) {
	for _, test := range []struct {
		output  string
		enabled bool
	}{
		{"disabled services = {\n}\n", true},
		{"disabled services = {\n \"com.engity.bifroest\" => true\n}", false},
		{"disabled services = {\n \"com.engity.bifroest\" => false\n}", true},
		{"disabled services = {\n \"com.engity.bifroest\" => enabled\n}", true},
		{"disabled services = {\n \"com.engity.bifroest\" => disabled\n}", false},
		{"disabled services = {\r\n\t\"com.engity.bifroest\" => enabled;\r\n}\r\n", true},
		{"disabled services = {\n \"com.engity.bifroest\" => disabled;\n}", false},
		{"disabled services = {\n \"com.engity.bifroest.other\" => true\n}", true},
		{"disabled services = {\n \"com.engity.bifroest.other\" => disabled\n}", true},
	} {
		enabled, err := parseLaunchdEnabled(test.output, "com.engity.bifroest")
		if err != nil || enabled != test.enabled {
			t.Fatal(test, enabled, err)
		}
	}
}

func TestLaunchdAutostartRejectsUnknownAndDuplicateOverrides(t *testing.T) {
	for _, output := range []string{
		"unexpected output",
		"disabled services = {\n",
		"disabled services = {\n \"com.engity.bifroest\" => unknown\n}",
		"disabled services = {\n \"com.engity.bifroest\" => enabled extra\n}",
		"disabled services = {\n \"com.engity.bifroest\" => enabled\n \"com.engity.bifroest\" => disabled\n}",
		"disabled services = {\n \"com.engity.bifroest\" => false\n \"com.engity.bifroest\" => enabled\n}",
	} {
		if _, err := parseLaunchdEnabled(output, "com.engity.bifroest"); err == nil {
			t.Fatal("unrecognized or ambiguous output accepted", output)
		}
	}
}

func TestManualLaunchdStartRestoresDisabledPolicyEvenOnFailure(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, fail := range []bool{false, true} {
			var changes []bool
			running := false
			err := startWithLaunchdPolicy(enabled, func(value bool) error { changes = append(changes, value); return nil }, func() error {
				running = true
				if fail {
					return errors.New("injected startup failure")
				}
				return nil
			})
			if (err != nil) != fail || !running {
				t.Fatal(err, running)
			}
			if !enabled && !reflect.DeepEqual(changes, []bool{true, false}) {
				t.Fatal(changes)
			}
			if enabled && len(changes) != 0 {
				t.Fatal("manual startup changed enabled policy", changes)
			}
		}
	}
}
