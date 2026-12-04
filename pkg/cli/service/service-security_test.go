package service

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDarwinServiceOwnershipAcceptsExistingRootOnlyObjectsWithoutRequiringWheel(t *testing.T) {
	for _, test := range []struct {
		name                string
		uid, gid            uint32
		mode, forbidden     os.FileMode
		requireWheel, valid bool
	}{
		{"reported-root-admin-directory", 0, 80, 0700, 0022, true, true},
		{"root-admin-private-file", 0, 80, 0600, 0137, true, true},
		{"root-admin-private-marker", 0, 80, 0600, 0177, true, true},
		{"root-wheel-shared-directory", 0, 0, 0750, 0022, true, true},
		{"root-wheel-configuration", 0, 0, 0640, 0137, true, true},
		{"non-root-private-directory", 501, 80, 0700, 0022, true, false},
		{"admin-group-readable", 0, 80, 0750, 0022, true, false},
		{"admin-group-readable-file", 0, 80, 0640, 0137, true, false},
		{"admin-world-readable", 0, 80, 0704, 0022, true, false},
		{"group-writable-wheel", 0, 0, 0770, 0022, true, false},
		{"world-writable", 0, 0, 0702, 0022, true, false},
		{"forbidden-owner-execute", 0, 80, 0700, 0137, true, false},
		{"unchanged-secure-ancestor-policy", 0, 80, 0755, 0022, false, true},
		{"unsafe-ancestor", 0, 80, 0775, 0022, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.valid, darwinServiceOwnershipAndModeSecure(
				test.uid, test.gid, test.mode, test.forbidden, test.requireWheel))
		})
	}
}
