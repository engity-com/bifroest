//go:build unix && (without_pam || (linux && !cgo) || (!linux && !darwin))

package configuration

import "testing"

func TestDefaultAuthorizationLocalWithoutPamRemainsEmpty(t *testing.T) {
	if DefaultAuthorizationLocalPamService != "" {
		t.Fatal("non-PAM builds must not select a PAM service", DefaultAuthorizationLocalPamService)
	}
}
