//go:build linux && cgo && !without_pam

package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultAuthorizationLocalPamService(t *testing.T) {
	require.Equal(t, "bifroest", DefaultAuthorizationLocalPamService)
}
