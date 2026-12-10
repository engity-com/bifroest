//go:build !without_pam && (darwin || (linux && cgo))

package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestPamServiceKeepsExplicitOverridesAndRejectsPaths(t *testing.T) {
	for _, service := range []string{"", "login", "remote", "sshd", "custom-profile"} {
		var conf AuthorizationLocal
		require.NoError(t, yaml.Unmarshal([]byte("type: local\npamService: "+`"`+service+`"`+"\n"), &conf))
		require.Equal(t, service, conf.PamService)
	}
	for _, service := range []string{"../sshd", "/etc/pam.d/sshd", "bad name"} {
		var conf AuthorizationLocal
		require.ErrorContains(t, yaml.Unmarshal([]byte("type: local\npamService: "+service+"\n"), &conf), "invalid PAM service")
	}
	var conf AuthorizationLocal
	require.NoError(t, yaml.Unmarshal([]byte("type: local\n"), &conf))
	require.Equal(t, DefaultAuthorizationLocalPamService, conf.PamService)
}
