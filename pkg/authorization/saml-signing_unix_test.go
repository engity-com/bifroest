//go:build !windows

package authorization

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
)

func TestSamlRejectsPubliclyReadableSPPrivateKeyWithoutRepair(t *testing.T) {
	verifier, _ := samlVerifierFixture(t)
	signer := samltest.New(t)
	verifier.conf.SigningCertificateFile, verifier.conf.SigningKeyFile = signer.WriteSigningPair(t)
	require.NoError(t, os.Chmod(verifier.conf.SigningKeyFile, 0644))
	_, err := NewSamlAuthorizer(t.Context(), verifier.flow, verifier.conf)
	require.ErrorContains(t, err, "protected SAML SP signing key")
	info, err := os.Stat(verifier.conf.SigningKeyFile)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0644), info.Mode().Perm())
}
