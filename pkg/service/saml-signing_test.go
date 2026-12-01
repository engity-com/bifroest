package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	bcrypto "github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestSamlSPKeyCannotReuseInitialSSHHostKey(t *testing.T) {
	conf := sessionRecordingTestConfiguration(t, t.TempDir())
	idp := samltest.New(t)
	idp.WriteMetadata(t)
	signer := samltest.New(t)
	auth := &configuration.AuthorizationSaml{}
	require.NoError(t, auth.SetDefaults())
	auth.EntityID = "https://app.example.org/sp"
	auth.IDPFile = idp.MetadataFile
	auth.MaxAuthenticationAge = common.DurationOf(time.Hour)
	auth.SigningCertificateFile, auth.SigningKeyFile = signer.WriteSigningPair(t)
	conf.Ssh.Keys.HostKeys = template.MustNewStrings(auth.SigningKeyFile)
	conf.Ssh.Keys.RsaRestriction = bcrypto.RsaRestrictionAtLeast2048Bits
	conf.Http = &configuration.Http{}
	require.NoError(t, conf.Http.SetDefaults())
	conf.Http.Enabled = configuration.HttpEnabled
	conf.Http.Domains = configuration.HttpDomains{"app.example.org"}
	conf.Http.Tls = &configuration.Tls{Dummy: true}
	conf.Flows[0].Authorization = configuration.Authorization{V: auth}
	svc, err := (&Service{Configuration: conf, Version: serviceTestVersion{}}).prepareContext(t.Context())
	if svc != nil {
		require.NoError(t, svc.Close())
	}
	require.ErrorContains(t, err, "SAML SP signing keys must be distinct")
}

func TestSamlSPKeyReservationAlsoProtectsTLSAndReloads(t *testing.T) {
	signer := samltest.New(t)
	certificate, keyFile := signer.WriteSigningPair(t)
	svc, _, _, _ := samlServiceFixture(t, func(conf *configuration.Configuration) {
		auth := conf.Flows[0].Authorization.V.(*configuration.AuthorizationSaml)
		auth.SigningCertificateFile, auth.SigningKeyFile = certificate, keyFile
	})
	require.ErrorContains(t, svc.resources.validateTLSKey(&signer.Key.PublicKey), "distinct from SAML")
	public, err := bcrypto.PublicKeyFromSdk(&signer.Key.PublicKey)
	require.NoError(t, err)
	svc.resources.keysMutex.Lock()
	require.Len(t, svc.resources.samlKeys[svc], 1)
	require.True(t, svc.resources.samlKeys[svc][0].IsEqualTo(public))
	svc.resources.keysMutex.Unlock()
	conf := svc.generation.snapshot.Configuration()
	conf.Flows[0].Title = "new generation"
	next, err := svc.prepareGeneration(t.Context(), conf)
	require.NoError(t, err)
	require.True(t, svc.runtime.discard(next.generation))
	runtimeResourcesWaitClosed(t, next)
	svc.resources.keysMutex.Lock()
	require.NotContains(t, svc.resources.samlKeys, next)
	require.Contains(t, svc.resources.samlKeys, svc)
	svc.resources.keysMutex.Unlock()
}
