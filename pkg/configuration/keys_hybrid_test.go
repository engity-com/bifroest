package configuration

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestMldsa44Ed25519RestrictionConfiguration(t *testing.T) {
	var defaults Keys
	require.NoError(t, yaml.Unmarshal([]byte("{}"), &defaults))
	require.Equal(t, crypto.Mldsa44Ed25519RestrictionAll, defaults.Mldsa44Ed25519Restriction)

	var keys Keys
	require.NoError(t, yaml.Unmarshal([]byte("mldsa44Ed25519Restriction: all"), &keys))
	require.True(t, keys.IsEqualTo(defaults))
	require.NoError(t, yaml.Unmarshal([]byte("mldsa44Ed25519Restriction: none"), &keys))
	require.Equal(t, crypto.Mldsa44Ed25519RestrictionNone, keys.Mldsa44Ed25519Restriction)
	require.False(t, keys.IsEqualTo(defaults))

	encoded, err := yaml.Marshal(keys)
	require.NoError(t, err)
	var restored Keys
	require.NoError(t, yaml.Unmarshal(encoded, &restored))
	require.True(t, restored.IsEqualTo(keys))
	require.ErrorContains(t, yaml.Unmarshal([]byte("mldsa44Ed25519Restriction: invalid"), &restored), "illegal ML-DSA-44/Ed25519 key restriction")
}

func TestMldsa44Ed25519RestrictionKeyPolicy(t *testing.T) {
	hybrid := newHybridKeyForPolicyTest(t)
	classic, err := (crypto.KeyRequirement{Type: crypto.KeyTypeEd25519}).GenerateKey(nil)
	require.NoError(t, err)

	var keys Keys
	require.NoError(t, keys.SetDefaults())
	for _, key := range []any{
		hybrid,
		hybrid.PublicKey(),
		hybrid.ToSdk(),
		hybrid.PublicKey().ToSdk(),
		hybrid.ToSsh(),
		hybrid.PublicKey().ToSsh(),
		&gossh.Certificate{Key: hybrid.PublicKey().ToSsh(), SignatureKey: classic.PublicKey().ToSsh()},
		&gossh.Certificate{Key: classic.PublicKey().ToSsh(), SignatureKey: hybrid.PublicKey().ToSsh()},
	} {
		keys.Mldsa44Ed25519Restriction = crypto.DefaultMldsa44Ed25519Restriction
		allowed, err := keys.KeyAllowed(key)
		require.NoError(t, err)
		require.True(t, allowed)

		keys.Mldsa44Ed25519Restriction = crypto.Mldsa44Ed25519RestrictionNone
		allowed, err = keys.KeyAllowed(key)
		require.NoError(t, err)
		require.False(t, allowed)
	}

	allowed, err := keys.KeyAllowed(classic.PublicKey().ToSsh())
	require.NoError(t, err)
	require.True(t, allowed, "the hybrid restriction must not affect regular Ed25519 keys")

	keys.Mldsa44Ed25519Restriction = crypto.DefaultMldsa44Ed25519Restriction
	keys.Ed25519Restriction = crypto.Ed25519RestrictionNone
	allowed, err = keys.KeyAllowed(&gossh.Certificate{Key: hybrid.PublicKey().ToSsh(), SignatureKey: classic.PublicKey().ToSsh()})
	require.NoError(t, err)
	require.False(t, allowed, "the classical certificate authority must still pass its own key policy")
}

func TestMldsa44Ed25519RestrictionAlsoAppliesToHostKeys(t *testing.T) {
	hybrid := newHybridKeyForPolicyTest(t)
	dir := t.TempDir()
	conventionalPath, hybridPath := filepath.Join(dir, "host"), filepath.Join(dir, "hybrid")
	var conf Configuration
	require.NoError(t, conf.SetDefaults())
	conf.Ssh.Keys.HostKeys = template.MustNewStrings(conventionalPath, hybridPath)

	conventional, err := crypto.EnsureKeyFile(conventionalPath, &crypto.KeyRequirement{Type: crypto.KeyTypeEd25519}, nil)
	require.NoError(t, err)

	var encoded bytes.Buffer
	require.NoError(t, crypto.WriteSshPrivateKey(hybrid, &encoded))
	require.NoError(t, os.WriteFile(hybridPath, encoded.Bytes(), 0o600))
	signers, paths, err := EnsureHostPrivateKeysWithPaths(&conf)
	require.NoError(t, err)
	require.Equal(t, []string{conventionalPath, hybridPath}, paths)
	require.Len(t, signers, 2)
	require.True(t, signers[0].PublicKey().IsEqualTo(conventional.PublicKey()))
	require.True(t, signers[1].PublicKey().IsEqualTo(hybrid.PublicKey()))

	conf.Ssh.Keys.Mldsa44Ed25519Restriction = crypto.Mldsa44Ed25519RestrictionNone
	_, _, err = EnsureHostPrivateKeysWithPaths(&conf)
	require.ErrorContains(t, err, strconv.Quote(hybridPath))
	require.ErrorContains(t, err, "not allowed by restrictions")
}

func newHybridKeyForPolicyTest(t *testing.T) crypto.PrivateKey {
	t.Helper()
	key, err := gossh.GenerateCompositeKey(gossh.KeyAlgoMLDSA44Ed25519)
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("hybrid SSH keys are unavailable in this build")
	}
	require.NoError(t, err)
	wrapped, err := crypto.PrivateKeyFromSdk(key)
	require.NoError(t, err)
	return wrapped
}
