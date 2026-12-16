package sopskeeper

import (
	"os"
	"slices"
	"testing"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/cmd/sops/common"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sopsDecryptionOrder is the order sops decrypt uses when
// SOPS_DECRYPTION_ORDER is not set.
var sopsDecryptionOrder = slices.Clone(sops.DefaultDecryptionOrder)

// encryptFixture encrypts plain with sops and a throwaway age key generated
// for the call, so no key material lives in the repository.
func encryptFixture(t *testing.T, format formats.Format, plain []byte, opts encryptionOptions) []byte {
	t.Helper()

	out, _ := encryptFixtureKey(t, format, plain, opts)
	return out
}

// encryptFixtureKey is encryptFixture that also returns the age identity
// (the secret key) that decrypts the result.
func encryptFixtureKey(t *testing.T, format formats.Format, plain []byte, opts encryptionOptions) ([]byte, string) {
	t.Helper()

	identity, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	masterKey, err := sopsage.MasterKeyFromRecipient(identity.Recipient().String())
	require.NoError(t, err)

	store := storeFor(format)
	branches, err := store.LoadPlainFile(plain)
	require.NoError(t, err)

	metadata := sops.Metadata{
		KeyGroups: []sops.KeyGroup{{keys.MasterKey(masterKey)}},
		Version:   "3.13.3",
	}
	if format != formats.Binary {
		opts.WithDefault().ApplyTo(&metadata)
	}
	tree := sops.Tree{Branches: branches, Metadata: metadata}

	dataKey, errs := tree.GenerateDataKey()
	require.Empty(t, errs)

	err = common.EncryptTree(common.EncryptTreeOpts{
		Tree:    &tree,
		Cipher:  aes.NewCipher(),
		DataKey: dataKey,
	})
	require.NoError(t, err)

	out, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	return out, identity.String()
}

// useSopsKey makes sops find only identity for the test: the home and config
// directories are temporary, so no key of the developer (age keys file, ssh
// keys) can be picked up, and the age variables that point elsewhere are
// unset. An empty identity leaves sops with no key at all.
func useSopsKey(t *testing.T, identity string) {
	t.Helper()

	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, name := range []string{
		"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD",
		"SOPS_AGE_SSH_PRIVATE_KEY_FILE", "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
	} {
		// t.Setenv first so the original value is restored after the test.
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	if identity != "" {
		t.Setenv("SOPS_AGE_KEY", identity)
	}
}

func TestEncryptFixture(t *testing.T) {
	const (
		key    = "pass" + "word"
		secret = "hunter2"
	)

	tests := []struct {
		name   string
		format formats.Format
		plain  string
	}{
		{name: "yaml", format: formats.Yaml, plain: key + ": " + secret + "\n"},
		{name: "json", format: formats.Json, plain: `{"` + key + `": "` + secret + `"}`},
		{name: "dotenv", format: formats.Dotenv, plain: key + "=" + secret + "\n"},
		{name: "ini", format: formats.Ini, plain: "[main]\n" + key + " = " + secret + "\n"},
		{name: "binary", format: formats.Binary, plain: secret},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			out := encryptFixture(t, tt.format, []byte(tt.plain), encryptionOptions{EncryptedRegex: "^" + key + "$"})

			tree, err := storeFor(tt.format).LoadEncryptedFile(out)
			require.NoError(t, err)
			assert.NotEmpty(t, tree.Metadata.Version)
			assert.NotEmpty(t, tree.Metadata.MessageAuthenticationCode)
			assert.NotContains(t, string(out), secret)
		})
	}
}
