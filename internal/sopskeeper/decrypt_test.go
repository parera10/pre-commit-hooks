package sopskeeper

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/logging"
	"github.com/getsops/sops/v3/pgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecryptFile(t *testing.T) {
	const (
		plain  = "token: s3cret\nuser: app\n"
		secret = "s3cret"
	)

	tests := []struct {
		name        string
		format      formats.Format
		plain       string
		opts        encryptionOptions
		edit        func(t *testing.T, data []byte) []byte
		whole       bool
		wantSecrets []secretItem
		notValues   []string
	}{
		{
			name: "whole_yaml", format: formats.Yaml, plain: plain, whole: true,
			wantSecrets: []secretItem{{Path: "token", Value: secret}, {Path: "user", Value: "app"}},
		},
		{
			name: "partial_regex", format: formats.Yaml, plain: plain,
			opts:        encryptionOptions{EncryptedRegex: "^token$"},
			wantSecrets: []secretItem{{Path: "token", Value: secret}},
		},
		{
			name: "partial_comment", format: formats.Yaml, plain: "# secret\n# hunter2\n" + "a: b\n",
			opts:        encryptionOptions{EncryptedCommentRegex: "^ secret"},
			wantSecrets: []secretItem{{Path: "", Comment: true, Value: " hunter2"}, {Path: "a", Value: "b"}},
		},
		{
			name: "binary", format: formats.Binary, plain: "raw\x00bytes", whole: true,
			wantSecrets: []secretItem{{Path: "data", Value: "raw\x00bytes"}},
		},
		{
			name: "hand_edited_value_passes_through", format: formats.Yaml, plain: plain, whole: true,
			edit: func(t *testing.T, data []byte) []byte {
				t.Helper()
				return replaceNthEncrypted(t, data, 0, "plain")
			},
			wantSecrets: []secretItem{{Path: "user", Value: "app"}},
			notValues:   []string{"plain"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, identity := encryptFixtureKey(t, tt.format, []byte(tt.plain), tt.opts)
			if tt.edit != nil {
				data = tt.edit(t, data)
			}
			useSopsKey(t, identity)

			loaded, ok := loadEncrypted(map[formats.Format]string{formats.Yaml: "a.yaml", formats.Binary: "a.bin"}[tt.format], data)
			require.True(t, ok)

			got, err := decryptFile("a", loaded, sopsDecryptionOrder)
			require.NoError(t, err)
			assert.Equal(t, tt.whole, got.Whole)
			assert.Equal(t, tt.format, got.Format)
			assert.Equal(t, tt.wantSecrets, got.Secrets)
			for _, item := range got.Secrets {
				assert.NotContains(t, tt.notValues, item.Value)
			}
		})
	}

	t.Run("no_key", func(t *testing.T) {
		data, _ := encryptFixtureKey(t, formats.Yaml, []byte(plain), encryptionOptions{})
		useSopsKey(t, "")

		loaded, ok := loadEncrypted("a.yaml", data)
		require.True(t, ok)

		_, err := decryptFile("a.yaml", loaded, sopsDecryptionOrder)
		require.Error(t, err)
		assert.True(t, errors.Is(err, errCannotDecrypt))
		assert.Equal(t, "a.yaml: cannot decrypt it", err.Error())
		assert.NotContains(t, err.Error(), secret)
		assert.NotContains(t, err.Error(), "app")
	})
}

// TestDecryptFileDecryptionOrder decrypts a file whose key group lists a PGP
// key before the age key that holds the data key. A fake gpg records whether
// sops tried the PGP key: like sops decrypt, the hook tries age first unless
// SOPS_DECRYPTION_ORDER says otherwise.
func TestDecryptFileDecryptionOrder(t *testing.T) {
	tests := []struct {
		name      string
		order     string
		wantTried bool
	}{
		{name: "sops_default", order: "", wantTried: false},
		{name: "pgp_first", order: "pgp,age", wantTried: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, identity := encryptFixtureKey(t, formats.Yaml, []byte("token: s3cret\n"), encryptionOptions{})
			useSopsKey(t, identity)
			marker := filepath.Join(t.TempDir(), "gpg-ran")
			fakeGPG := filepath.Join(t.TempDir(), "gpg")
			require.NoError(t, os.WriteFile(fakeGPG, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 1\n"), 0o700))
			t.Setenv("SOPS_GPG_EXEC", fakeGPG)
			loaded, ok := loadEncrypted("a.yaml", data)
			require.True(t, ok)
			pgpKey := pgp.NewMasterKeyFromFingerprint("0000000000000000000000000000000000000000")
			pgpKey.EncryptedKey = "-----BEGIN PGP MESSAGE-----\n\n-----END PGP MESSAGE-----\n"
			group := loaded.Tree.Metadata.KeyGroups[0]
			loaded.Tree.Metadata.KeyGroups[0] = append(sops.KeyGroup{pgpKey}, group...)
			order, err := parseDecryptionOrder(tt.order)
			require.NoError(t, err)

			_, err = decryptFile("a.yaml", loaded, order)

			require.NoError(t, err)
			_, statErr := os.Stat(marker)
			assert.Equal(t, tt.wantTried, statErr == nil)
		})
	}
}

func TestParseDecryptionOrder(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    []string
		wantErr string
	}{
		{name: "unset_is_sops_default", value: "", want: []string{"age", "pgp"}},
		{name: "one_type", value: "age", want: []string{"age"}},
		{name: "kept_in_order", value: "pgp,age,azure_kv", want: []string{"pgp", "age", "azure_kv"}},
		{name: "duplicate", value: "age,pgp,age", wantErr: `SOPS_DECRYPTION_ORDER: duplicate decryption key type "age"`},
		{name: "duplicate_later", value: "pgp,age,pgp", wantErr: `SOPS_DECRYPTION_ORDER: duplicate decryption key type "pgp"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseDecryptionOrder(tt.value)

			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDecryptFileMovedComment(t *testing.T) {
	const hidden = "hunter2"

	data, identity := encryptFixtureKey(t, formats.Yaml, []byte("# secret\n# "+hidden+"\nm:\n  x: y\nn:\n  z: w\n"),
		encryptionOptions{EncryptedCommentRegex: "^ secret"})
	useSopsKey(t, identity)

	// Move both comments into the branch of "n": the encrypted one's
	// additional data no longer matches its path, so sops cannot decrypt it.
	loaded, ok := loadEncrypted("a.yaml", data)
	require.True(t, ok)
	top := loaded.Tree.Branches[0]
	require.Len(t, top, 4)
	moved := slices.Clone(top[:2])
	for i, item := range top {
		if item.Key == "n" {
			inner, isBranch := item.Value.(sops.TreeBranch)
			require.True(t, isBranch)
			top[i].Value = slices.Concat(moved, inner)
		}
	}
	loaded.Tree.Branches[0] = top[2:]

	_, err := decryptFile("a.yaml", loaded, sopsDecryptionOrder)
	require.ErrorIs(t, err, errCannotDecrypt)
	assert.NotContains(t, err.Error(), "ENC[")
}

// TestSopsLoggersSilenced checks that no sops logger writes anywhere: logrus
// keeps the os.Stderr it saw when the logger was made, so swapping os.Stderr
// in a test would not catch a leak.
func TestSopsLoggersSilenced(t *testing.T) {
	require.NotEmpty(t, logging.Loggers)
	for name, logger := range logging.Loggers {
		assert.Equal(t, io.Discard, logger.Out, name)
	}
}

func TestDecryptFileListComment(t *testing.T) {
	data, identity := encryptFixtureKey(t, formats.Yaml, []byte("l:\n  - a\n  - b\n"), encryptionOptions{})
	data = []byte(strings.Replace(string(data), "    - ENC", "    # added by hand\n    - ENC", 1))
	useSopsKey(t, identity)

	loaded, ok := loadEncrypted("a.yaml", data)
	require.True(t, ok)
	got, err := decryptFile("a.yaml", loaded, sopsDecryptionOrder)
	require.NoError(t, err)

	list, isList := got.Branches[0][0].Value.([]any)
	require.True(t, isList)
	require.Len(t, list, 3)
	assert.Equal(t, sops.Comment{Value: " added by hand"}, list[0])
	assert.Equal(t, "a", list[1])
}
