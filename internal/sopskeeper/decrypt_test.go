package sopskeeper

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/logging"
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
		opts        Options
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
			opts:        Options{EncryptedRegex: "^token$"},
			wantSecrets: []secretItem{{Path: "token", Value: secret}},
		},
		{
			name: "partial_comment", format: formats.Yaml, plain: "# secret\n# hunter2\n" + "a: b\n",
			opts:        Options{EncryptedCommentRegex: "^ secret"},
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

			loaded, ok := LoadEncrypted(map[formats.Format]string{formats.Yaml: "a.yaml", formats.Binary: "a.bin"}[tt.format], data)
			require.True(t, ok)

			got, err := decryptFile("a", loaded)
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
		data, _ := encryptFixtureKey(t, formats.Yaml, []byte(plain), Options{})
		useSopsKey(t, "")

		loaded, ok := LoadEncrypted("a.yaml", data)
		require.True(t, ok)

		_, err := decryptFile("a.yaml", loaded)
		require.Error(t, err)
		assert.True(t, errors.Is(err, errCannotDecrypt))
		assert.Equal(t, "a.yaml: cannot decrypt it", err.Error())
		assert.NotContains(t, err.Error(), secret)
		assert.NotContains(t, err.Error(), "app")
	})
}

func TestDecryptFileMovedComment(t *testing.T) {
	const hidden = "hunter2"

	data, identity := encryptFixtureKey(t, formats.Yaml, []byte("# secret\n# "+hidden+"\nm:\n  x: y\nn:\n  z: w\n"),
		Options{EncryptedCommentRegex: "^ secret"})
	useSopsKey(t, identity)

	// Move both comments into the branch of "n": the encrypted one's
	// additional data no longer matches its path, so sops cannot decrypt it.
	loaded, ok := LoadEncrypted("a.yaml", data)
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

	_, err := decryptFile("a.yaml", loaded)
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
	data, identity := encryptFixtureKey(t, formats.Yaml, []byte("l:\n  - a\n  - b\n"), Options{})
	data = []byte(strings.Replace(string(data), "    - ENC", "    # added by hand\n    - ENC", 1))
	useSopsKey(t, identity)

	loaded, ok := LoadEncrypted("a.yaml", data)
	require.True(t, ok)
	got, err := decryptFile("a.yaml", loaded)
	require.NoError(t, err)

	list, isList := got.Branches[0][0].Value.([]any)
	require.True(t, isList)
	require.Len(t, list, 3)
	assert.Equal(t, sops.Comment{Value: " added by hand"}, list[0])
	assert.Equal(t, "a", list[1])
}
