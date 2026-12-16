package sopskeeper

import (
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	t.Run("validate_two_options", func(t *testing.T) {
		err := encryptionOptions{EncryptedSuffix: "_e", UnencryptedSuffix: "_u"}.Validate()

		require.Error(t, err)
		assert.Equal(
			t,
			"cannot use more than one of encrypted_suffix, unencrypted_suffix, encrypted_regex, "+
				"unencrypted_regex, encrypted_comment_regex, or unencrypted_comment_regex for the same rule",
			err.Error(),
		)
	})

	t.Run("validate_single_option_ok", func(t *testing.T) {
		require.NoError(t, encryptionOptions{EncryptedRegex: "^p$"}.Validate())
		require.NoError(t, encryptionOptions{}.Validate())
	})

	regexFields := []struct {
		name string
		opts encryptionOptions
	}{
		{"encrypted_regex", encryptionOptions{EncryptedRegex: "("}},
		{"unencrypted_regex", encryptionOptions{UnencryptedRegex: "("}},
		{"encrypted_comment_regex", encryptionOptions{EncryptedCommentRegex: "("}},
		{"unencrypted_comment_regex", encryptionOptions{UnencryptedCommentRegex: "("}},
	}
	for _, tt := range regexFields {
		t.Run("validate_invalid_"+tt.name, func(t *testing.T) {
			require.Error(t, tt.opts.Validate())
		})
	}

	t.Run("with_default_empty", func(t *testing.T) {
		got := encryptionOptions{}.WithDefault()

		assert.Equal(t, "_unencrypted", got.UnencryptedSuffix)
	})

	t.Run("with_default_keeps_existing", func(t *testing.T) {
		in := encryptionOptions{EncryptedRegex: "^p$"}

		assert.Equal(t, in, in.WithDefault())
	})

	selects := []struct {
		name string
		opts encryptionOptions
		want bool
	}{
		{"encrypted_regex", encryptionOptions{EncryptedRegex: "a"}, true},
		{"encrypted_suffix", encryptionOptions{EncryptedSuffix: "a"}, true},
		{"encrypted_comment_regex", encryptionOptions{EncryptedCommentRegex: "a"}, true},
		{"unencrypted_regex", encryptionOptions{UnencryptedRegex: "a"}, false},
		{"unencrypted_suffix", encryptionOptions{UnencryptedSuffix: "a"}, false},
		{"unencrypted_comment_regex", encryptionOptions{UnencryptedCommentRegex: "a"}, false},
		{"none", encryptionOptions{}, false},
	}
	for _, tt := range selects {
		t.Run("selects_what_to_encrypt_"+tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.opts.SelectsWhatToEncrypt())
		})
	}

	t.Run("metadata_roundtrip", func(t *testing.T) {
		in := encryptionOptions{EncryptedRegex: "^p$"}
		var m sops.Metadata

		in.ApplyTo(&m)

		assert.Equal(t, "^p$", m.EncryptedRegex)
		assert.Equal(t, in, optionsFromMetadata(m))
	})
}
