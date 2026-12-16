package sopskeeper

import (
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	t.Run("validate_two_options", func(t *testing.T) {
		err := Options{EncryptedSuffix: "_e", UnencryptedSuffix: "_u"}.Validate()

		require.Error(t, err)
		assert.Equal(
			t,
			"cannot use more than one of encrypted_suffix, unencrypted_suffix, encrypted_regex, "+
				"unencrypted_regex, encrypted_comment_regex, or unencrypted_comment_regex for the same rule",
			err.Error(),
		)
	})

	t.Run("validate_single_option_ok", func(t *testing.T) {
		require.NoError(t, Options{EncryptedRegex: "^p$"}.Validate())
		require.NoError(t, Options{}.Validate())
	})

	regexFields := []struct {
		name string
		opts Options
	}{
		{"encrypted_regex", Options{EncryptedRegex: "("}},
		{"unencrypted_regex", Options{UnencryptedRegex: "("}},
		{"encrypted_comment_regex", Options{EncryptedCommentRegex: "("}},
		{"unencrypted_comment_regex", Options{UnencryptedCommentRegex: "("}},
	}
	for _, tt := range regexFields {
		t.Run("validate_invalid_"+tt.name, func(t *testing.T) {
			require.Error(t, tt.opts.Validate())
		})
	}

	t.Run("with_default_empty", func(t *testing.T) {
		got := Options{}.WithDefault()

		assert.Equal(t, "_unencrypted", got.UnencryptedSuffix)
	})

	t.Run("with_default_keeps_existing", func(t *testing.T) {
		in := Options{EncryptedRegex: "^p$"}

		assert.Equal(t, in, in.WithDefault())
	})

	selects := []struct {
		name string
		opts Options
		want bool
	}{
		{"encrypted_regex", Options{EncryptedRegex: "a"}, true},
		{"encrypted_suffix", Options{EncryptedSuffix: "a"}, true},
		{"encrypted_comment_regex", Options{EncryptedCommentRegex: "a"}, true},
		{"unencrypted_regex", Options{UnencryptedRegex: "a"}, false},
		{"unencrypted_suffix", Options{UnencryptedSuffix: "a"}, false},
		{"unencrypted_comment_regex", Options{UnencryptedCommentRegex: "a"}, false},
		{"none", Options{}, false},
	}
	for _, tt := range selects {
		t.Run("selects_what_to_encrypt_"+tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.opts.SelectsWhatToEncrypt())
		})
	}

	t.Run("metadata_roundtrip", func(t *testing.T) {
		in := Options{EncryptedRegex: "^p$"}
		var m sops.Metadata

		in.ApplyTo(&m)

		assert.Equal(t, "^p$", m.EncryptedRegex)
		assert.Equal(t, in, OptionsFromMetadata(m))
	})
}
