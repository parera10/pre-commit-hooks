package sopskeeper

import (
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptionOptions_Validate(t *testing.T) {
	tests := []struct {
		name    string
		opts    encryptionOptions
		wantErr string // empty for none; "any" for an error of the regex package
	}{
		{
			name: "two_options",
			opts: encryptionOptions{EncryptedSuffix: "_e", UnencryptedSuffix: "_u"},
			wantErr: "cannot use more than one of encrypted_suffix, unencrypted_suffix, encrypted_regex, " +
				"unencrypted_regex, encrypted_comment_regex, or unencrypted_comment_regex for the same rule",
		},
		{name: "single_option", opts: encryptionOptions{EncryptedRegex: "^p$"}},
		{name: "no_option", opts: encryptionOptions{}},
		{name: "invalid_encrypted_regex", opts: encryptionOptions{EncryptedRegex: "("}, wantErr: "any"},
		{name: "invalid_unencrypted_regex", opts: encryptionOptions{UnencryptedRegex: "("}, wantErr: "any"},
		{name: "invalid_encrypted_comment_regex", opts: encryptionOptions{EncryptedCommentRegex: "("}, wantErr: "any"},
		{name: "invalid_unencrypted_comment_regex", opts: encryptionOptions{UnencryptedCommentRegex: "("}, wantErr: "any"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.opts.Validate()

			switch tt.wantErr {
			case "":
				require.NoError(t, err)
			case "any":
				require.Error(t, err)
			default:
				require.EqualError(t, err, tt.wantErr)
			}
		})
	}
}

func TestEncryptionOptions_WithDefault(t *testing.T) {
	tests := []struct {
		name string
		opts encryptionOptions
		want encryptionOptions
	}{
		{name: "empty", opts: encryptionOptions{}, want: encryptionOptions{UnencryptedSuffix: "_unencrypted"}},
		{name: "keeps_existing", opts: encryptionOptions{EncryptedRegex: "^p$"}, want: encryptionOptions{EncryptedRegex: "^p$"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, tt.opts.WithDefault())
		})
	}
}

func TestEncryptionOptions_SelectsWhatToEncrypt(t *testing.T) {
	tests := []struct {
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
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, tt.opts.SelectsWhatToEncrypt())
		})
	}
}

// TestEncryptionOptions_ApplyTo also covers optionsFromMetadata, which reads
// back what ApplyTo writes.
func TestEncryptionOptions_ApplyTo(t *testing.T) {
	t.Parallel()
	in := encryptionOptions{EncryptedRegex: "^p$"}
	var m sops.Metadata

	in.ApplyTo(&m)

	assert.Equal(t, "^p$", m.EncryptedRegex)
	assert.Equal(t, in, optionsFromMetadata(m))
}
