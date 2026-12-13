package sopskeeper

import (
	"cmp"
	"regexp"
	"strings"
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var anyEncryptedValue = regexp.MustCompile(`ENC\[[^\]]*\]`)

// replaceNthEncrypted swaps the nth (0-based) ENC[...] value of data for
// replacement, simulating a value added by hand.
func replaceNthEncrypted(t *testing.T, data []byte, n int, replacement string) []byte {
	t.Helper()

	locs := anyEncryptedValue.FindAllIndex(data, -1)
	require.Greater(t, len(locs), n)
	loc := locs[n]
	return []byte(string(data[:loc[0]]) + replacement + string(data[loc[1]:]))
}

func loadYAMLBranches(t *testing.T, data []byte) (sops.TreeBranches, Options) {
	t.Helper()

	tree, err := storeFor(formats.Yaml).LoadEncryptedFile(data)
	require.NoError(t, err)
	return tree.Branches, OptionsFromMetadata(tree.Metadata)
}

func loadPlainBranches(t *testing.T, plain string) sops.TreeBranches {
	t.Helper()

	branches, err := storeFor(formats.Yaml).LoadPlainFile([]byte(plain))
	require.NoError(t, err)
	return branches
}

func TestPlaintextFindings(t *testing.T) {
	const secretKey = "token"

	encrypted := func(t *testing.T, plain string, opts Options) []byte {
		t.Helper()
		return encryptFixture(t, formats.Yaml, []byte(plain), opts)
	}

	plainOf := func(t *testing.T, format formats.Format, plain string) sops.TreeBranches {
		t.Helper()
		branches, err := storeFor(format).LoadPlainFile([]byte(plain))
		require.NoError(t, err)
		return branches
	}

	tests := []struct {
		name     string
		format   formats.Format // YAML when zero (Binary): binary files are never walked
		branches func(t *testing.T) (sops.TreeBranches, Options)
		mode     SpyMode
		want     []Finding
	}{
		{
			name: "clean_encrypted_file",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadYAMLBranches(t, encrypted(t, "db:\n  token: plain-value\n  user: x\n", Options{}))
			},
			mode: OnlyPlaintext,
			want: []Finding{},
		},
		{
			name: "empty_values_left_by_sops",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := encrypted(t, "token: plain-value\nempty: \"\"\nnothing:\n#\nlist: []\n", Options{})
				return loadYAMLBranches(t, out)
			},
			mode: OnlyPlaintext,
			want: []Finding{},
		},
		{
			name: "empty_value_everything_mode",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "empty: \"\"\ntoken: x\n#\nother: y\n"), Options{EncryptedRegex: "^(empty|token)$"}
			},
			mode: Everything,
			want: []Finding{{Path: "token"}},
		},
		{
			name: "hand_added_value",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := encrypted(t, "db:\n  token: plain-value\n  user: x\n", Options{EncryptedRegex: "^token$"})
				return loadYAMLBranches(t, replaceNthEncrypted(t, out, 0, "plain-value"))
			},
			mode: OnlyPlaintext,
			want: []Finding{{Path: "db:token"}},
		},
		{
			name: "hand_typed_encrypted_prefix",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := encrypted(t, "db:\n  token: plain-value\n  user: x\n", Options{})
				return loadYAMLBranches(t, replaceNthEncrypted(t, out, 0, "ENC[AES256_GCM,S3CRET]"))
			},
			mode: OnlyPlaintext,
			want: []Finding{{Path: "db:token"}},
		},
		{
			name: "non_string_value",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := encrypted(t, "name: x\n", Options{})
				return loadYAMLBranches(t, append([]byte("port: 5432\nenabled: true\n"), out...))
			},
			mode: OnlyPlaintext,
			want: []Finding{{Path: "port"}, {Path: "enabled"}},
		},
		{
			name: "plaintext_comment",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := string(encrypted(t, "token: plain-value\n", Options{}))
				out = strings.Replace(out, "token:", "# secreto\ntoken:", 1)
				return loadYAMLBranches(t, []byte(out))
			},
			mode: OnlyPlaintext,
			want: []Finding{{Path: "", Comment: true}},
		},
		{
			name: "multi_document_yaml",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				out := encrypted(t, "token: first\n---\ntoken: second\n", Options{})
				branches, _ := loadYAMLBranches(t, out)
				require.Len(t, branches, 2)
				return loadYAMLBranches(t, replaceNthEncrypted(t, out, 2, "second"))
			},
			mode: OnlyPlaintext,
			want: []Finding{{Path: secretKey}},
		},
		{
			name: "list_items",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "secrets:\n  - a\n  - b\nother: c\n"), Options{EncryptedRegex: "^secrets$"}
			},
			mode: Everything,
			want: []Finding{{Path: "secrets"}, {Path: "secrets"}},
		},
		{
			name: "unencrypted_comment_regex_no_panic",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "# nosecret here\na: 1\n# other\nb: x\n"), Options{UnencryptedCommentRegex: `^\s*nosecret`}
			},
			mode: Everything,
			want: nil, // only the absence of a panic and an error is asserted
		},
		{
			name: "option_encrypted_suffix",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "api_secret: a\npublic: b\n"), Options{EncryptedSuffix: "_secret"}
			},
			mode: Everything,
			want: []Finding{{Path: "api_secret"}},
		},
		{
			name: "option_unencrypted_suffix",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "api_secret: a\npublic_unencrypted: b\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "api_secret"}},
		},
		{
			name: "option_encrypted_regex",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "api_secret: a\npublic: b\n"), Options{EncryptedRegex: "^api_"}
			},
			mode: Everything,
			want: []Finding{{Path: "api_secret"}},
		},
		{
			name: "option_unencrypted_regex",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "api_secret: a\ntoken: c\npublic: b\n"), Options{UnencryptedRegex: "^public$"}
			},
			mode: Everything,
			want: []Finding{{Path: "api_secret"}, {Path: "token"}},
		},
		{
			name: "option_encrypted_comment_regex",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "a: x\n# sops:enc\nb: y\n"), Options{EncryptedCommentRegex: `^\s*sops:enc`}
			},
			mode: Everything,
			want: []Finding{{Path: "b"}},
		},
		{
			name: "printable_key_segments_kept",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "db-1:\n  api.key_2: a\n"), Options{EncryptedRegex: "^api"}
			},
			mode: Everything,
			want: []Finding{{Path: "db-1:api.key_2"}},
		},
		{
			name: "key_with_space_replaced",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "db:\n  \"token S3CRET\": a\n"), Options{EncryptedRegex: "^token"}
			},
			mode: Everything,
			want: []Finding{{Path: "db:" + unprintableKey}},
		},
		{
			name: "key_with_colon_replaced_whole",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "db:\n  \"token:S3CRET\": a\n"), Options{EncryptedRegex: "^token"}
			},
			mode: Everything,
			want: []Finding{{Path: "db:" + unprintableKey}},
		},
		{
			name: "key_of_64_characters_kept",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "token"+strings.Repeat("x", 59)+": a\n"), Options{EncryptedRegex: "^token"}
			},
			mode: Everything,
			want: []Finding{{Path: "token" + strings.Repeat("x", 59)}},
		},
		{
			name: "key_longer_than_64_characters_replaced",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "token"+strings.Repeat("x", 60)+": a\n"), Options{EncryptedRegex: "^token"}
			},
			mode: Everything,
			want: []Finding{{Path: unprintableKey}},
		},
		{
			name: "under_unprintable_key",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "\"a b\":\n  # note\n  c: x\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: unprintableKey, Comment: true}, {Path: unprintableKey + ":c"}},
		},
		{
			name: "token_shaped_key_replaced",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "db:\n  aB3dE6gH9jK2mN5p: a\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "db:" + unprintableKey}},
		},
		{
			name: "token_shaped_key_of_15_characters_kept",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "aB3dE6gH9jK2mN5: a\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "aB3dE6gH9jK2mN5"}},
		},
		{
			name: "long_mixed_names_with_separators_kept",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "AWS_SECRET_ACCESS_KEY2: a\nkubernetesVersion-1: b\nimage.tag.v2Release: c\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "AWS_SECRET_ACCESS_KEY2"}, {Path: "kubernetesVersion-1"}, {Path: "image.tag.v2Release"}},
		},
		{
			name:   "dotenv_value_starting_with_equals_replaced",
			format: formats.Dotenv,
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return plainOf(t, formats.Dotenv, "abcdefgh==\nAPP=x\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: unprintableKey}, {Path: "APP"}},
		},
		{
			name:   "ini_value_starting_with_equals_replaced",
			format: formats.Ini,
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return plainOf(t, formats.Ini, "[s]\nabcdefgh==\napp = x\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "s:" + unprintableKey}, {Path: "s:app"}},
		},
		{
			// In YAML the value is not what is left of a split line.
			name: "yaml_value_starting_with_equals_kept",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "abcdefgh: \"=\"\n"), Options{UnencryptedSuffix: "_unencrypted"}
			},
			mode: Everything,
			want: []Finding{{Path: "abcdefgh"}},
		},
		{
			name: "option_unencrypted_comment_regex",
			branches: func(t *testing.T) (sops.TreeBranches, Options) {
				return loadPlainBranches(t, "a: x\n# nosecret\nb: y\n"), Options{UnencryptedCommentRegex: `^\s*nosecret`}
			},
			mode: Everything,
			want: []Finding{{Path: "a"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			branches, opts := tt.branches(t)

			var got []Finding
			var err error
			require.NotPanics(t, func() {
				got, err = PlaintextFindings(branches, opts, tt.mode, cmp.Or(tt.format, formats.Yaml))
			})
			require.NoError(t, err)
			if tt.want != nil {
				assert.ElementsMatch(t, tt.want, got)
			}
		})
	}
}
