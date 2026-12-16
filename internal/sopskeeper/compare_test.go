package sopskeeper

import (
	"strings"
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainTree stands in for a decrypted tree.
func plainTree(t *testing.T, format formats.Format, plain string) decryptedFile {
	t.Helper()
	branches, err := storeFor(format).LoadPlainFile([]byte(plain))
	require.NoError(t, err)
	return decryptedFile{Format: format, Whole: true, Branches: branches}
}

// envelope is the decrypted tree of a file that sops encrypted as binary but
// that a structured store read: a single data item with the whole text.
func envelope(format formats.Format, text string) decryptedFile {
	return decryptedFile{
		Format: format, Whole: true,
		Branches: sops.TreeBranches{{sops.TreeItem{Key: "data", Value: text}}},
	}
}

func version(commit string, format formats.Format, data string) plainVersion {
	return plainVersion{Path: "old/path", Commit: commit, Format: format, Data: []byte(data)}
}

func TestWholeMatch(t *testing.T) {
	binary := decryptedFile{
		Format: formats.Binary, Whole: true,
		Secrets: []secretItem{{Path: "data", Value: "raw\x00bytes"}},
	}
	tests := []struct {
		name     string
		d        decryptedFile
		versions []plainVersion
		want     string // commit of the match, empty for none
	}{
		{"binary_identical", binary, []plainVersion{version("aaaaaaa", formats.Binary, "raw\x00bytes")}, "aaaaaaa"},
		{"binary_one_byte_changed", binary, []plainVersion{version("aaaaaaa", formats.Binary, "raw\x00byteX")}, ""},
		{
			"binary_envelope_under_json_name", envelope(formats.Json, "{\"k\": \"v\"}\n"),
			[]plainVersion{version("aaaaaaa", formats.Json, "{\"k\": \"v\"}\n")}, "aaaaaaa",
		},
		{
			"binary_envelope_under_yaml_name", envelope(formats.Yaml, "k: v\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "k: v\n")}, "aaaaaaa",
		},
		{
			"binary_envelope_changed", envelope(formats.Yaml, "k: v\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "k: w\n")}, "",
		},
		{
			"structured_data_key_still_by_pairs", envelope(formats.Yaml, "v"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "data: v\n")}, "aaaaaaa",
		},
		{
			"yaml_other_key_order", plainTree(t, formats.Yaml, "a: 1\nb:\n  c: x\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "b:\n  c: x\na: 1\n")}, "aaaaaaa",
		},
		{
			"yaml_value_changed", plainTree(t, formats.Yaml, "a: 1\nb: x\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "a: 1\nb: y\n")}, "",
		},
		{
			"yaml_comments_ignored", plainTree(t, formats.Yaml, "# one\na: 1\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "# two\na: 1\n")}, "aaaaaaa",
		},
		{
			"yaml_list_items_indexed", plainTree(t, formats.Yaml, "l: [a, b]\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "l: [b, a]\n")}, "",
		},
		{
			"unloadable_different_from_emitted", plainTree(t, formats.Yaml, "a: 1\n"),
			[]plainVersion{version("aaaaaaa", formats.Yaml, "a: [")}, "",
		},
		{
			"first_of_several", plainTree(t, formats.Json, `{"a": 1}`),
			[]plainVersion{
				version("aaaaaaa", formats.Json, `{"a": 2}`),
				version("bbbbbbb", formats.Json, `{"a":1}`),
				version("ccccccc", formats.Json, `{"a": 1}`),
			}, "bbbbbbb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := wholeMatch(tt.d, tt.versions)
			assert.Equal(t, tt.want != "", ok)
			assert.Equal(t, tt.want, got.Commit)
		})
	}

	t.Run("unloadable_version_byte_for_byte_with_emitted", func(t *testing.T) {
		d := plainTree(t, formats.Yaml, "a: 1\n")
		emitted, err := storeFor(formats.Yaml).EmitPlainFile(d.Branches)
		require.NoError(t, err)
		// The emitted text is valid YAML, so it loads: use a format it does
		// not load in, to reach the byte comparison.
		v := plainVersion{Commit: "aaaaaaa", Format: formats.Json, Data: emitted}
		got, ok := wholeMatch(d, []plainVersion{v})
		assert.True(t, ok)
		assert.Equal(t, "aaaaaaa", got.Commit)

		v.Data = append([]byte("x"), emitted...)
		_, ok = wholeMatch(d, []plainVersion{v})
		assert.False(t, ok)
	})
}

func TestPartialLeaks(t *testing.T) {
	secret := func(value string) decryptedFile {
		return decryptedFile{Format: formats.Yaml, Secrets: []secretItem{{Path: "token", Value: value}}}
	}
	commentSecret := decryptedFile{
		Format: formats.Yaml, Secrets: []secretItem{{Path: "", Comment: true, Value: " hunter2"}},
	}
	tests := []struct {
		name     string
		d        decryptedFile
		versions []plainVersion
		want     string // commit of the reported version, empty for none
	}{
		{"value_under_another_key", secret("s3cret"), []plainVersion{version("aaaaaaa", formats.Yaml, "other: s3cret\n")}, "aaaaaaa"},
		{"value_in_a_comment", secret("s3cret"), []plainVersion{version("aaaaaaa", formats.Yaml, "# s3cret\na: b\n")}, "aaaaaaa"},
		{"secret_comment_in_a_value", commentSecret, []plainVersion{version("aaaaaaa", formats.Yaml, "a: hunter2\n")}, "aaaaaaa"},
		{"number_against_string", secret("1234"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: \"1234\"\n")}, "aaaaaaa"},
		{"string_against_number", secret("1234"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: 1234\n")}, "aaaaaaa"},
		{"rotated_value", secret("s3cret"), []plainVersion{version("aaaaaaa", formats.Yaml, "token: old\n")}, ""},
		{"empty_value", secret(""), []plainVersion{version("aaaaaaa", formats.Yaml, "a: \"\"\n")}, ""},
		{"whitespace_value_against_empty_scalar", secret(" "), []plainVersion{version("aaaaaaa", formats.Yaml, "a: \"\"\n")}, ""},
		{"whitespace_value_against_bare_comment", secret(" "), []plainVersion{version("aaaaaaa", formats.Yaml, "#\na: b\n")}, ""},
		{"whitespace_value_against_same_comment", secret(" "), []plainVersion{version("aaaaaaa", formats.Yaml, "# \na: b\n")}, ""},
		{"whitespace_value_against_unloadable", secret(" \t"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: [ \t")}, ""},
		{"substring_is_not_a_value", secret("s3c"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: s3cret\n")}, ""},
		{"unloadable_with_substring", secret("s3cret"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: [ s3cret")}, "aaaaaaa"},
		{"unloadable_without_value", secret("s3cret"), []plainVersion{version("aaaaaaa", formats.Yaml, "a: [ other")}, ""},
		{
			"first_version_in_order", secret("s3cret"),
			[]plainVersion{
				version("aaaaaaa", formats.Yaml, "a: other\n"),
				version("bbbbbbb", formats.Yaml, "a: s3cret\n"),
				version("ccccccc", formats.Yaml, "a: s3cret\n"),
			}, "bbbbbbb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := partialLeaks(tt.d, tt.versions)
			if tt.want == "" {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, tt.want, got[0].Version.Commit)
			assert.Equal(t, tt.d.Secrets[0], got[0].Secret)
		})
	}
}

// TestWholeMatchHandAddedListComment goes through real encryption: a comment
// added by hand inside an encrypted list must not make the file look different.
func TestWholeMatchHandAddedListComment(t *testing.T) {
	tests := []struct {
		name, version string
	}{
		{"plain_without_comment", "l:\n  - a\n  - b\n"},
		{"plain_with_other_comment_spacing", "l:\n  - a\n  #added by hand\n  - b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, identity := encryptFixtureKey(t, formats.Yaml, []byte("l:\n  - a\n  - b\n"), encryptionOptions{})
			data = []byte(strings.Replace(string(data), "    - ENC", "    # added by hand\n    - ENC", 1))
			require.Contains(t, string(data), "# added by hand")
			useSopsKey(t, identity)

			loaded, ok := loadEncrypted("a.yaml", data)
			require.True(t, ok)
			d, err := decryptFile("a.yaml", loaded, sopsDecryptionOrder)
			require.NoError(t, err)

			_, matched := wholeMatch(d, []plainVersion{version("aaaaaaa", formats.Yaml, tt.version)})
			assert.True(t, matched)
		})
	}
}

func TestWholeMatchEmptyBinary(t *testing.T) {
	d := decryptedFile{Format: formats.Binary, Whole: true, Secrets: []secretItem{{Path: "data"}}}
	_, ok := wholeMatch(d, []plainVersion{version("aaaaaaa", formats.Binary, "")})
	assert.False(t, ok)
}

func TestPartialLeaksUnloadableTrimmed(t *testing.T) {
	d := decryptedFile{Format: formats.Yaml, Secrets: []secretItem{{Comment: true, Value: " hunter2"}}}
	got := partialLeaks(d, []plainVersion{version("aaaaaaa", formats.Yaml, "a: [\n#hunter2\n")})
	assert.Len(t, got, 1)
}
