package sopskeeper

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// checkRepo writes configYAML as .sops.yaml and files into a temporary
// directory that becomes the working directory, and returns its sopsConfig.
func checkRepo(t *testing.T, configYAML string, files map[string][]byte) *sopsConfig {
	t.Helper()

	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile(".sops.yaml", []byte(configYAML), 0o600))
	for name, content := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}

	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	return cfg
}

func TestCheckFile(t *testing.T) {
	const secretsRule = "creation_rules:\n  - path_regex: '^secrets/'\n    age: x\n"
	const catchAllRegex = "creation_rules:\n  - encrypted_regex: '^token$'\n    age: x\n"
	const anyFileRule = "creation_rules:\n  - path_regex: '.'\n    age: x\n"

	tests := []struct {
		name       string
		config     string
		file       string
		content    func(t *testing.T) []byte
		requireAll bool
		want       []violation
	}{
		{
			name:    "required_plaintext",
			config:  secretsRule,
			file:    "secrets/db.yaml",
			content: func(*testing.T) []byte { return []byte("user: x\n") },
			want:    []violation{{File: "secrets/db.yaml", Kind: kindNotEncrypted, Rule: 1}},
		},
		{
			name:    "empty_file_required",
			config:  secretsRule,
			file:    "secrets/db.yaml",
			content: func(*testing.T) []byte { return nil },
			want:    []violation{{File: "secrets/db.yaml", Kind: kindNotEncrypted, Rule: 1}},
		},
		{
			name:   "required_encrypted_clean_yaml",
			config: secretsRule,
			file:   "secrets/db.yaml",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Yaml, []byte("token: a\n"), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "required_encrypted_clean_json",
			config: secretsRule,
			file:   "secrets/db.json",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Json, []byte(`{"token": "a"}`), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "required_encrypted_clean_dotenv",
			config: secretsRule,
			file:   "secrets/db.env",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Dotenv, []byte("token=a\n"), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "required_encrypted_clean_ini",
			config: secretsRule,
			file:   "secrets/db.ini",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Ini, []byte("[s]\ntoken = a\n"), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "required_encrypted_clean_binary",
			config: secretsRule,
			file:   "secrets/db.bin",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Binary, []byte("raw bytes"), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "hand_edited",
			config: secretsRule,
			file:   "secrets/db.yaml",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: a\nuser: b\n"), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets/db.yaml", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:   "policy_changed",
			config: "creation_rules:\n  - path_regex: '^secrets/'\n    encrypted_regex: '^(api|token)$'\n    age: x\n",
			file:   "secrets/db.yaml",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Yaml, []byte("api: a\ntoken: plain-value\n"), encryptionOptions{EncryptedRegex: "^api$"})
			},
			want: []violation{{File: "secrets/db.yaml", Kind: kindNeedsReencrypt, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:   "hand_edited_reported_once",
			config: "creation_rules:\n  - path_regex: '^secrets/'\n    encrypted_regex: '^token$'\n    age: x\n",
			file:   "secrets/db.yaml",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: a\n"), encryptionOptions{EncryptedRegex: "^token$"})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets/db.yaml", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			// The binary store reads it (it is JSON underneath), but it is no
			// binary envelope: it is read as JSON.
			name:   "encrypted_json_under_binary_name",
			config: anyFileRule,
			file:   "secrets.conf",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Json, []byte(`{"token": "a"}`), encryptionOptions{})
			},
			want: []violation{},
		},
		{
			// Issue #5, case 1: a value added by hand to a structured JSON
			// file saved under a binary name.
			name:   "hand_edited_json_under_binary_name",
			config: anyFileRule,
			file:   "secrets.json.enc",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Json, []byte(`{"token": "a", "user": "b"}`), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets.json.enc", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			// Issue #5, case 2: the data of a binary file pasted in clear.
			name:   "binary_data_in_clear",
			config: secretsRule,
			file:   "secrets/tls.key",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Binary, []byte("raw bytes"), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets/tls.key", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "data"}}},
		},
		{
			// Issue #5, case 2: a key added next to the data of a binary file.
			name:   "binary_envelope_with_added_key",
			config: secretsRule,
			file:   "secrets/tls.key",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Binary, []byte("raw bytes"), encryptionOptions{})
				return bytes.Replace(data, []byte("{"), []byte(`{"extra": "plain-value",`), 1)
			},
			want: []violation{{File: "secrets/tls.key", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "extra"}}},
		},
		{
			// sops leaves the data of an empty file empty: still a binary file.
			name:   "empty_binary_clean",
			config: secretsRule,
			file:   "secrets/empty.key",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Binary, nil, encryptionOptions{})
			},
			want: []violation{},
		},
		{
			name:   "encrypted_json_under_dotenv_name",
			config: anyFileRule,
			file:   "secrets.env",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Json, []byte(`{"token": "a", "user": "b"}`), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets.env", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:   "encrypted_ini_without_extension",
			config: anyFileRule,
			file:   "creds",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Ini, []byte("[s]\ntoken = a\nuser = b\n"), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "creds", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "s:token"}}},
		},
		{
			// sops metadata, but no ENC[AES256_GCM, value: the other stores
			// are not tried, so it is plaintext for its own (binary) format.
			name:   "sops_metadata_without_encrypted_marker_not_probed",
			config: anyFileRule,
			file:   "notes.txt",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: a\n"), encryptionOptions{})
				return bytes.ReplaceAll(data, []byte("ENC[AES256_GCM,"), []byte("ENC[OTHER,"))
			},
			want: []violation{{File: "notes.txt", Kind: kindNotEncrypted, Rule: 1}},
		},
		{
			name:   "hand_edited_list_items_reported_once",
			config: secretsRule,
			file:   "secrets/db.yaml",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("tokens:\n  - a\n  - b\n"), encryptionOptions{})
				data = replaceNthEncrypted(t, data, 0, "plain-value")
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "secrets/db.yaml", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "tokens"}}},
		},
		{
			name:    "list_items_with_secret_reported_once",
			config:  "creation_rules:\n  - encrypted_regex: '^tokens$'\n    age: x\n",
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("tokens:\n  - plain-value\n  - S3CRET\n") },
			want:    []violation{{File: "values.yaml", Kind: kindContainsSecret, Rule: 1, Finding: finding{Path: "tokens"}}},
		},
		{
			name:    "catch_all_plaintext_without_require_all",
			config:  "creation_rules:\n  - age: x\n",
			file:    "app.yaml",
			content: func(*testing.T) []byte { return []byte("user: x\n") },
			want:    []violation{},
		},
		{
			name:       "catch_all_plaintext_with_require_all",
			config:     "creation_rules:\n  - age: x\n",
			file:       "app.yaml",
			content:    func(*testing.T) []byte { return []byte("user: x\n") },
			requireAll: true,
			want:       []violation{{File: "app.yaml", Kind: kindNotEncrypted, Rule: 1}},
		},
		{
			name:   "catch_all_encrypted_hand_edited_without_require_all",
			config: "creation_rules:\n  - age: x\n",
			file:   "app.yaml",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: a\nuser: b\n"), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{{File: "app.yaml", Kind: kindHandEdited, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:   "catch_all_encrypted_policy_changed_without_require_all",
			config: "creation_rules:\n  - encrypted_regex: '^(api|token)$'\n    age: x\n",
			file:   "app.yaml",
			content: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Yaml, []byte("api: a\ntoken: plain-value\n"), encryptionOptions{EncryptedRegex: "^api$"})
			},
			want: []violation{{File: "app.yaml", Kind: kindNeedsReencrypt, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:    "catch_all_encrypted_regex_match",
			config:  catchAllRegex,
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("db:\n  token: plain-value\n") },
			want:    []violation{{File: "values.yaml", Kind: kindContainsSecret, Rule: 1, Finding: finding{Path: "db:token"}}},
		},
		{
			name:    "catch_all_encrypted_regex_no_match",
			config:  catchAllRegex,
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("db:\n  user: x\n") },
			want:    []violation{},
		},
		{
			name:    "catch_all_unencrypted_regex_skips_content_scan",
			config:  "creation_rules:\n  - unencrypted_regex: '^public$'\n    age: x\n",
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("db:\n  token: plain-value\n") },
			want:    []violation{},
		},
		{
			name:    "catch_all_binary_skips_content_scan",
			config:  catchAllRegex,
			file:    "cert.pem",
			content: func(*testing.T) []byte { return []byte("token plain-value") },
			want:    []violation{},
		},
		{
			name:    "helm_template_skipped",
			config:  catchAllRegex,
			file:    "templates/deploy.yaml",
			content: func(*testing.T) []byte { return []byte("token: {{ .Values.token }}\n") },
			want:    []violation{},
		},
		{
			name:    "integer_key_before_secret_still_scanned",
			config:  catchAllRegex,
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("codes: {404: nf}\ntoken: S3CRET\n") },
			want:    []violation{{File: "values.yaml", Kind: kindContainsSecret, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:    "integer_key_after_secret_still_scanned",
			config:  catchAllRegex,
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("token: S3CRET\ncodes: {404: nf}\n") },
			want:    []violation{{File: "values.yaml", Kind: kindContainsSecret, Rule: 1, Finding: finding{Path: "token"}}},
		},
		{
			name:    "integer_key_on_the_secret_path",
			config:  "creation_rules:\n  - encrypted_regex: '^404$'\n    age: x\n",
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("codes:\n  - {404: S3CRET, true: x}\n") },
			want:    []violation{{File: "values.yaml", Kind: kindContainsSecret, Rule: 1, Finding: finding{Path: "codes:404"}}},
		},
		{
			// sops' YAML store cannot load a map used as a key, so the file is
			// skipped like a Helm template: sops cannot encrypt it either.
			name:    "composite_key_plaintext_skipped",
			config:  catchAllRegex,
			file:    "values.yaml",
			content: func(*testing.T) []byte { return []byte("? {x: 1}\n: y\ntoken: S3CRET\n") },
			want:    []violation{},
		},
		{
			name:   "encrypted_without_rule_ignored",
			config: secretsRule,
			file:   "other/db.yaml",
			content: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: a\n"), encryptionOptions{})
				return replaceNthEncrypted(t, data, 0, "plain-value")
			},
			want: []violation{},
		},
		{
			name:    "unreadable_yaml_duplicate_key_catch_all",
			config:  "creation_rules:\n  - age: x\n",
			file:    "app.yaml",
			content: brokenYAMLDuplicateKey,
			want:    []violation{{File: "app.yaml", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_yaml_duplicate_key_catch_all_encrypted_regex",
			config:  "creation_rules:\n  - encrypted_regex: '^apikey$'\n    age: x\n",
			file:    "app.yaml",
			content: brokenYAMLDuplicateKey,
			want:    []violation{{File: "app.yaml", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_yaml_duplicate_key_path_regex",
			config:  secretsRule,
			file:    "secrets/db.yaml",
			content: brokenYAMLDuplicateKey,
			want:    []violation{{File: "secrets/db.yaml", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_dotenv_line_without_equals_catch_all",
			config:  "creation_rules:\n  - age: x\n",
			file:    "app.env",
			content: brokenDotenvLine,
			want:    []violation{{File: "app.env", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_dotenv_line_without_equals_catch_all_encrypted_regex",
			config:  "creation_rules:\n  - encrypted_regex: '^DB_TOKEN$'\n    age: x\n",
			file:    "app.env",
			content: brokenDotenvLine,
			want:    []violation{{File: "app.env", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_dotenv_line_without_equals_path_regex",
			config:  secretsRule,
			file:    "secrets/app.env",
			content: brokenDotenvLine,
			want:    []violation{{File: "secrets/app.env", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:   "unreadable_json_catch_all",
			config: "creation_rules:\n  - age: x\n",
			file:   "app.json",
			content: func(t *testing.T) []byte {
				// A value added by hand without the comma after it.
				data := encryptFixture(t, formats.Json, []byte(`{"apikey": "a"}`), encryptionOptions{})
				return bytes.Replace(data, []byte("{"), []byte(`{"new": "PLAIN-JSON-VALUE"`), 1)
			},
			want: []violation{{File: "app.json", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_without_rule_ignored",
			config:  secretsRule,
			file:    "other/app.yaml",
			content: brokenYAMLDuplicateKey,
			want:    []violation{},
		},
		{
			// Documentation quoting an encrypted value and the sops: block in
			// prose is not a sops file.
			name:   "notes_quoting_encrypted_value_not_unreadable",
			config: "creation_rules:\n  - age: x\n",
			file:   "notes.md",
			content: func(*testing.T) []byte {
				return []byte("A value looks like ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n" +
					"and the metadata lives in the sops: block.\n")
			},
			want: []violation{},
		},
		{
			name:   "unreadable_yaml_with_tab_catch_all",
			config: "creation_rules:\n  - age: x\n",
			file:   "app.yaml",
			content: func(t *testing.T) []byte {
				return brokenBy(t, formats.Yaml, "db:\n  host: x\n", "  newkey: PLAIN\n\tbad: tab\n")
			},
			want: []violation{{File: "app.yaml", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_ini_catch_all",
			config:  "creation_rules:\n  - age: x\n",
			file:    "app.ini",
			content: func(t *testing.T) []byte { return brokenBy(t, formats.Ini, "[s]\ntoken = a\n", "[s\n") },
			want:    []violation{{File: "app.ini", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_kubeconfig_without_extension",
			config:  "creation_rules:\n  - age: x\n",
			file:    "kubeconfig",
			content: brokenYAMLDuplicateKey,
			want:    []violation{{File: "kubeconfig", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_env_production",
			config:  "creation_rules:\n  - age: x\n",
			file:    ".env.production",
			content: brokenDotenvLine,
			want:    []violation{{File: ".env.production", Kind: kindUnreadable, Rule: 1}},
		},
		{
			name:    "unreadable_enc_suffix",
			config:  "creation_rules:\n  - age: x\n",
			file:    "secrets.yaml.enc",
			content: brokenYAMLDuplicateKey,
			want:    []violation{{File: "secrets.yaml.enc", Kind: kindUnreadable, Rule: 1}},
		},
		{
			// A fenced example with sops: at column 0 is not a sops file.
			name:   "markdown_with_sops_example_not_unreadable",
			config: "creation_rules:\n  - age: x\n",
			file:   "README.md",
			content: func(*testing.T) []byte {
				return []byte("Example:\n\n```yaml\ntoken: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n" +
					"sops:\n  version: 3.13.3\n```\n")
			},
			want: []violation{},
		},
		{
			name:   "python_with_inline_sops_json_not_unreadable",
			config: "creation_rules:\n  - age: x\n",
			file:   "test_x.py",
			content: func(*testing.T) []byte {
				return []byte(`FIXTURE = {"token": "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]", "sops": {"version": "3.13.3"}}` + "\n")
			},
			want: []violation{},
		},
		{
			name:    "sops_yaml_itself",
			config:  "creation_rules:\n  - path_regex: '\\.yaml$'\n    age: x\n",
			file:    ".sops.yaml",
			content: nil,
			want:    []violation{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var files map[string][]byte
			if tt.content != nil {
				files = map[string][]byte{tt.file: tt.content(t)}
			}
			cfg := checkRepo(t, tt.config, files)

			got, err := checkFile(cfg, tt.file, tt.requireAll)

			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

// brokenYAMLDuplicateKey is an encrypted YAML file with a plaintext value
// prepended by hand under a key that already exists: no store can load it.
func brokenYAMLDuplicateKey(t *testing.T) []byte {
	t.Helper()
	data := encryptFixture(t, formats.Yaml, []byte("db:\n  host: x\n  apikey: y\n"), encryptionOptions{})
	return append([]byte("db:\n  apikey: NEW-PLAIN-VALUE\n"), data...)
}

// brokenDotenvLine is an encrypted dotenv file with a token pasted on a line
// of its own, which sops' dotenv store rejects for its missing "=".
func brokenDotenvLine(t *testing.T) []byte {
	t.Helper()
	data := encryptFixture(t, formats.Dotenv, []byte("DB_HOST=x\nDB_TOKEN=y\n"), encryptionOptions{})
	return append(data, []byte("ghp_PLAINVALUE\n")...)
}

// brokenBy encrypts plain in format and appends tail, a hand edit that
// leaves the file unloadable.
func brokenBy(t *testing.T, format formats.Format, plain, tail string) []byte {
	t.Helper()
	return append(encryptFixture(t, format, []byte(plain), encryptionOptions{}), tail...)
}

func TestCheckFile_absoluteConfigPath(t *testing.T) {
	cfg := checkRepo(t, "creation_rules:\n  - path_regex: '\\.yaml$'\n    age: x\n", nil)
	abs, err := filepath.Abs(cfg.Path)
	require.NoError(t, err)
	cfg.Path = abs

	got, err := checkFile(cfg, ".sops.yaml", false)

	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestCheckFile_configErrors(t *testing.T) {
	tests := []struct {
		name   string
		config string
	}{
		{
			name:   "two_options_in_rule",
			config: "creation_rules:\n  - encrypted_regex: '^a$'\n    unencrypted_suffix: _x\n    age: x\n",
		},
		{
			name:   "invalid_path_regex",
			config: "creation_rules:\n  - path_regex: '('\n    age: x\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := checkRepo(t, tt.config, map[string][]byte{"a.yaml": []byte("x: y\n")})

			_, err := checkFile(cfg, "a.yaml", false)

			var configErr *configError
			require.ErrorAs(t, err, &configErr)
		})
	}
}

func TestCheckFile_unwalkablePlaintextFails(t *testing.T) {
	const content = "big: 18446744073709551615\ntoken: S3CRET\n"
	cfg := checkRepo(t, "creation_rules:\n  - encrypted_regex: '^token$'\n    age: x\n", map[string][]byte{"values.yaml": []byte(content)})

	_, err := checkFile(cfg, "values.yaml", false)

	require.ErrorIs(t, err, errUnwalkable)
	assert.NotContains(t, err.Error(), "S3CRET")
}

func TestCheckFile_missingFileIsNotConfigError(t *testing.T) {
	cfg := checkRepo(t, "creation_rules:\n  - path_regex: '^secrets/'\n    age: x\n", nil)

	_, err := checkFile(cfg, "secrets/missing.yaml", false)

	require.Error(t, err)
	var configErr *configError
	assert.NotErrorAs(t, err, &configErr)
}
