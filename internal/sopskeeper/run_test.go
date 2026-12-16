package sopskeeper

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	runSecretsRule = "creation_rules:\n  - path_regex: '^secrets/'\n    age: x\n"
	// runUnanchored matches secrets/ even from a config in another directory.
	runUnanchored = "creation_rules:\n  - path_regex: 'secrets/'\n    age: x\n"
	runCatchAll   = "creation_rules:\n  - age: x\n"
	runTokenRegex = "creation_rules:\n  - encrypted_regex: '^token$'\n    age: x\n"
)

// runIn writes files into a fresh working directory (with configYAML as
// .sops.yaml when not empty), points auditConfigPath at a missing file and
// runs the command.
func runIn(t *testing.T, configYAML string, files map[string][]byte, getenv func(string) string, args ...string) (int, string) {
	t.Helper()

	dir := t.TempDir()
	t.Chdir(dir)
	if configYAML != "" {
		require.NoError(t, os.WriteFile(".sops.yaml", []byte(configYAML), 0o600))
	}
	for name, content := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}
	return runHere(t, getenv, args...)
}

func TestRun(t *testing.T) {
	t.Run("no_config", func(t *testing.T) {
		code, stderr := runIn(t, "", map[string][]byte{"a.yaml": []byte("token: x\n")}, nil, "a.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	t.Run("config_without_creation_rules", func(t *testing.T) {
		code, stderr := runIn(t, "stores: {}\n", map[string][]byte{"a.yaml": []byte("token: x\n")}, nil, "a.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	// A staged symbolic link is checked under its own name, as sops matches
	// it, not under the name of its target.
	t.Run("symlinked_file_matched_by_its_own_name", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeFile(t, ".sops.yaml", runSecretsRule)
		writeFile(t, "config/db.yaml", "user: x\n")
		require.NoError(t, os.MkdirAll("secrets", 0o750))
		require.NoError(t, os.Symlink("../config/db.yaml", "secrets/db.yaml"))

		code, stderr := runHere(t, nil, "secrets/db.yaml")

		assert.Equal(t, 1, code)
		assert.Equal(t, "secrets/db.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr)
	})

	t.Run("required_plaintext", func(t *testing.T) {
		files := map[string][]byte{"secrets/db.yaml": []byte("user: x\n")}
		code, stderr := runIn(t, runSecretsRule, files, nil, "secrets/db.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(t, "secrets/db.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr)
	})

	t.Run("clean_encrypted", func(t *testing.T) {
		files := map[string][]byte{
			"secrets/db.yaml": encryptFixture(t, formats.Yaml, []byte("token: a\n"), encryptionOptions{}),
		}
		code, stderr := runIn(t, runSecretsRule, files, nil, "secrets/db.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	t.Run("hand_edited_does_not_print_value", func(t *testing.T) {
		data := encryptFixture(t, formats.Yaml, []byte("token: a\nuser: b\n"), encryptionOptions{})
		files := map[string][]byte{"secrets/db.yaml": replaceNthEncrypted(t, data, 0, "plain-value")}
		code, stderr := runIn(t, runSecretsRule, files, nil, "secrets/db.yaml")
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "secrets/db.yaml: plaintext value at token (edited by hand: use sops edit)")
		assert.NotContains(t, stderr, "plain-value")
	})

	t.Run("contains_secret_does_not_print_value", func(t *testing.T) {
		files := map[string][]byte{"values.yaml": []byte("db:\n  token: plain-value\n")}
		code, stderr := runIn(t, runTokenRegex, files, nil, "values.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(t, "values.yaml: contains db:token, which rule 1 of .sops.yaml requires to be encrypted\n", stderr)
		assert.NotContains(t, stderr, "plain-value")
	})

	t.Run("key_that_holds_a_secret_is_not_printed", func(t *testing.T) {
		// sops' dotenv store takes everything before the first "=" as the
		// key, so a line written with the wrong separator, or an indented
		// comment, becomes a key that holds the secret.
		const leaked = "c2VjcmV0LXRva2VuLTEyMzQ1Ng"
		clean := encryptFixture(t, formats.Dotenv, []byte("DB_HOST=db.internal\nDB_TOKEN=a\n"), encryptionOptions{})
		cleanINI := encryptFixture(t, formats.Ini, []byte("[main]\nDB_HOST = db.internal\n"), encryptionOptions{})

		tests := []struct {
			name     string
			config   string
			fileName string // app.env when empty
			file     []byte
			secret   string
			want     string
		}{
			{
				// The "=" of the padding splits the line: the token is the key.
				name:   "padded_token_line_in_encrypted_dotenv",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte(leaked+"==\n")...),
				secret: leaked,
				want:   "app.env: plaintext value at (unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				name:     "padded_token_line_in_encrypted_ini",
				config:   runCatchAll,
				fileName: "f.ini",
				file:     append(bytes.Clone(cleanINI), []byte("[s]\n"+leaked+"==\n")...),
				secret:   leaked,
				want:     "f.ini: plaintext value at s:(unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				// Without "=" the dotenv store cannot load the file at all.
				name:   "unpadded_token_line_in_encrypted_dotenv",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte(leaked+"\n")...),
				secret: leaked,
				want:   "app.env: sops-encrypted file that sops cannot read (edited by hand?)\n",
			},
			{
				name:   "token_shaped_key_in_encrypted_dotenv",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte(leaked+"=x\n")...),
				secret: leaked,
				want:   "app.env: plaintext value at (unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				name:   "wrong_separator_in_encrypted_file",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte("NEW_API_TOKEN: "+leaked+"==\n")...),
				secret: leaked,
				want:   "app.env: plaintext value at (unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				name:   "colon_separator_in_encrypted_file",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte("NEW_API_TOKEN:"+leaked+"==\n")...),
				secret: leaked,
				want:   "app.env: plaintext value at (unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				name:   "indented_comment_in_encrypted_file",
				config: runCatchAll,
				file:   append(bytes.Clone(clean), []byte("  # ops: user ADMIN key HUNTERTWO ?sslmode=require\n")...),
				secret: "HUNTERTWO",
				want:   "app.env: plaintext value at (unprintable key) (edited by hand: use sops edit)\n",
			},
			{
				name:   "wrong_separator_in_plaintext_file",
				config: "creation_rules:\n  - encrypted_regex: TOKEN\n    age: x\n",
				file:   []byte("APP_NAME=demo\nAPI_TOKEN " + leaked + "==\n"),
				secret: leaked,
				want:   "app.env: contains (unprintable key), which rule 1 of .sops.yaml requires to be encrypted\n",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				fileName := cmp.Or(tt.fileName, "app.env")
				code, stderr := runIn(t, tt.config, map[string][]byte{fileName: tt.file}, nil, fileName)

				assert.Equal(t, 1, code)
				assert.Equal(t, tt.want, stderr)
				assert.NotContains(t, stderr, tt.secret)
			})
		}
	})

	t.Run("comment_reported_as_comment", func(t *testing.T) {
		config := "creation_rules:\n  - encrypted_comment_regex: 'sops:enc'\n    age: x\n"
		files := map[string][]byte{"v.yaml": []byte("# sops:enc\n# rotated in VAULTNOTE\nname: demo\ndb:\n  # sops:enc\n  # old one in VAULTNOTE\n  host: x\n")}
		code, stderr := runIn(t, config, files, nil, "v.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(
			t,
			"v.yaml: contains a comment at (root), which rule 1 of .sops.yaml requires to be encrypted\n"+
				"v.yaml: contains name, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"v.yaml: contains a comment at db, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"v.yaml: contains db:host, which rule 1 of .sops.yaml requires to be encrypted\n",
			stderr,
		)
		assert.NotContains(t, stderr, "VAULTNOTE")
	})

	t.Run("plain_key_paths_printed_verbatim", func(t *testing.T) {
		const config = "creation_rules:\n  - encrypted_regex: '^(AWS_SECRET_ACCESS_KEY|apiVersion|name|api_token)$'\n    age: x\n"
		files := map[string][]byte{
			"values.yaml": []byte("AWS_SECRET_ACCESS_KEY: a\napiVersion: v1\nmetadata:\n  name: x\ndb:\n  api_token: y\n"),
			"app.env":     []byte("AWS_SECRET_ACCESS_KEY=a\n"),
		}
		code, stderr := runIn(t, config, files, nil, "values.yaml", "app.env")
		assert.Equal(t, 1, code)
		assert.Equal(
			t,
			"values.yaml: contains AWS_SECRET_ACCESS_KEY, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"values.yaml: contains apiVersion, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"values.yaml: contains metadata:name, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"values.yaml: contains db:api_token, which rule 1 of .sops.yaml requires to be encrypted\n"+
				"app.env: contains AWS_SECRET_ACCESS_KEY, which rule 1 of .sops.yaml requires to be encrypted\n",
			stderr,
		)
	})

	t.Run("never_checked_files", func(t *testing.T) {
		tests := []struct {
			file string
			pass bool
		}{
			{".sops-keeper.yaml", true},
			{".pre-commit-config.yaml", true},
			{".gitmodules", true},
			{".mailmap", true},
			{".git-blame-ignore-revs", true},
			{".gitignore", true},
			{".gitattributes", true},
			{"sub/.gitignore", true},
			{"sub/.gitattributes", true},
			{"sub/.pre-commit-config.yaml", false},
			{"sub/.sops-keeper.yaml", false},
			{"sub/.gitmodules", false},
		}
		for _, tt := range tests {
			t.Run(tt.file, func(t *testing.T) {
				files := map[string][]byte{tt.file: []byte("a: b\n")}
				code, stderr := runIn(t, runCatchAll, files, nil, "--require-all", tt.file)
				if tt.pass {
					assert.Equal(t, 0, code)
					assert.Empty(t, stderr)
					return
				}
				assert.Equal(t, 1, code)
				assert.Contains(t, stderr, "file is not encrypted")
			})
		}
	})

	t.Run("unreadable_encrypted_does_not_print_value", func(t *testing.T) {
		files := map[string][]byte{"app.env": brokenDotenvLine(t)}
		code, stderr := runIn(t, runCatchAll, files, nil, "app.env")
		assert.Equal(t, 1, code)
		assert.Equal(t, "app.env: sops-encrypted file that sops cannot read (edited by hand?)\n", stderr)
		assert.NotContains(t, stderr, "PLAINVALUE")
	})

	t.Run("unwalkable_encrypted_does_not_print_value", func(t *testing.T) {
		// sops formats a non-string key with %s in its walk error.
		data := encryptFixture(t, formats.Yaml, []byte("token: a\n---\nother: b\n"), encryptionOptions{})
		data = regexp.MustCompile(`(?m)^other: .*$`).ReplaceAll(data, []byte("? {apikey: S3CRETLEAK}\n: x"))
		files := map[string][]byte{"secrets/db.yaml": data}

		code, stderr := runIn(t, runSecretsRule, files, nil, "secrets/db.yaml")

		assert.Equal(t, 2, code)
		assert.Equal(t, "sops-keeper: secrets/db.yaml: sops cannot walk the file\n", stderr)
		assert.NotContains(t, stderr, "S3CRETLEAK")
	})

	t.Run("output_grouped_in_received_order", func(t *testing.T) {
		files := map[string][]byte{
			"secrets/b.yaml": []byte("user: x\n"),
			"secrets/a.yaml": []byte("user: x\n"),
		}
		code, stderr := runIn(t, runSecretsRule, files, nil, "secrets/b.yaml", "secrets/a.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(
			t,
			"secrets/b.yaml: file is not encrypted (rule 1 of .sops.yaml)\n"+
				"secrets/a.yaml: file is not encrypted (rule 1 of .sops.yaml)\n",
			stderr,
		)
	})

	t.Run("config_error", func(t *testing.T) {
		config := "creation_rules:\n  - encrypted_regex: '^a$'\n    unencrypted_regex: '^b$'\n    age: x\n"
		files := map[string][]byte{"a.yaml": []byte("token: x\n")}
		code, stderr := runIn(t, config, files, nil, "a.yaml")
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "sops-keeper: .sops.yaml: ")
	})

	t.Run("other_error", func(t *testing.T) {
		code, stderr := runIn(t, runSecretsRule, nil, nil, "secrets/missing.yaml")
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "sops-keeper: ")
	})

	t.Run("audit_active", func(t *testing.T) {
		dir := t.TempDir()
		audit := filepath.Join(dir, "audit.yaml")
		require.NoError(t, os.WriteFile(audit, []byte("x: y\n"), 0o600))

		t.Chdir(dir)
		old := auditConfigPath
		t.Cleanup(func() { auditConfigPath = old })
		auditConfigPath = audit

		var stderr bytes.Buffer
		code := Run([]string{"a.yaml"}, &stderr, func(string) string { return "" })
		assert.Equal(t, 2, code)
		assert.Equal(
			t,
			"sops-keeper: sops auditing is enabled (/etc/sops/audit.yaml); "+
				"the hook does not run so as not to record fake encryption events. "+
				"Skip it with SKIP=sops-keeper.\n",
			stderr.String(),
		)
	})

	t.Run("file_name_starting_with_dash", func(t *testing.T) {
		files := map[string][]byte{"-x.yaml": []byte("token: S3CRET\n")}
		code, stderr := runIn(t, runCatchAll, files, nil, "--require-all", "-x.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(t, "-x.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr)
		assert.NotContains(t, stderr, "S3CRET")
	})

	t.Run("config_flag_without_path", func(t *testing.T) {
		code, stderr := runIn(t, runSecretsRule, nil, nil, "--config")
		assert.Equal(t, 2, code)
		assert.Equal(t, "sops-keeper: --config needs a path\n", stderr)
	})

	t.Run("mistyped_flag", func(t *testing.T) {
		files := map[string][]byte{"k8s/.sops.yaml": []byte(runUnanchored), "k8s/secret.yaml": []byte("user: x\n")}
		code, stderr := runIn(t, "", files, nil, "--conifg", "k8s/.sops.yaml", "k8s/secret.yaml")
		assert.Equal(t, 2, code)
		assert.Equal(t, "sops-keeper: unknown flag: --conifg (put -- before a file whose name starts with --)\n", stderr)
	})

	t.Run("file_named_like_a_flag", func(t *testing.T) {
		files := map[string][]byte{"--db.yaml": []byte("user: x\n")}
		code, stderr := runIn(t, runCatchAll, files, nil, "--require-all", "--db.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(t, "--db.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr)
	})

	t.Run("config_flag", func(t *testing.T) {
		files := map[string][]byte{"conf/custom.yaml": []byte(runUnanchored), "secrets/db.yaml": []byte("user: x\n")}
		code, stderr := runIn(t, "", files, nil, "--config", "conf/custom.yaml", "secrets/db.yaml")
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "(rule 1 of custom.yaml)")
	})

	t.Run("sops_config_env", func(t *testing.T) {
		files := map[string][]byte{"conf/custom.yaml": []byte(runUnanchored), "secrets/db.yaml": []byte("user: x\n")}
		getenv := func(key string) string {
			if key == "SOPS_CONFIG" {
				return "conf/custom.yaml"
			}
			return ""
		}
		code, stderr := runIn(t, "", files, getenv, "secrets/db.yaml")
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "(rule 1 of custom.yaml)")
	})

	t.Run("require_all", func(t *testing.T) {
		files := map[string][]byte{"app.yaml": []byte("user: x\n")}

		code, stderr := runIn(t, runCatchAll, files, nil, "app.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)

		code, stderr = runIn(t, runCatchAll, files, nil, "--require-all", "app.yaml")
		assert.Equal(t, 1, code)
		assert.Equal(t, "app.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr)
	})
}

func TestDescribeError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "path_error",
			err:  &os.PathError{Op: "open", Path: "a.yaml", Err: os.ErrNotExist},
			want: "open a.yaml: file does not exist",
		},
		{
			name: "unwalkable",
			err:  fmt.Errorf("a.yaml: %w", errUnwalkable),
			want: "a.yaml: sops cannot walk the file",
		},
		{
			name: "other_error_hides_message",
			err:  errors.New("key S3CRET is invalid"),
			want: "a.yaml: unexpected error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := describeError("a.yaml", tt.err)

			assert.Equal(t, tt.want, got)
			assert.NotContains(t, got, "S3CRET")
		})
	}
}

// runHere runs the command in the current directory, which the test has
// already prepared, and returns the exit code and what it wrote.
func runHere(t *testing.T, getenv func(string) string, args ...string) (int, string) {
	t.Helper()
	old := auditConfigPath
	t.Cleanup(func() { auditConfigPath = old })
	auditConfigPath = filepath.Join(t.TempDir(), "no-audit.yaml")
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	var stderr bytes.Buffer
	code := Run(args, &stderr, getenv)
	return code, stderr.String()
}

func TestRunCheckHistory(t *testing.T) {
	const file = "secrets/app.yaml"
	const header = "sops-keeper: "

	t.Run("flag_off_never_runs_git", func(t *testing.T) {
		code, stderr := runIn(t, runSecretsRule, map[string][]byte{"a.yaml": []byte("token: x\n")}, nil, "a.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	t.Run("duplicate_decryption_order", func(t *testing.T) {
		getenv := func(name string) string {
			if name == "SOPS_DECRYPTION_ORDER" {
				return "age,age"
			}
			return ""
		}
		code, stderr := runIn(t, runSecretsRule, nil, getenv, "--check-history", "a.yaml")
		assert.Equal(t, 2, code)
		assert.Equal(t, header+"SOPS_DECRYPTION_ORDER: duplicate decryption key type \"age\"\n", stderr)
	})

	t.Run("not_a_repository", func(t *testing.T) {
		code, stderr := runIn(t, runSecretsRule, nil, nil, "--check-history", "a.yaml")
		assert.Equal(t, 2, code)
		assert.Equal(t, header+"--check-history needs a git repository\n", stderr)
	})

	t.Run("no_config_exits_before_git", func(t *testing.T) {
		code, stderr := runIn(t, "", nil, nil, "--check-history", "a.yaml")
		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	t.Run("leaked_value", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", "creation_rules:\n  - path_regex: '^secrets/'\n    encrypted_regex: '^token$'\n")
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{EncryptedRegex: "^token$"})

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 1, code)
		assert.Equal(t, file+": value at token is the same as in a plaintext version in git history (commit "+commit+")\n"+
			"  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)\n", stderr)
		assert.NotContains(t, stderr, "s3cret")
	})

	t.Run("from_subdirectory", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		t.Chdir("secrets")

		code, stderr := runHere(t, nil, "--check-history", "app.yaml")

		assert.Equal(t, 1, code)
		assert.Equal(t, file+": content is the same as a plaintext version in git history (commit "+commit+")\n"+
			"  (rotate the credentials and encrypt the new ones; if none is a credential, allow the file in .sops-keeper.yaml)\n", stderr)
	})

	t.Run("from_subdirectory_absolute_path", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		t.Chdir("secrets")
		wd, err := os.Getwd()
		require.NoError(t, err)

		code, stderr := runHere(t, nil, "--check-history", filepath.Join(wd, "app.yaml"))

		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, file+": content is the same as a plaintext version in git history (commit "+commit+")\n")
	})

	// A shell keeps the path it was given in PWD, through symbolic links (a
	// repository under a linked ~/Workspaces), and Go's os.Getwd trusts it.
	t.Run("from_subdirectory_through_symlink", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", "creation_rules:\n  - path_regex: '^secrets/.*\\.yaml$'\n")
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		writeFile(t, "secrets/plain.yaml", "token: x\n")
		git("add", "secrets/plain.yaml")
		top, err := os.Getwd()
		require.NoError(t, err)
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(top, link))
		logical := filepath.Join(link, "secrets")
		t.Chdir(logical)
		t.Setenv("PWD", logical)

		code, stderr := runHere(t, nil, "--check-history", "app.yaml", "plain.yaml")

		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, file+": content is the same as a plaintext version in git history (commit "+commit+")\n")
		assert.Contains(t, stderr, "secrets/plain.yaml: file is not encrypted (rule 1 of .sops.yaml)\n")
	})

	// pre-commit run --files $PWD/... from a linked top passes absolute paths
	// through the link.
	t.Run("absolute_path_through_symlink", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", "creation_rules:\n  - path_regex: '^secrets/.*\\.yaml$'\n")
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		writeFile(t, "secrets/plain.yaml", "token: x\n")
		git("add", "secrets/plain.yaml")
		top, err := os.Getwd()
		require.NoError(t, err)
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(top, link))
		t.Chdir(link)
		t.Setenv("PWD", link)

		code, stderr := runHere(t, nil, "--check-history",
			filepath.Join(link, file), filepath.Join(link, "secrets", "plain.yaml"))

		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, ": content is the same as a plaintext version in git history (commit "+commit+")\n")
		assert.Contains(t, stderr, "plain.yaml: file is not encrypted (rule 1 of .sops.yaml)\n")
	})

	t.Run("from_subdirectory_relative_git_dir", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		t.Chdir("secrets")
		t.Setenv("GIT_DIR", "../.git")
		t.Setenv("GIT_WORK_TREE", "..")

		code, stderr := runHere(t, nil, "--check-history", "app.yaml")

		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, file+": content is the same as a plaintext version in git history (commit "+commit+")\n")
	})

	t.Run("config_error_names_the_config_as_found", func(t *testing.T) {
		gitRepoIn(t)
		writeFile(t, ".sops.yaml", "creation_rules: [\n")

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.True(t, strings.HasPrefix(stderr, header+`parsing ".sops.yaml": `), stderr)
	})

	t.Run("from_subdirectory_reads_root_exceptions", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		writeFile(t, exceptionsFile, "history:\n  allow:\n    - file: "+file+"\n      reason: rotated\n")
		commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		t.Chdir("secrets")

		code, stderr := runHere(t, nil, "--check-history", "app.yaml")

		assert.Equal(t, 0, code)
		assert.Empty(t, stderr)
	})

	t.Run("dubious_ownership", func(t *testing.T) {
		gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		// An internal switch of git's own tests (git 2.35.2 and later) that
		// makes it treat the repository as owned by another user.
		t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Equal(t, header+"--check-history: git refuses this repository because another user owns it; "+
			"if you trust it, add it with git config --global --add safe.directory <path>\n", stderr)
	})

	t.Run("warning_exits_zero", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commit := commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, encryptionOptions{})

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 0, code)
		assert.Equal(t, header+"warning: "+file+" was in plaintext in git history (commit "+commit+").\n"+
			"  Its content changed, but a credential it held may be unchanged:\n"+
			"  make sure none of them is still active, or rotate them.\n", stderr)
	})

	t.Run("missing_key", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commitPlain(t, git, file, plainSecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		useSopsKey(t, "")

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Equal(t, header+file+": cannot decrypt it to compare with its plaintext history (are its sops keys available?)\n", stderr)
	})

	t.Run("shallow_clone", func(t *testing.T) {
		git := gitRepoIn(t)
		commitPlain(t, git, ".sops.yaml", onlySecrets)
		commitPlain(t, git, file, plainSecrets)
		commitPlain(t, git, file, "token: n3w\n")
		src, err := os.Getwd()
		require.NoError(t, err)
		clone := filepath.Join(t.TempDir(), "clone")
		git("clone", "-q", "--depth", "1", "file://"+src, clone)
		t.Chdir(clone)

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Equal(t, header+"--check-history needs the full git history (this clone is shallow): "+
			"run git fetch --unshallow, or drop the flag\n", stderr)
	})

	t.Run("missing_objects", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		commitPlain(t, git, "secrets/old.yaml", plainSecrets)
		blob := gitOutput(t, "rev-parse", "HEAD:secrets/old.yaml")
		git("rm", "-q", "--", "secrets/old.yaml")
		// A loose object, as a partial clone lacks it.
		require.NoError(t, os.Remove(filepath.Join(".git", "objects", blob[:2], blob[2:])))
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Equal(t, header+"--check-history needs the full git history "+
			"(objects are missing, a partial clone?): fetch them, or drop the flag\n", stderr)
		assert.NotContains(t, stderr, "s3cret")
	})

	t.Run("git_failure", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
		// The repository opens, but no index can be read.
		index := filepath.Join(t.TempDir(), "index")
		require.NoError(t, os.WriteFile(index, []byte("not an index"), 0o600))
		t.Setenv("GIT_INDEX_FILE", index)

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Equal(t, header+"git failed while reading history\n", stderr)
	})

	t.Run("malformed_exceptions", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, ".sops.yaml", onlySecrets)
		writeFile(t, exceptionsFile, "history: [\n")
		commitPlain(t, git, file, plainSecrets)

		code, stderr := runHere(t, nil, "--check-history", file)

		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, header+exceptionsFile+": ")
	})
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		// onDisk are the arguments that exist as files.
		onDisk  []string
		want    cliArgs
		wantErr error
	}{
		{
			name: "files_only",
			args: []string{"a.yaml", "b.yaml"},
			want: cliArgs{files: []string{"a.yaml", "b.yaml"}},
		},
		{
			name: "flags_then_files",
			args: []string{"--require-all", "--config", "c.yaml", "a.yaml"},
			want: cliArgs{requireAll: true, config: "c.yaml", files: []string{"a.yaml"}},
		},
		{
			name: "check_history_alone",
			args: []string{"--check-history", "a.yaml"},
			want: cliArgs{checkHistory: true, files: []string{"a.yaml"}},
		},
		{
			name: "check_history_with_other_flags",
			args: []string{"--require-all", "--check-history", "--config=c.yaml", "a.yaml"},
			want: cliArgs{requireAll: true, checkHistory: true, config: "c.yaml", files: []string{"a.yaml"}},
		},
		{
			name: "config_with_equals",
			args: []string{"--config=c.yaml", "a.yaml"},
			want: cliArgs{config: "c.yaml", files: []string{"a.yaml"}},
		},
		{
			name: "dash_file_names",
			args: []string{"-x.yaml", "--y.yaml"},
			want: cliArgs{files: []string{"-x.yaml", "--y.yaml"}},
		},
		{
			name: "end_of_flags",
			args: []string{"--require-all", "--", "--config", "-h"},
			want: cliArgs{requireAll: true, files: []string{"--config", "-h"}},
		},
		{
			name: "flags_after_a_file_are_files",
			args: []string{"a.yaml", "--require-all"},
			want: cliArgs{files: []string{"a.yaml", "--require-all"}},
		},
		{
			name:    "mistyped_flag",
			args:    []string{"--conifg", "k8s/.sops.yaml", "a.yaml"},
			wantErr: errUnknownFlag,
		},
		{
			name:    "mistyped_flag_after_known_flags",
			args:    []string{"--require-all", "--check-histroy", "a.yaml"},
			wantErr: errUnknownFlag,
		},
		{
			name:    "mistyped_flag_with_equals",
			args:    []string{"--conifg=k8s/.sops.yaml", "a.yaml"},
			wantErr: errUnknownFlag,
		},
		{
			name:   "dash_dash_file_on_disk",
			args:   []string{"--y.yaml", "a.yaml"},
			onDisk: []string{"--y.yaml"},
			want:   cliArgs{files: []string{"--y.yaml", "a.yaml"}},
		},
		{
			name:    "config_without_path",
			args:    []string{"--config"},
			wantErr: errConfigWithoutPath,
		},
		{
			name:    "config_with_empty_path",
			args:    []string{"--config=", "a.yaml"},
			wantErr: errConfigWithoutPath,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			exists := func(name string) bool { return slices.Contains(tt.onDisk, name) }

			got, err := parseArgs(tt.args, exists)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
