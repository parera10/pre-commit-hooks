package sopskeeper

import (
	"bytes"
	"testing"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
)

func TestLoadEncrypted(t *testing.T) {
	opts := encryptionOptions{EncryptedRegex: "^token$"}

	tests := []struct {
		name       string
		path       string
		data       func(t *testing.T) []byte
		wantOK     bool
		wantFormat formats.Format
	}{
		{
			name: "encrypted yaml",
			path: "a.yaml",
			data: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Yaml, []byte("token: plain-value\n"), opts)
			},
			wantOK:     true,
			wantFormat: formats.Yaml,
		},
		{
			name: "encrypted dotenv saved as .env.production",
			path: ".env.production",
			data: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Dotenv, []byte("token=plain-value\n"), opts)
			},
			wantOK:     true,
			wantFormat: formats.Dotenv,
		},
		{
			name: "encrypted binary saved as kubeconfig",
			path: "kubeconfig",
			data: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Binary, []byte("plain-value"), opts)
			},
			wantOK:     true,
			wantFormat: formats.Binary,
		},
		{
			name: "encrypted yaml saved without an extension",
			path: "creds",
			data: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Yaml, []byte("token: plain-value\n"), opts)
			},
			wantOK:     true,
			wantFormat: formats.Yaml,
		},
		{
			name: "encrypted json saved under a binary name",
			path: "secrets.json.enc",
			data: func(t *testing.T) []byte {
				return encryptFixture(t, formats.Json, []byte(`{"token": "plain-value"}`), opts)
			},
			wantOK:     true,
			wantFormat: formats.Json,
		},
		{
			name: "sops metadata without an encrypted value",
			path: "notes.txt",
			data: func(t *testing.T) []byte {
				data := encryptFixture(t, formats.Yaml, []byte("token: plain-value\n"), opts)
				return bytes.ReplaceAll(data, []byte("ENC[AES256_GCM,"), []byte("ENC[OTHER,"))
			},
			wantOK: false,
		},
		{
			name:   "plain yaml",
			path:   "a.yaml",
			data:   func(*testing.T) []byte { return []byte("token: plain-value\n") },
			wantOK: false,
		},
		{
			name:   "plain pem",
			path:   "key.pem",
			data:   func(*testing.T) []byte { return []byte("-----BEGIN X-----\nabc\n-----END X-----\n") },
			wantOK: false,
		},
		{
			name:   "empty file",
			path:   "a.yaml",
			data:   func(*testing.T) []byte { return nil },
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			loaded, ok := loadEncrypted(tt.path, tt.data(t))

			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.Equal(t, tt.wantFormat, loaded.Format)
			}
		})
	}
}

func TestIsStructured(t *testing.T) {
	tests := []struct {
		name   string
		format formats.Format
		want   bool
	}{
		{name: "yaml", format: formats.Yaml, want: true},
		{name: "json", format: formats.Json, want: true},
		{name: "dotenv", format: formats.Dotenv, want: true},
		{name: "ini", format: formats.Ini, want: true},
		{name: "binary", format: formats.Binary, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, isStructured(tt.format))
		})
	}
}

func TestStoreFor_UnknownFormatPanics(t *testing.T) {
	assert.Panics(t, func() { storeFor(formats.Format(-1)) })
}

func TestHasSopsMarks(t *testing.T) {
	const encValue = "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]"

	encrypted := func(format formats.Format, plain string) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			return encryptFixture(t, format, []byte(plain), encryptionOptions{})
		}
	}
	text := func(s string) func(*testing.T) []byte {
		return func(*testing.T) []byte { return []byte(s) }
	}

	tests := []struct {
		name string
		data func(t *testing.T) []byte
		want bool
	}{
		{name: "yaml", data: encrypted(formats.Yaml, "token: a\n"), want: true},
		{name: "json", data: encrypted(formats.Json, `{"token": "a"}`), want: true},
		{name: "dotenv", data: encrypted(formats.Dotenv, "token=a\n"), want: true},
		{name: "ini", data: encrypted(formats.Ini, "[s]\ntoken = a\n"), want: true},
		{name: "binary", data: encrypted(formats.Binary, "raw"), want: true},
		{name: "encrypted_value_only", data: text("token: " + encValue + "\n"), want: false},
		{name: "metadata_only", data: text("sops:\n  version: 3.13.3\n"), want: false},
		{name: "prose_quoting_both", data: text("A value is " + encValue + " and the sops: block holds the keys.\n"), want: false},
		{name: "inline_json_sops_key", data: text(`x = {"token": "` + encValue + `", "sops": {"version": "3"}}` + "\n"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, hasSopsMarks(tt.data(t)))
		})
	}
}

func TestMayBeSopsFile(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "yaml", path: "secrets/app.yaml", want: true},
		{name: "yml", path: "app.yml", want: true},
		{name: "json", path: "app.json", want: true},
		{name: "dotenv", path: "app.env", want: true},
		{name: "dotenv_dotfile", path: ".env", want: true},
		{name: "ini", path: "app.ini", want: true},
		{name: "no_extension", path: "config/kubeconfig", want: true},
		{name: "env_variant", path: ".env.production", want: true},
		{name: "enc_suffix", path: "secrets.yaml.enc", want: true},
		{name: "markdown", path: "README.md", want: false},
		{name: "python", path: "tests/test_x.py", want: false},
		{name: "text", path: "notes.txt", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, mayBeSopsFile(tt.path))
		})
	}
}
