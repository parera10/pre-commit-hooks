package sopskeeper

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadExceptions(t *testing.T) {
	t.Run("missing file gives no exceptions", func(t *testing.T) {
		exc, err := loadExceptions(filepath.Join(t.TempDir(), exceptionsFile))
		require.NoError(t, err)
		assert.Empty(t, exc.allow)
	})

	t.Run("valid file", func(t *testing.T) {
		path := writeExceptions(t, `history:
  allow:
    - file: k8s/app-secret.yaml
      key: data:username        # key path as the hook prints it
      reason: not a credential
    - file: certs/legacy.bin    # no key: every match of the file
      reason: rotated at the source on 2026-12-13, old value revoked
`)
		exc, err := loadExceptions(path)
		require.NoError(t, err)
		assert.Equal(t, []Allowance{
			{File: "k8s/app-secret.yaml", Key: "data:username", Reason: "not a credential"},
			{File: "certs/legacy.bin", Reason: "rotated at the source on 2026-12-13, old value revoked"},
		}, exc.allow)
	})

	errorCases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "unknown field",
			content: "history:\n  allow:\n    - file: a.yaml\n      keys: x\n      reason: r\n",
			want:    ".sops-keeper.yaml: ",
		},
		{
			name:    "missing file",
			content: "history:\n  allow:\n    - file: a.yaml\n      reason: r\n    - reason: r\n",
			want:    ".sops-keeper.yaml: entry 2: file is required",
		},
		{
			name:    "blank reason",
			content: "history:\n  allow:\n    - file: a.yaml\n      reason: r\n    - file: b.yaml\n      reason: '   '\n",
			want:    ".sops-keeper.yaml: entry 2: reason is required",
		},
		{
			name:    "unprintable key",
			content: "history:\n  allow:\n    - file: a.yaml\n      key: (unprintable key)\n      reason: r\n",
			want: `.sops-keeper.yaml: entry 1: key "(unprintable key)" is not a key path; ` +
				"leave key out to cover the whole file",
		},
		{
			name:    "unprintable key segment",
			content: "history:\n  allow:\n    - file: a.yaml\n      reason: r\n    - file: a.ini\n      key: s:(unprintable key)\n      reason: r\n",
			want: `.sops-keeper.yaml: entry 2: key "s:(unprintable key)" is not a key path; ` +
				"leave key out to cover the whole file",
		},
		{
			// The YAML decoder names the Go types: the entry type keeps the
			// name the message has always printed.
			name:    "wrong type of entry",
			content: "history:\n  allow: [5]\n",
			want:    "cannot unmarshal !!int `5` into sopskeeper.Allowance",
		},
		{
			name:    "invalid yaml",
			content: "history: [unclosed\n",
			want:    ".sops-keeper.yaml: ",
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadExceptions(writeExceptions(t, tc.content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestHistoryExceptions_Allows(t *testing.T) {
	exc := historyExceptions{allow: []Allowance{
		{File: "k8s/a.yaml", Key: "data:username", Reason: "r"},
		{File: "certs/legacy.bin", Reason: "r"},
		{File: "config/app.yaml", Key: rootPath, Reason: "r"},
	}}

	tests := []struct {
		name    string
		file    string
		key     string
		allows  bool
		allowsF bool
	}{
		{"exact key", "k8s/a.yaml", "data:username", true, false},
		{"other key", "k8s/a.yaml", "data:password", false, false},
		{"file-level entry", "certs/legacy.bin", "anything", true, true},
		{"dot-slash file", "./k8s/a.yaml", "data:username", true, false},
		{"unknown file", "other.yaml", "data:username", false, false},
		{"root key as printed", "config/app.yaml", "", true, false},
		{"root key entry and another key", "config/app.yaml", "a", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.allows, exc.Allows(tc.file, tc.key))
			assert.Equal(t, tc.allowsF, exc.AllowsFile(tc.file))
		})
	}
}

func writeExceptions(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), exceptionsFile)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}
