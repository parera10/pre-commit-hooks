package sopskeeper

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFormatWarning(t *testing.T) {
	tests := []struct {
		name string
		w    Warning
		want string
	}{
		{
			name: "same_file",
			w:    Warning{File: "a.yaml", Commit: "1a2b3c4"},
			want: "sops-keeper: warning: a.yaml was in plaintext in git history (commit 1a2b3c4).\n" +
				"  Its content changed, but a credential it held may be unchanged:\n" +
				"  make sure none of them is still active, or rotate them.",
		},
		{
			name: "other_source",
			w:    Warning{File: "a.yaml", Commit: "1a2b3c4", Source: "old/app.yaml"},
			want: "sops-keeper: warning: a.yaml was in plaintext in git history (old/app.yaml, commit 1a2b3c4).\n" +
				"  Its content changed, but a credential it held may be unchanged:\n" +
				"  make sure none of them is still active, or rotate them.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FormatWarning(tt.w))
		})
	}
}

func TestFormatLeaked(t *testing.T) {
	tests := []struct {
		name string
		v    Violation
		want string
	}{
		{
			name: "value",
			v:    Violation{File: "a.yaml", Kind: LeakedValue, Finding: Finding{Path: "db:token"}, Commit: "1a2b3c4"},
			want: "a.yaml: value at db:token is the same as in a plaintext version in git history (commit 1a2b3c4)\n" +
				"  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)",
		},
		{
			name: "comment_other_source",
			v:    Violation{File: "a.yaml", Kind: LeakedValue, Finding: Finding{Path: "db", Comment: true}, Commit: "1a2b3c4", Source: "old/app.yaml"},
			want: "a.yaml: comment at db is the same as in a plaintext version in git history (old/app.yaml, commit 1a2b3c4)\n" +
				"  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)",
		},
		{
			name: "content",
			v:    Violation{File: "a.yaml", Kind: LeakedContent, Commit: "1a2b3c4"},
			want: "a.yaml: content is the same as a plaintext version in git history (commit 1a2b3c4)\n" +
				"  (rotate the credentials and encrypt the new ones; if none is a credential, allow the file in .sops-keeper.yaml)",
		},
		{
			name: "content_other_source",
			v:    Violation{File: "a.yaml", Kind: LeakedContent, Commit: "1a2b3c4", Source: "old/app.yaml"},
			want: "a.yaml: content is the same as a plaintext version in git history (old/app.yaml, commit 1a2b3c4)\n" +
				"  (rotate the credentials and encrypt the new ones; if none is a credential, allow the file in .sops-keeper.yaml)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FormatViolation(tt.v, ".sops.yaml"))
		})
	}
}

func TestFormatViolation(t *testing.T) {
	tests := []struct {
		name      string
		violation Violation
		want      string
	}{
		{
			name:      "not_encrypted",
			violation: Violation{File: "secrets/db.yaml", Kind: NotEncrypted, Rule: 2},
			want:      "secrets/db.yaml: file is not encrypted (rule 2 of .sops.yaml)",
		},
		{
			name:      "unreadable",
			violation: Violation{File: "app.env", Kind: Unreadable, Rule: 1},
			want:      "app.env: sops-encrypted file that sops cannot read (edited by hand?)",
		},
		{
			name:      "hand_edited_value",
			violation: Violation{File: "a.yaml", Kind: HandEdited, Rule: 1, Finding: Finding{Path: "db:token"}},
			want:      "a.yaml: plaintext value at db:token (edited by hand: use sops edit)",
		},
		{
			name:      "hand_edited_comment",
			violation: Violation{File: "a.yaml", Kind: HandEdited, Rule: 1, Finding: Finding{Path: "db", Comment: true}},
			want:      "a.yaml: plaintext comment at db (edited by hand: use sops edit)",
		},
		{
			name:      "hand_edited_top_level_comment",
			violation: Violation{File: "a.yaml", Kind: HandEdited, Rule: 1, Finding: Finding{Comment: true}},
			want:      "a.yaml: plaintext comment at (root) (edited by hand: use sops edit)",
		},
		{
			name:      "needs_reencrypt",
			violation: Violation{File: "a.yaml", Kind: NeedsReencrypt, Rule: 1, Finding: Finding{Path: "token"}},
			want: "a.yaml: must be re-encrypted with the current rule: token\n" +
				"  (sops decrypt + sops encrypt; sops updatekeys is not enough)",
		},
		{
			name:      "needs_reencrypt_comment",
			violation: Violation{File: "a.yaml", Kind: NeedsReencrypt, Rule: 1, Finding: Finding{Path: "db", Comment: true}},
			want: "a.yaml: must be re-encrypted with the current rule: comment at db\n" +
				"  (sops decrypt + sops encrypt; sops updatekeys is not enough)",
		},
		{
			name:      "contains_secret_top_level_comment",
			violation: Violation{File: "values.yaml", Kind: ContainsSecret, Rule: 3, Finding: Finding{Comment: true}},
			want:      "values.yaml: contains a comment at (root), which rule 3 of .sops.yaml requires to be encrypted",
		},
		{
			name:      "contains_secret",
			violation: Violation{File: "values.yaml", Kind: ContainsSecret, Rule: 3, Finding: Finding{Path: "db:token"}},
			want:      "values.yaml: contains db:token, which rule 3 of .sops.yaml requires to be encrypted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FormatViolation(tt.violation, ".sops.yaml"))
		})
	}
}
