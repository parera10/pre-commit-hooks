package sopskeeper

import "fmt"

// rootPath stands for the empty path of a top-level comment.
const rootPath = "(root)"

// formatViolation renders a violation for the terminal. It only names the
// file, the key path and the reason, never a value or a comment.
// configName is the base name of the .sops.yaml in use.
func formatViolation(v violation, configName string) string {
	path := v.Finding.Path
	if path == "" {
		path = rootPath
	}

	switch v.Kind {
	case kindNotEncrypted:
		return fmt.Sprintf("%s: file is not encrypted (rule %d of %s)", v.File, v.Rule, configName)
	case kindHandEdited:
		what := "value"
		if v.Finding.Comment {
			what = "comment"
		}
		return fmt.Sprintf("%s: plaintext %s at %s (edited by hand: use sops edit)", v.File, what, path)
	case kindNeedsReencrypt:
		where := path
		if v.Finding.Comment {
			where = "comment at " + path
		}
		return fmt.Sprintf(
			"%s: must be re-encrypted with the current rule: %s\n  (sops decrypt + sops encrypt; sops updatekeys is not enough)",
			v.File,
			where,
		)
	case kindUnreadable:
		return fmt.Sprintf("%s: sops-encrypted file that sops cannot read (edited by hand?)", v.File)
	case kindContainsSecret:
		what := path
		if v.Finding.Comment {
			what = "a comment at " + path
		}
		return fmt.Sprintf("%s: contains %s, which rule %d of %s requires to be encrypted", v.File, what, v.Rule, configName)
	case kindLeakedValue:
		what := "value"
		if v.Finding.Comment {
			what = "comment"
		}
		return fmt.Sprintf(
			"%s: %s at %s is the same as in a plaintext version in git history (%s)\n"+
				"  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)",
			v.File, what, path, historySource(v.Commit, v.Source),
		)
	case kindLeakedContent:
		return fmt.Sprintf(
			"%s: content is the same as a plaintext version in git history (%s)\n"+
				"  (rotate the credentials and encrypt the new ones; if none is a credential, allow the file in .sops-keeper.yaml)",
			v.File, historySource(v.Commit, v.Source),
		)
	default:
		return fmt.Sprintf("%s: unknown violation (rule %d of %s)", v.File, v.Rule, configName)
	}
}

// formatWarning renders a warning for the terminal: only the file, the short
// commit and the source path.
func formatWarning(w warning) string {
	return fmt.Sprintf(
		"sops-keeper: warning: %s was in plaintext in git history (%s).\n"+
			"  Its content changed, but a credential it held may be unchanged:\n"+
			"  make sure none of them is still active, or rotate them.",
		w.File, historySource(w.Commit, w.Source),
	)
}

// historySource names the plaintext version: its commit, preceded by its path
// when it is not the checked file.
func historySource(commit, source string) string {
	if source == "" {
		return "commit " + commit
	}
	return source + ", commit " + commit
}
