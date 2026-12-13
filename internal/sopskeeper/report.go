package sopskeeper

import "fmt"

// rootPath stands for the empty path of a top-level comment.
const rootPath = "(root)"

// FormatViolation renders a violation for the terminal. It only names the
// file, the key path and the reason, never a value or a comment.
// configName is the base name of the .sops.yaml in use.
func FormatViolation(v Violation, configName string) string {
	path := v.Finding.Path
	if path == "" {
		path = rootPath
	}

	switch v.Kind {
	case NotEncrypted:
		return fmt.Sprintf("%s: file is not encrypted (rule %d of %s)", v.File, v.Rule, configName)
	case HandEdited:
		what := "value"
		if v.Finding.Comment {
			what = "comment"
		}
		return fmt.Sprintf("%s: plaintext %s at %s (edited by hand: use sops edit)", v.File, what, path)
	case NeedsReencrypt:
		where := path
		if v.Finding.Comment {
			where = "comment at " + path
		}
		return fmt.Sprintf(
			"%s: must be re-encrypted with the current rule: %s\n  (sops decrypt + sops encrypt; sops updatekeys is not enough)",
			v.File,
			where,
		)
	case Unreadable:
		return fmt.Sprintf("%s: sops-encrypted file that sops cannot read (edited by hand?)", v.File)
	case ContainsSecret:
		what := path
		if v.Finding.Comment {
			what = "a comment at " + path
		}
		return fmt.Sprintf("%s: contains %s, which rule %d of %s requires to be encrypted", v.File, what, v.Rule, configName)
	default:
		return fmt.Sprintf("%s: unknown violation (rule %d of %s)", v.File, v.Rule, configName)
	}
}
