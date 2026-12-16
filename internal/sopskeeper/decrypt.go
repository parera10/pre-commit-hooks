package sopskeeper

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/logging"
)

// errCannotDecrypt is returned when the file cannot be decrypted with the
// keys of whoever runs the hook. It stands alone: sops' own error can quote
// values or comments, so it is never wrapped.
var errCannotDecrypt = errors.New("cannot decrypt it")

// decryptionOrderEnv is the variable sops decrypt reads its decryption order
// from, as --decryption-order.
const decryptionOrderEnv = "SOPS_DECRYPTION_ORDER"

// init silences every sops logger for the whole package, not only decryption:
// Tree.Decrypt logs a comment it cannot decrypt, with its text, at warning
// level, and sops' loggers write to stderr. The hook prints only paths. The
// loggers exist once sops' packages are initialised, before this init runs.
func init() {
	for _, logger := range logging.Loggers {
		logger.SetOutput(io.Discard)
	}
}

// parseDecryptionOrder reads a decryption order as sops decrypt does: a comma
// separated list of key types, tried in that order before any other type of
// the key group, and sops' default (age, then PGP) when it is empty. A
// repeated type is an error.
func parseDecryptionOrder(value string) ([]string, error) {
	if value == "" {
		return slices.Clone(sops.DefaultDecryptionOrder), nil
	}
	order := strings.Split(value, ",")
	for i, keyType := range order {
		if slices.Contains(order[:i], keyType) {
			return nil, fmt.Errorf("%s: duplicate decryption key type %q", decryptionOrderEnv, keyType)
		}
	}
	return order, nil
}

// secretItem is a value or comment that was encrypted in the file, decrypted.
type secretItem struct {
	// Path is the printable key path (see printablePaths).
	Path    string
	Comment bool
	// Value is the decrypted text. It must never be printed or logged.
	Value string
}

// decryptedFile is a sops file decrypted in memory.
type decryptedFile struct {
	Format formats.Format
	// Whole is set when sops encrypts every value of the file: a binary file,
	// or one whose metadata selects nothing.
	Whole bool
	// Branches holds the decrypted tree.
	Branches sops.TreeBranches
	// Secrets holds the items that were ENC[...] in the file, in walk order.
	Secrets []secretItem
}

// collectingCipher decrypts with sops' AES cipher and records what it
// decrypts. A value that is not ENC[AES256_GCM,...] (hand-edited, or left in
// the clear by a partial encryption) passes through as plaintext, as it does
// in sops.
type collectingCipher struct {
	inner sops.Cipher
	// paths maps the key paths sops passes, joined and without the trailing
	// ":", to the paths that can be printed.
	paths   map[string]string
	secrets []secretItem
	// failed is set when an ENC[...] value or comment could not be decrypted.
	// Tree.Decrypt swallows the failure of a comment (and logs it), so it is
	// remembered here for decryptFile.
	failed bool
}

// Decrypt implements sops.Cipher.
func (c *collectingCipher) Decrypt(ciphertext string, key []byte, additionalData string) (any, error) {
	if !encryptedValue.MatchString(ciphertext) {
		return ciphertext, nil
	}
	plaintext, err := c.inner.Decrypt(ciphertext, key, additionalData)
	if err != nil {
		c.failed = true
		return nil, err
	}

	path, known := c.paths[strings.TrimSuffix(additionalData, ":")]
	if !known {
		path = unprintableKey
	}
	item := secretItem{Path: path, Value: fmt.Sprint(plaintext)}
	if comment, isComment := plaintext.(sops.Comment); isComment {
		item.Comment = true
		item.Value = comment.Value
	}
	c.secrets = append(c.secrets, item)
	return plaintext, nil
}

// Encrypt always fails: the collector only observes decryption.
func (c *collectingCipher) Encrypt(any, []byte, string) (string, error) {
	return "", errors.New("sopskeeper: the collecting cipher cannot encrypt")
}

// decryptFile decrypts loaded in memory with the keys of whoever runs the hook
// (sops' local key service: age, PGP, KMS...), trying the key types of a key
// group in decryptionOrder (see parseDecryptionOrder). The MAC is not checked: the
// hook only needs the values. Any failure is errCannotDecrypt with the file
// name and nothing else.
//
// loaded is consumed: its tree is decrypted in place and holds plaintext
// afterwards, even if decryptFile fails.
func decryptFile(file string, loaded encryptedFile, decryptionOrder []string) (decryptedFile, error) {
	fail := fmt.Errorf("%s: %w", file, errCannotDecrypt)

	paths := printablePaths(loaded.Tree.Branches, loaded.Format)
	key, err := loaded.Tree.Metadata.GetDataKeyWithKeyServices(
		[]keyservice.KeyServiceClient{keyservice.NewLocalClient()}, decryptionOrder)
	if err != nil {
		return decryptedFile{}, fail
	}

	listComments := commentsInLists(loaded.Tree.Branches)
	cipher := &collectingCipher{inner: aes.NewCipher(), paths: paths}
	if _, err := loaded.Tree.Decrypt(key, cipher); err != nil || cipher.failed {
		return decryptedFile{}, fail
	}
	for _, c := range listComments {
		c.restore()
	}

	return decryptedFile{
		Format:   loaded.Format,
		Whole:    !isStructured(loaded.Format) || !optionsFromMetadata(loaded.Tree.Metadata).SelectsWhatToEncrypt(),
		Branches: loaded.Tree.Branches,
		Secrets:  cipher.secrets,
	}, nil
}

// listComment is a comment inside a list. sops walks a list without wrapping a
// decrypted comment back into a sops.Comment, as it does for a map entry, and
// the collecting cipher passes a plaintext one through as a string: the
// position is remembered so decryptFile can turn the string back.
type listComment struct {
	list    []any
	index   int
	comment sops.Comment
}

// restore turns a comment that decryption left as a string back into a comment.
// Decryption replaces the items of a list in place, so the position is stable.
func (c listComment) restore() {
	if text, isString := c.list[c.index].(string); isString {
		c.list[c.index] = sops.Comment{Value: text, Inline: c.comment.Inline}
	}
}

// commentsInLists returns the comments that sit inside the lists of the tree.
func commentsInLists(branches sops.TreeBranches) []listComment {
	var found []listComment
	var visit func(value any)
	visit = func(value any) {
		switch v := value.(type) {
		case sops.TreeBranch:
			for _, item := range v {
				visit(item.Value)
			}
		case []any:
			for i, element := range v {
				if comment, isComment := element.(sops.Comment); isComment {
					found = append(found, listComment{list: v, index: i, comment: comment})
					continue
				}
				visit(element)
			}
		}
	}
	for _, branch := range branches {
		visit(branch)
	}
	return found
}
