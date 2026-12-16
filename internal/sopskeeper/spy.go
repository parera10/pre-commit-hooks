package sopskeeper

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
)

// encryptedPrefix starts every value encrypted by sops with its AES256_GCM cipher.
const encryptedPrefix = "ENC[AES256_GCM,"

// unprintableKey replaces a key path segment that may not be a plain name.
const unprintableKey = "(unprintable key)"

// maxPrintableKey is the longest key path segment printed as it is.
const maxPrintableKey = 64

// minTokenLength is the shortest key looksLikeToken takes for a token.
const minTokenLength = 16

// aesKeySize is the size of the data key sops' AES-256 cipher takes. The spy
// never encrypts with it, but Tree.Encrypt passes it on.
const aesKeySize = 32

// encryptedValue is the regex sops' AES cipher decrypts (encre in aes/cipher.go
// of sops v3.13.3): a hand-typed ENC[AES256_GCM,...] without it is plaintext.
var encryptedValue = regexp.MustCompile(`^ENC\[AES256_GCM,data:(.+),iv:(.+),tag:(.+),type:(.+)\]`)

// printableKeyChars are the only characters of a key printed as it is. A key
// is not always a name: sops' dotenv store takes everything before the first
// "=" as the key, so a mistyped line or an indented comment becomes a key
// that holds a secret.
var printableKeyChars = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)

// errSpyDecrypt is returned if sops ever asks the spy to decrypt.
var errSpyDecrypt = errors.New("sopskeeper: the spy cipher cannot decrypt")

// finding is a value or comment that sops would encrypt but is not encrypted
// (or, in spyEverything mode, simply would be encrypted). It never carries the
// content, only where it is.
type finding struct {
	// Path is the key path joined with ":" and without a trailing ":"; a key
	// that may not be a plain name is replaced by unprintableKey.
	Path    string
	Comment bool
}

// spyMode selects what the spy records.
type spyMode int

const (
	// spyOnlyPlaintext records what sops would encrypt but is not an ENC[AES256_GCM, value.
	spyOnlyPlaintext spyMode = iota
	// spyEverything records every value and comment sops would encrypt.
	spyEverything
)

// spyCipher is a sops.Cipher that records what it is asked to encrypt.
type spyCipher struct {
	mode spyMode
	// paths maps the key paths sops passes, joined and without the trailing
	// ":", to the paths that can be printed.
	paths    map[string]string
	findings []finding
}

// Encrypt records the request and returns a string, as sops casts the result
// of a comment to one when UnencryptedCommentRegex is set.
func (s *spyCipher) Encrypt(plaintext any, _ []byte, additionalData string) (string, error) {
	value := plaintext
	comment := false
	if c, ok := plaintext.(sops.Comment); ok {
		value = c.Value
		comment = true
	}

	text, isString := value.(string)
	if isString && text == "" {
		// sops' AES cipher returns an empty string unchanged, so it is never
		// ENC[...]: neither plaintext that should be encrypted nor a secret.
		return "", nil
	}
	alreadyEncrypted := isString && encryptedValue.MatchString(text)
	if s.mode == spyEverything || !alreadyEncrypted {
		path, known := s.paths[strings.TrimSuffix(additionalData, ":")]
		if !known {
			path = unprintableKey
		}
		s.findings = append(s.findings, finding{Path: path, Comment: comment})
	}

	if isString {
		return text, nil
	}
	return "", nil
}

// Decrypt always fails: the spy only observes encryption.
func (s *spyCipher) Decrypt(string, []byte, string) (any, error) {
	return nil, errSpyDecrypt
}

// plaintextFindings runs sops' own Tree.Encrypt with a spy cipher and returns
// where the values and comments sops would encrypt are, according to mode.
// Going through Tree.Encrypt reuses sops' selection rules without copying them.
//
// format is the one branches were read in; it decides which keys can be
// printed (see printablePaths).
//
// It consumes branches: Tree.Encrypt replaces the values in the tree with what
// the cipher returns, so the caller must pass a fresh load on every call.
func plaintextFindings(branches sops.TreeBranches, opts encryptionOptions, mode spyMode, format formats.Format) ([]finding, error) {
	tree := sops.Tree{Branches: branches}
	opts.ApplyTo(&tree.Metadata)

	spy := &spyCipher{mode: mode, paths: printablePaths(branches, format)}
	if _, err := tree.Encrypt(make([]byte, aesKeySize), spy); err != nil {
		return nil, err
	}
	return spy.findings, nil
}

// printablePaths maps every key path in branches, joined with ":" as sops
// joins it for the cipher, to the same path with each segment passed through
// printableKey. It works on the segments, before they are joined: a key with
// ":" inside would otherwise split into parts that each look like a name.
// Two paths that join to the same text but print differently (keys "a:b" and
// "a" > "b") print as unprintableKey. format is the one branches were read in.
func printablePaths(branches sops.TreeBranches, format formats.Format) map[string]string {
	printer := pathPrinter{
		paths:         map[string]string{"": ""},
		keysFromLines: format == formats.Dotenv || format == formats.Ini,
	}
	for _, branch := range branches {
		printer.add(branch, nil, nil)
	}
	return printer.paths
}

// pathPrinter builds the map of printablePaths.
type pathPrinter struct {
	paths map[string]string
	// keysFromLines is set for dotenv and INI, whose stores split a line at
	// its first "=": a pasted secret with base64 padding ("dG9rZW4=") becomes
	// a key whose value is the rest of the padding.
	keysFromLines bool
}

// add records the paths under value, which sits at the key path raw (printed
// as shown). It follows the containers sops walks: maps and lists. Comments
// keep the path of their branch, and a non-string key makes sops' walk fail,
// so neither adds a path.
func (p pathPrinter) add(value any, raw, shown []string) {
	switch v := value.(type) {
	case sops.TreeBranch:
		for _, item := range v {
			key, ok := item.Key.(string)
			if !ok {
				continue
			}
			segment := printableKey(key)
			if p.keysFromLines && isSplitRemainder(item.Value) {
				segment = unprintableKey
			}
			itemRaw := slices.Concat(raw, []string{key})
			itemShown := slices.Concat(shown, []string{segment})
			joined := strings.Join(itemRaw, ":")
			printed := strings.Join(itemShown, ":")
			if previous, seen := p.paths[joined]; seen && previous != printed {
				printed = unprintableKey
			}
			p.paths[joined] = printed
			p.add(item.Value, itemRaw, itemShown)
		}
	case []any:
		for _, item := range v {
			p.add(item, raw, shown)
		}
	}
}

// isSplitRemainder reports whether a dotenv or INI value is what is left when
// a line that was not KEY=value is split at its first "=": nothing, or more
// "=". The value is only tested, never returned.
func isSplitRemainder(value any) bool {
	text, ok := value.(string)
	return ok && (text == "" || strings.HasPrefix(text, "="))
}

// printableKey returns key if it can only be a name, and unprintableKey if it
// could be a value or a comment that sops took for a key, or looks like a
// token: minTokenLength or more letters and digits, mixing upper case, lower
// case and digits, with no "_", "-" or "." that names use.
func printableKey(key string) string {
	if len(key) > maxPrintableKey || !printableKeyChars.MatchString(key) || looksLikeToken(key) {
		return unprintableKey
	}
	return key
}

// looksLikeToken reports whether key, already made of printableKeyChars, has
// the shape of a token rather than a name.
func looksLikeToken(key string) bool {
	if len(key) < minTokenLength || strings.ContainsAny(key, "_-.") {
		return false
	}
	hasUpper := strings.ContainsFunc(key, unicode.IsUpper)
	hasLower := strings.ContainsFunc(key, unicode.IsLower)
	hasDigit := strings.ContainsFunc(key, unicode.IsDigit)
	return hasUpper && hasLower && hasDigit
}
