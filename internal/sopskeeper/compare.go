package sopskeeper

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
)

// plainVersion is a version of a file, as it was committed in the clear.
type plainVersion struct {
	// Path is where the version lived in the history of the file.
	Path string
	// Commit is the short (7 characters) hash of the commit.
	Commit string
	// Format is the one to parse Data with.
	Format formats.Format
	// Data is the content. It must never be printed or logged.
	Data []byte
}

// leak is a secret that an older plaintext version already held.
type leak struct {
	Secret  secretItem
	Version plainVersion
}

// loadedVersion is a plaintext version parsed in its own format. Nothing here
// is ever printed or written.
type loadedVersion struct {
	branches sops.TreeBranches
	// ok is false when Data is not valid in its format.
	ok bool
}

func loadVersion(v plainVersion) loadedVersion {
	if !isKnownFormat(v.Format) {
		return loadedVersion{}
	}
	branches, err := storeFor(v.Format).LoadPlainFile(v.Data)
	if err != nil {
		return loadedVersion{}
	}
	for _, branch := range branches {
		stringifyKeys(branch)
	}
	return loadedVersion{branches: branches, ok: true}
}

// isKnownFormat reports whether storeFor has a store for f (it panics for
// anything else).
func isKnownFormat(f formats.Format) bool {
	return slices.Contains(probeOrder, f)
}

// wholeMatch returns the first version identical to d, for a file that sops
// encrypts as a whole. A binary file is compared byte for byte. A structured
// file is compared by its pairs of key path and value, whatever their order
// and formatting, comments ignored; a version that does not load in its format
// is compared byte for byte with the plaintext emitted from d.
func wholeMatch(d decryptedFile, versions []plainVersion) (plainVersion, bool) {
	if !IsStructured(d.Format) {
		var content []byte
		for _, s := range d.Secrets {
			content = append(content, s.Value...)
		}
		for _, v := range versions {
			if bytes.Equal(v.Data, content) {
				return v, true
			}
		}
		return plainVersion{}, false
	}

	var emitted []byte
	var emittedDone bool
	for _, v := range versions {
		loaded := loadVersion(v)
		if !loaded.ok {
			if !emittedDone {
				emittedDone = true
				// A failure leaves emitted empty: nothing equals that but an
				// empty version, which holds no secret.
				emitted, _ = storeFor(d.Format).EmitPlainFile(d.Branches)
			}
			if len(emitted) > 0 && bytes.Equal(v.Data, emitted) {
				return v, true
			}
			continue
		}
		// A hand-added comment inside a YAML list is not a sops.Comment in d
		// (the decrypting cipher passes it through as a string). A string list
		// item that is a comment of the version is therefore ignored too.
		// Limitation: a real string value equal to such a comment is ignored as
		// well, which can only make a match look like a difference.
		comments := commentTexts(loaded.branches)
		if slices.Equal(treeIdentity(d.Branches, comments), treeIdentity(loaded.branches, nil)) {
			return v, true
		}
	}
	return plainVersion{}, false
}

// partialLeaks returns, for every secret of d with a value, the first version
// that holds that value as a scalar, as a comment, or (when the version does
// not load in its format) anywhere in its text.
func partialLeaks(d decryptedFile, versions []plainVersion) []leak {
	type index struct {
		loaded loadedVersion
		texts  map[string]bool
	}
	indexes := make([]*index, len(versions))
	indexOf := func(i int) *index {
		if indexes[i] == nil {
			loaded := loadVersion(versions[i])
			indexes[i] = &index{loaded: loaded}
			if loaded.ok {
				indexes[i].texts = textsOf(loaded.branches)
			}
		}
		return indexes[i]
	}

	var leaks []leak
	for _, secret := range d.Secrets {
		if secret.Value == "" {
			continue
		}
		for i, v := range versions {
			ix := indexOf(i)
			held := ix.texts[secret.Value] || ix.texts[strings.TrimSpace(secret.Value)]
			if !ix.loaded.ok {
				held = bytes.Contains(v.Data, []byte(secret.Value))
			}
			if held {
				leaks = append(leaks, leak{Secret: secret, Version: v})
				break
			}
		}
	}
	return leaks
}

// treeIdentity returns the sorted pairs of key path and value of the tree: list
// items indexed (comments do not count), comments skipped, and the strings of
// skipStrings skipped inside lists.
func treeIdentity(branches sops.TreeBranches, skipStrings map[string]bool) []string {
	var out []string
	for _, branch := range branches {
		out = walkBranch(out, "", branch, skipStrings)
	}
	slices.Sort(out)
	return out
}

func walkBranch(out []string, prefix string, branch sops.TreeBranch, skip map[string]bool) []string {
	for _, item := range branch {
		if _, isComment := item.Key.(sops.Comment); isComment {
			continue
		}
		out = walkValue(out, prefix+"/"+strconv.Quote(fmt.Sprint(item.Key)), item.Value, skip)
	}
	return out
}

func walkValue(out []string, path string, value any, skip map[string]bool) []string {
	switch v := value.(type) {
	case sops.TreeBranch:
		return walkBranch(out, path, v, skip)
	case []any:
		n := 0
		for _, element := range v {
			if _, isComment := element.(sops.Comment); isComment {
				continue
			}
			if s, isString := element.(string); isString && skip[s] {
				continue
			}
			out = walkValue(out, path+"["+strconv.Itoa(n)+"]", element, skip)
			n++
		}
		return out
	case sops.Comment:
		return out
	default:
		return append(out, path+"\x00"+fmt.Sprint(v))
	}
}

// commentTexts returns the texts of the comments of the tree.
func commentTexts(branches sops.TreeBranches) map[string]bool {
	texts := map[string]bool{}
	collectTexts(branches, nil, texts)
	return texts
}

// textsOf returns the texts of the scalars and the comments of the tree.
func textsOf(branches sops.TreeBranches) map[string]bool {
	texts := map[string]bool{}
	collectTexts(branches, texts, texts)
	return texts
}

// collectTexts adds the comments of the tree to comments and its scalars to
// scalars; either may be nil. Both a comment and its trimmed text are added.
func collectTexts(branches sops.TreeBranches, scalars, comments map[string]bool) {
	addComment := func(c sops.Comment) {
		if comments != nil {
			comments[c.Value] = true
			comments[strings.TrimSpace(c.Value)] = true
		}
	}
	var visit func(value any)
	visitBranch := func(branch sops.TreeBranch) {
		for _, item := range branch {
			if c, ok := item.Key.(sops.Comment); ok {
				addComment(c)
				continue
			}
			visit(item.Value)
		}
	}
	visit = func(value any) {
		switch v := value.(type) {
		case sops.TreeBranch:
			visitBranch(v)
		case []any:
			for _, element := range v {
				visit(element)
			}
		case sops.Comment:
			addComment(v)
		case nil:
		default:
			if scalars != nil {
				scalars[fmt.Sprint(v)] = true
			}
		}
	}
	for _, branch := range branches {
		visitBranch(branch)
	}
}
