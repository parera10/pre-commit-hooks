package sopskeeper

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// exceptionsFile is the file, at the repository root, where a person accepts
// a history match.
const exceptionsFile = ".sops-keeper.yaml"

// Allowance accepts the history matches of File. With a Key it only accepts
// the match of that key path, as the hook prints it.
type Allowance struct {
	File   string `yaml:"file"`
	Key    string `yaml:"key"`
	Reason string `yaml:"reason"`
}

// Exceptions is a parsed .sops-keeper.yaml.
type Exceptions struct {
	allow []Allowance
}

type exceptionsDoc struct {
	History struct {
		Allow []Allowance `yaml:"allow"`
	} `yaml:"history"`
}

// LoadExceptions parses the file at path. A missing file gives no exceptions.
func LoadExceptions(filePath string) (Exceptions, error) {
	data, err := os.ReadFile(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return Exceptions{}, nil
	}
	if err != nil {
		return Exceptions{}, fmt.Errorf("%s: %w", exceptionsFile, err)
	}
	var doc exceptionsDoc
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return Exceptions{}, fmt.Errorf("%s: %w", exceptionsFile, err)
	}
	for i, a := range doc.History.Allow {
		if strings.TrimSpace(a.File) == "" {
			return Exceptions{}, fmt.Errorf("%s: entry %d: file is required", exceptionsFile, i+1)
		}
		if strings.TrimSpace(a.Reason) == "" {
			return Exceptions{}, fmt.Errorf("%s: entry %d: reason is required", exceptionsFile, i+1)
		}
		// The placeholder stands for every key that cannot be printed, so it
		// would accept matches nobody has seen.
		if slices.Contains(strings.Split(a.Key, ":"), unprintableKey) {
			return Exceptions{}, fmt.Errorf("%s: entry %d: key %q is not a key path; "+
				"leave key out to cover the whole file", exceptionsFile, i+1, a.Key)
		}
	}
	return Exceptions{allow: doc.History.Allow}, nil
}

// Allows reports whether a match of keyPath in file is accepted. An entry's
// key is the path as printed, so (root) stands for the empty path of a
// top-level comment.
func (e Exceptions) Allows(file, keyPath string) bool {
	if keyPath == "" {
		keyPath = rootPath
	}
	return e.matches(file, func(a Allowance) bool { return a.Key == "" || a.Key == keyPath })
}

// AllowsFile reports whether every match of file is accepted.
func (e Exceptions) AllowsFile(file string) bool {
	return e.matches(file, func(a Allowance) bool { return a.Key == "" })
}

func (e Exceptions) matches(file string, keyOK func(Allowance) bool) bool {
	want := cleanSlash(file)
	for _, a := range e.allow {
		if cleanSlash(a.File) == want && keyOK(a) {
			return true
		}
	}
	return false
}

func cleanSlash(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}
