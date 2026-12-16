package sopskeeper

import (
	"errors"
	"regexp"

	"github.com/getsops/sops/v3"
)

// errMultipleOptions repeats the message sops prints for a .sops.yaml rule
// with more than one of these options (config/config.go of sops v3.13.3).
var errMultipleOptions = errors.New(
	"cannot use more than one of encrypted_suffix, unencrypted_suffix, encrypted_regex, " +
		"unencrypted_regex, encrypted_comment_regex, or unencrypted_comment_regex for the same rule",
)

// encryptionOptions are the sops settings that decide which values of a file get encrypted.
type encryptionOptions struct {
	UnencryptedSuffix       string `yaml:"unencrypted_suffix"`
	EncryptedSuffix         string `yaml:"encrypted_suffix"`
	UnencryptedRegex        string `yaml:"unencrypted_regex"`
	EncryptedRegex          string `yaml:"encrypted_regex"`
	UnencryptedCommentRegex string `yaml:"unencrypted_comment_regex"`
	EncryptedCommentRegex   string `yaml:"encrypted_comment_regex"`
}

// Validate fails when more than one option is set or a regex does not compile.
func (o encryptionOptions) Validate() error {
	set := 0
	for _, v := range o.all() {
		if v != "" {
			set++
		}
	}
	if set > 1 {
		return errMultipleOptions
	}
	for _, expr := range []string{o.UnencryptedRegex, o.EncryptedRegex, o.UnencryptedCommentRegex, o.EncryptedCommentRegex} {
		if _, err := regexp.Compile(expr); err != nil {
			return err
		}
	}
	return nil
}

// WithDefault returns the options sops applies when none is set.
func (o encryptionOptions) WithDefault() encryptionOptions {
	if o == (encryptionOptions{}) {
		return encryptionOptions{UnencryptedSuffix: sops.DefaultUnencryptedSuffix}
	}
	return o
}

// SelectsWhatToEncrypt reports whether the options list what to encrypt,
// instead of what to leave in clear.
func (o encryptionOptions) SelectsWhatToEncrypt() bool {
	return o.EncryptedRegex != "" || o.EncryptedSuffix != "" || o.EncryptedCommentRegex != ""
}

// optionsFromMetadata reads the options a sops file stores in its metadata.
func optionsFromMetadata(m sops.Metadata) encryptionOptions {
	return encryptionOptions{
		UnencryptedSuffix:       m.UnencryptedSuffix,
		EncryptedSuffix:         m.EncryptedSuffix,
		UnencryptedRegex:        m.UnencryptedRegex,
		EncryptedRegex:          m.EncryptedRegex,
		UnencryptedCommentRegex: m.UnencryptedCommentRegex,
		EncryptedCommentRegex:   m.EncryptedCommentRegex,
	}
}

// ApplyTo writes the options into the metadata.
func (o encryptionOptions) ApplyTo(m *sops.Metadata) {
	m.UnencryptedSuffix = o.UnencryptedSuffix
	m.EncryptedSuffix = o.EncryptedSuffix
	m.UnencryptedRegex = o.UnencryptedRegex
	m.EncryptedRegex = o.EncryptedRegex
	m.UnencryptedCommentRegex = o.UnencryptedCommentRegex
	m.EncryptedCommentRegex = o.EncryptedCommentRegex
}

func (o encryptionOptions) all() [6]string {
	return [6]string{
		o.UnencryptedSuffix,
		o.EncryptedSuffix,
		o.UnencryptedRegex,
		o.EncryptedRegex,
		o.UnencryptedCommentRegex,
		o.EncryptedCommentRegex,
	}
}
