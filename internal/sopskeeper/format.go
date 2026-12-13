package sopskeeper

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/stores/dotenv"
	"github.com/getsops/sops/v3/stores/ini"
	"github.com/getsops/sops/v3/stores/json"
	"github.com/getsops/sops/v3/stores/yaml"
)

// storeFor returns the sops store that reads and writes the format.
func storeFor(format formats.Format) sops.Store {
	switch format {
	case formats.Binary:
		return json.NewBinaryStore(&config.JSONBinaryStoreConfig{})
	case formats.Dotenv:
		return dotenv.NewStore(&config.DotenvStoreConfig{})
	case formats.Ini:
		return ini.NewStore(&config.INIStoreConfig{})
	case formats.Json:
		return json.NewStore(&config.JSONStoreConfig{})
	case formats.Yaml:
		return yaml.NewStore(&config.YAMLStoreConfig{})
	default:
		panic(fmt.Sprintf("sopskeeper: unknown sops format %d", format))
	}
}

// probeOrder is the order in which formats are tried when the one implied by
// the path holds no sops metadata.
var probeOrder = []formats.Format{
	formats.Yaml,
	formats.Json,
	formats.Dotenv,
	formats.Ini,
	formats.Binary,
}

// Loaded is a file recognised as sops-encrypted, with the format it was read in.
type Loaded struct {
	Format formats.Format
	Tree   sops.Tree
}

// LoadEncrypted reports whether data is a sops-encrypted file. The format
// implied by path is tried first, then the rest in probeOrder, so an encrypted
// file saved under an unrelated name (.env.production, kubeconfig) is found.
// The rest are tried only when data holds an encrypted value: every sops file
// does (its MAC is one), and some stores (INI) take quadratic time on large
// text of another format.
func LoadEncrypted(path string, data []byte) (Loaded, bool) {
	byPath := formats.FormatForPath(path)
	if tree, ok := loadAs(byPath, data); ok {
		return Loaded{Format: byPath, Tree: tree}, true
	}
	if !bytes.Contains(data, []byte(encryptedPrefix)) {
		return Loaded{}, false
	}

	for _, format := range probeOrder {
		if format == byPath {
			continue
		}
		if tree, ok := loadAs(format, data); ok {
			return Loaded{Format: format, Tree: tree}, true
		}
	}
	return Loaded{}, false
}

// loadAs reads data as an encrypted file of the format; ok is true only when
// the tree carries the sops version and MAC.
func loadAs(format formats.Format, data []byte) (sops.Tree, bool) {
	tree, err := storeFor(format).LoadEncryptedFile(data)
	hasMetadata := tree.Metadata.Version != "" && tree.Metadata.MessageAuthenticationCode != ""
	return tree, err == nil && hasMetadata
}

// sopsMetadataKey matches the sops metadata entry of every store: the sops:
// key of YAML, the "sops" key of JSON (and binary), the sops_ keys of dotenv
// and the [sops] section of INI. Each is anchored to the start of a line, as
// sops writes it: a "sops" key inside a one-line JSON literal of a test is not.
var sopsMetadataKey = regexp.MustCompile(`(?m)^sops:|^\s*"sops"\s*:|^sops_\w+=|^\[sops\]`)

// HasSopsMarks reports whether data looks like a file encrypted by sops: it
// holds an encrypted value and a sops metadata entry. A file with both that
// LoadEncrypted rejects was broken after sops wrote it (by a hand edit); the
// metadata entry keeps out documents that only quote an encrypted value.
func HasSopsMarks(data []byte) bool {
	return bytes.Contains(data, []byte(encryptedPrefix)) && sopsMetadataKey.Match(data)
}

// mayBeSopsFile reports whether path is a name a sops file is saved under: one
// whose extension sops reads as YAML, JSON, dotenv or INI, one without an
// extension (kubeconfig), a .env.* name (.env.production) or a .enc suffix.
// Any other file (.md, .py, .go) that holds sops' marks is quoting them, as
// documentation or a test fixture.
func mayBeSopsFile(path string) bool {
	base := filepath.Base(path)
	isStructured := IsStructured(formats.FormatForPath(path))
	hasNoExtension := filepath.Ext(base) == ""
	isEnvVariant := strings.Contains(base, ".env.")
	isEnc := strings.HasSuffix(base, ".enc")
	return isStructured || hasNoExtension || isEnvVariant || isEnc
}

// IsStructured reports whether the format has keys that can be encrypted
// selectively; binary files are encrypted as a whole.
func IsStructured(f formats.Format) bool {
	return f != formats.Binary
}
