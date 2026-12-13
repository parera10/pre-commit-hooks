# pre-commit-hooks

A collection of [pre-commit](https://pre-commit.com) hooks. Each hook is an
entry in `.pre-commit-hooks.yaml`; Go hooks share one module, with one binary
per hook in `cmd/<hook>/` and its logic in `internal/<hook>/`.

| Hook | What it does |
|---|---|
| [`sops-keeper`](#sops-keeper) | Rejects commits of files that [sops](https://getsops.io/docs/) should have encrypted |

## sops-keeper

Repositories that use sops declare in `.sops.yaml` which files must be
encrypted (`creation_rules[].path_regex`) and which parts of each file
(`encrypted_regex`, `unencrypted_suffix`, ...). Nothing stops you from
committing such a file in plaintext, or from adding a plaintext value by hand
to an already encrypted file. `sops-keeper` rejects the commit in those cases.

It uses sops itself as a library, so the choice of rule, the file format
detection and the decision of what gets encrypted match sops exactly. It never
decrypts anything and needs no keys, and it never needs the `sops` binary.
It **never prints a value or a comment**, only the file, the key path
(`db:password`) and the reason.

### Usage

```yaml
repos:
  - repo: https://github.com/parera10/pre-commit-hooks
    rev: v0.1.0
    hooks:
      - id: sops-keeper
        # args: [--require-all]
```

### Arguments

| Argument | Meaning |
|---|---|
| `--require-all` | The rule without `path_regex` also forces encryption of every file that falls on it |
| `--config <path>` | Path to `.sops.yaml`, like `sops --config`. `SOPS_CONFIG` is honoured too |

Only these two flags are read, before the first file name; everything else
is a file name (pre-commit passes the staged files), even one that starts with
`-`, and `--` ends the flags. To skip files use the standard `exclude:` of
pre-commit; the files of git and pre-commit are never checked: the `.sops.yaml` in use,
`.sops-keeper.yaml`, `.pre-commit-config.yaml`, `.gitmodules`, `.mailmap` and
`.git-blame-ignore-revs` (only at the repository root) and `.gitignore` and
`.gitattributes` (in any directory). If no `.sops.yaml` is found (searched upwards, as sops does) or it has
no `creation_rules`, the hook succeeds without reading any file.

Like sops run from the repository root, the hook uses a single
configuration: the `.sops.yaml` found from the root (searched upwards), or
the one given with `--config` or `SOPS_CONFIG`. A `.sops.yaml` in a
subdirectory (`k8s/.sops.yaml`) is ignored, so the files under it are checked
only against the root configuration, or not at all if there is none, and the
nested `.sops.yaml` is checked like any other file (only the configuration in
use is skipped). For one configuration per directory, add one hook entry per
configuration with `--config` and a `files:` pattern; `path_regex` is matched
against the path relative to that configuration's directory, as in sops.

### What is checked

The rule for a file is chosen like sops does: the first `creation_rule` that
matches wins, and a rule without `path_regex` matches everything and ends the
search.

| Rule sops would apply | Plaintext file | Encrypted file | Broken encrypted file |
|---|---|---|---|
| With `path_regex` | violation: unencrypted file | checks (a) and (b) | violation: sops cannot read it |
| Without `path_regex`, with `--require-all` | violation: unencrypted file | checks (a) and (b) | violation: sops cannot read it |
| Without `path_regex`, without `--require-all` | content review (c) | checks (a) and (b) | violation: sops cannot read it |
| None | not checked | not checked | not checked |

- **(a)** Values or comments that, according to the encryption options stored
  in the file's `sops:` block, should be `ENC[...]` but are plaintext (edited
  by hand).
- **(b)** The same check against the options of the *current* `.sops.yaml`
  rule: the policy changed and the file was encrypted with the old one.
- **(c)** For a plaintext file under the catch-all rule, only when that rule
  chooses what to encrypt (`encrypted_regex`, `encrypted_suffix` or
  `encrypted_comment_regex`): if sops would encrypt something in it, the file
  must be encrypted. Files that do not parse in their format (e.g. Helm
  templates) are skipped.
- **Non-string keys in (c).** A plaintext file with non-string keys (`404:`,
  `true:`) is still scanned, with those keys read as text, and is flagged if it
  holds a value the rule selects. sops itself cannot encrypt that file until
  those keys are quoted (`"404":`): quote them before running `sops encrypt`.
  An integer value of 2^63 or more cannot be walked, and the hook exits with
  code 2 for that file (a known limitation). A composite key (a map or list used as a
  key) does not load in sops' YAML store, so the file is skipped like a Helm
  template; sops cannot encrypt it either.

A **broken encrypted file** holds an `ENC[AES256_GCM,...]` value and a sops
metadata entry at the start of a line (a `sops:` line, a `"sops":` key, a
`sops_...=` dotenv key or an INI `[sops]` section), but no sops store can load
it: a hand edit broke it (a duplicated YAML key, a dotenv line without `=`, a
tab in YAML), and `sops decrypt` fails on it too. It is never read as
plaintext, which would let the value added by hand through under the
catch-all rule. Only names a sops file is saved under count: a `.yaml`,
`.yml`, `.json`, `.env` or `.ini` extension, no extension (`kubeconfig`), a
`.env.*` name (`.env.production`) or a `.enc` suffix. Any other file, such as
a `README.md` with a sops example or a test fixture in a `.py` file, is checked
as plaintext, and so is a document that only quotes an `ENC[...]` value.

The six partial-encryption options are honoured (`unencrypted_suffix`,
`encrypted_suffix`, `unencrypted_regex`, `encrypted_regex`,
`unencrypted_comment_regex`, `encrypted_comment_regex`). As in sops, they only
apply to YAML, JSON, dotenv and INI; any other file is binary and encrypted
whole.

### Output

Messages go to stderr, grouped by file. A comment is named by the key path
it sits under, or `(root)` at the top level:

```
secrets/db.yaml: file is not encrypted (rule 2 of .sops.yaml)
secrets/app.env: sops-encrypted file that sops cannot read (edited by hand?)
config/app.yaml: plaintext value at db:password (edited by hand: use sops edit)
config/app.yaml: plaintext comment at db (edited by hand: use sops edit)
config/api.yaml: must be re-encrypted with the current rule: token
  (sops decrypt + sops encrypt; sops updatekeys is not enough)
config/api.yaml: must be re-encrypted with the current rule: comment at db
  (sops decrypt + sops encrypt; sops updatekeys is not enough)
values.yaml: contains db:password, which rule 3 of .sops.yaml requires to be encrypted
values.yaml: contains a comment at (root), which rule 3 of .sops.yaml requires to be encrypted
```

A key path segment is printed only if it is a plain name: letters, digits,
`_`, `.` and `-`, at most 64 characters. Any other segment is printed as
`(unprintable key)`, because a key is not always a name: sops' dotenv
store takes everything before the first `=` as the key, so a mistyped line
(`API_TOKEN: <base64>==`) or an indented comment would put the secret in the
path. Two more cases are printed as `(unprintable key)` too:

- in dotenv and INI, a key whose value is empty or starts with `=`: a base64
  secret pasted on a line of its own is split at its padding (`dG9rZW4==`
  becomes the key `dG9rZW4` with the value `=`);
- in every format, a segment of 16 or more characters that mixes upper case,
  lower case and digits and has no `_`, `-` or `.`: it looks like a token,
  not a name.

These rules are a heuristic, not a guarantee. A secret pasted where a key
goes can still look like a plain name and be printed in full, for example a
GitHub token (`ghp_...`, it has a `_`), an AWS access key id (upper case and
digits only) or a lower-case hex string. Messages are not masked any further
on purpose: the key path is what tells you where to look. If a message shows
a secret as a key, the secret is already in plaintext in that file and in the
output, wherever it went (your terminal, a CI log): remove it from the file
and rotate it.

Exit codes: `0` no violations, `1` violations, `2` the check could not run:
a configuration error (an unreadable `.sops.yaml`, a `path_regex` or option
regex that does not compile, a rule with more than one partial-encryption
option, `--config` without a path), a file that cannot be read, a file sops
cannot walk (an encrypted file with a non-string key, an integer of 2^63 or
more),
or active sops auditing. Errors name the file but never quote its content.

### First install is slow

pre-commit compiles the hook with `go install`. sops pulls the AWS, GCP, Azure
and Vault SDKs, so the first install takes about a minute and the binary is
about 60 MB. pre-commit caches it per hook version, so later runs are instant.

### Limitation: `/etc/sops/audit.yaml`

Importing sops runs its audit package, which reads `/etc/sops/audit.yaml`. If
that file exists, the hook's internal encryption passes would send fake audit
events, so the hook refuses to run: it exits with code 2 and an explanatory
message. Skip it on such machines with `SKIP=sops-keeper git commit ...`.

## Development

```sh
go vet ./... && golangci-lint run && go test ./...
bash scripts/e2e-try-repo.sh   # end to end with pre-commit try-repo
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the rules a change must keep,
commits, pull requests and releases.

## License

MIT, see [LICENSE](LICENSE).
