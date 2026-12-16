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

It uses sops v3.13.3 as a library: sops' own stores read and write every file
format, and sops' own tree walk decides what gets encrypted. Two parts are not
sops' code. The choice of rule is a copy of sops' unexported rule selection of
that version, kept in step by a test. The format is detected more widely than
sops does: sops reads a file in the format of its name (or `--input-type`),
while the hook also tries the other formats, so an encrypted file under an
unrelated name (`.env.production`, `kubeconfig`) is still recognised. By default
it never decrypts anything and needs no keys; only `--check-history` decrypts
(see [Credentials leaked in git history](#credentials-leaked-in-git-history)).
It never needs the `sops` binary.
It **never prints a value or a comment**, only the file, the key path
(`db:password`) and the reason.

### Usage

```yaml
repos:
  - repo: https://github.com/parera10/pre-commit-hooks
    rev: v0.2.0
    hooks:
      - id: sops-keeper
        # args: [--require-all]
```

To also reject encrypted files that keep a credential that was once committed
in plaintext (it decrypts with your sops keys, read the
[warning](#credentials-leaked-in-git-history) first):

```yaml
      - id: sops-keeper
        args: [--check-history]
        verbose: true
```

### Arguments

| Argument | Meaning |
|---|---|
| `--require-all` | The rule without `path_regex` also forces encryption of every file that falls on it |
| `--check-history` | Compare each encrypted file with its plaintext versions in git history. **Decrypts in memory with your sops keys** |
| `--config <path>` | Path to `.sops.yaml`, like `sops --config`. `SOPS_CONFIG` is honoured too |

The three flags combine freely. Only these flags are read, before the first
file name; everything else is a file name (pre-commit passes the staged
files), even one that starts with `-`, and `--` ends the flags. Before the
first file name, an argument that starts with `--` and is not an existing file
is a mistyped flag (`--conifg`): the hook exits with code 2 instead of taking
it for a file and silently running without the flag. To skip files
use the standard `exclude:` of pre-commit; the files of git and pre-commit are
never checked: the `.sops.yaml` in use, `.sops-keeper.yaml`,
`.pre-commit-config.yaml`, `.gitmodules`, `.mailmap` and
`.git-blame-ignore-revs` (only at the repository root) and `.gitignore` and
`.gitattributes` (in any directory). If no `.sops.yaml` is found (searched
upwards, as sops does) or it has no `creation_rules`, the hook succeeds
without reading any file.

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
whole. An encrypted binary file holds a single `data` key with the whole file
`ENC[...]`. Anything else under a binary name is checked as JSON: a sops JSON
file saved under a binary name (encrypted with `--input-type json`, such as
`secrets.json.enc`), or a binary file edited by hand. So a `data` pasted in
clear is reported, and so is a key added next to it, unless its name ends in
the unencrypted suffix (`_unencrypted` by default), as in any sops file. A
JSON file whose only key is `data` cannot be told from a binary file and is
read as one.

### Credentials leaked in git history

A file is often committed in plaintext first and encrypted later. Encrypting
it does not remove the plaintext from git history, so a credential that the
encrypted file keeps is still readable there and still active. With
`--check-history` the hook rejects the commit until that credential is rotated
(a new value encrypted).

> **Warning: `--check-history` decrypts.** It decrypts, in memory, with the
> sops keys of whoever commits (age key file or `SOPS_AGE_KEY`, PGP, KMS, GCP
> KMS, Azure Key Vault, Vault: the same services as `sops decrypt`). Enable it
> only where the keys of every encrypted file you commit are available:
> developer machines, not a CI without keys. A file that has plaintext
> versions and cannot be decrypted makes the hook exit with code 2. A file
> with no plaintext version is never decrypted, so no keys are needed for it.
> The decrypted content never leaves the hook's memory: it is not written to
> disk, passed to another process or put in the environment, and no value or
> comment is ever printed.

For every staged encrypted file that has a creation rule, the hook reads the
plaintext versions of it in the commits reachable from any ref
(`git log --all`, renames off). A version is plaintext when sops cannot load
it and it has no sops marks. Two sources count:

1. Every version of the same path.
2. Every version of a file that the index deletes in the same commit, when its
   last version is plaintext (encrypting and renaming at once, `secrets.yaml`
   to `secrets.enc.yaml`, is not a rename for git), and either:
   - it is in the same directory as the encrypted file, and its name is the
     encrypted file's name once the parts that only tell sops how to read it
     are dropped (`.yaml`, `.yml`, `.json`, `.env`, `.ini`, `.enc`, `.sops`),
     whatever its rule or kind: `db.yaml` and `db.enc.yaml`, `kubeconfig` and
     `kubeconfig.yaml`, `.env.prod` and `prod.env`;
   - or the current `.sops.yaml` would require it to be encrypted, and it is
     of the same kind as the encrypted file: both structured or both binary
     by their names, or, in the same directory, its content is valid in the
     encrypted file's format (a `kubeconfig` holding YAML, compared with a
     `.yaml` file).

   Other deletions are not read. A removed submodule or symbolic link is not a
   file and never counts, and neither does a file moved unchanged (`git mv`
   to another path): its content has not left the tree.

What is compared depends on the options stored in the encrypted file's own
`sops:` block (what was really encrypted), not on the current rule:

- **Encrypted whole** (a binary file, or a YAML, JSON, dotenv or INI file
  without `encrypted_regex`, `encrypted_suffix` or `encrypted_comment_regex`).
  A binary file is compared byte for byte; a structured file as the set of
  (key path, value) pairs, ignoring comments (a version that does not load is
  compared byte for byte). A file encrypted as binary under a structured name
  (`sops encrypt --input-type binary secrets/sa.json`) is also compared byte
  for byte. Identical to a plaintext version is a violation. A
  different content passes with a warning (below).
- **Partially encrypted** (one of those three options). Each decrypted value
  is compared, as a string, with every scalar of each plaintext version at any
  key path, so a renamed key does not hide it (`1234` and `"1234"` match). A
  version that does not load in its format is searched for the value as a
  substring. Each match is a violation at the key path of the value. Empty
  values are not encrypted by sops, so they never match. Encrypted comments are
  compared the same way.

#### The warning

A file encrypted whole whose content changed passes, but a credential it held
may be unchanged, and the hook cannot tell. It prints a warning, only in the
commit where the file stops being plaintext (its HEAD version is missing or
plaintext, or a deleted candidate was used); later commits do not repeat it.
pre-commit hides the output of a hook that passes unless the hook has
`verbose: true`. Without it the warning is printed but you never see it on a
commit that passes; violations are always shown, because they fail the hook.
That is why the usage example sets `verbose: true`. The hook prints nothing
when there is nothing to report, but with `verbose: true` pre-commit prints the
hook id and its duration on every run.

#### Exceptions: `.sops-keeper.yaml`

Some encrypted values are not credentials (the `username` of a Kubernetes
`Secret`, a host) or cannot be rotated, and history is not rewritten, so they
match forever. State why a match is acceptable in `.sops-keeper.yaml` at the
repository root (only read with `--check-history`; a missing file means no
exceptions):

```yaml
history:
  allow:
    - file: k8s/app-secret.yaml
      key: data:username        # key path as the hook prints it
      reason: not a credential
    - file: certs/legacy.bin    # no key: every match of the file
      reason: rotated at the source on 2026-12-13, old value revoked
```

`file` is the path relative to the repository root, `key` is the key path as
printed (`a:b:c`, or `(root)` for a top-level comment, matched exactly) and
`reason` is required and not empty. An entry without `key` covers every match
of the file, the warning included; it is the only way to cover a key printed
as `(unprintable key)`, which stands for any key that cannot be printed and so
is not accepted in `key`. An entry that
matches nothing is not an error. A file that does not parse, an unknown field,
an entry without `file` or `reason`, or a `key` with `(unprintable key)` makes
the hook exit with code 2.

The file is read from the working tree at the repository root. pre-commit
stashes the unstaged changes of tracked files before it runs, but an
untracked `.sops-keeper.yaml` still counts on the machine that has it: commit
the file so its exceptions apply to everyone.

pre-commit runs the hook at the repository root. Run by hand from a
subdirectory, `--check-history` finds `.sops.yaml` from there, as sops does,
then works from the root: the files are named from the root in its messages.

#### Accepted gaps

The hook does not see:

- an encrypted file renamed after it was encrypted (the new path has no
  plaintext history, and the deleted old path was already encrypted);
- a plaintext file deleted in one commit and its encrypted version added under
  another name in a later one;
- a plaintext file renamed and encrypted in one commit into another directory,
  or under a name that differs by more than those parts (`tls.key` to
  `tls.yaml`, `values.yaml` to `values.secrets.yaml`, `secrets.yaml.dec` to
  `secrets.yaml`), unless its own path requires encrypting it and the kinds
  match (above);
- values left in the clear in an earlier encrypted version of the file: only
  plaintext versions are compared, so if an older rule left a value
  unencrypted (`encrypted_regex: ^token$` with an `apikey` next to it) and a
  stricter rule later encrypts the same value, it is not reported;
- a commit made with `--no-verify`.

It also does not rewrite history, does not prove that a rotated credential was
revoked at its source, and does not look for plaintext secrets that no staged
encrypted file relates to (that is the job of a tool like gitleaks).

#### Shallow and partial clones

The hook never downloads missing objects. In a shallow clone, or a partial
clone that lacks a blob it needs, the result could not be trusted, so it exits
with code 2 and asks you to fetch the full history (`git fetch --unshallow`)
or to drop the flag.

`--check-history` needs git 2.44 or later for this: the hook stops downloads
with `GIT_NO_LAZY_FETCH`, which older git ignores, so with an older git a
partial clone may download the missing objects from its remote instead of
failing.

#### Keys that prompt

The data key is obtained at most once per file, and only for a file with
plaintext versions. It uses sops' local key service (age, PGP, cloud KMS and
Vault keys, with your credentials), so a GPG pinentry or an age plugin may
prompt you, as it would for `sops decrypt`. The key types of a key group are
tried in the order `SOPS_DECRYPTION_ORDER` gives (a comma-separated list such
as `pgp,age`), as in `sops decrypt`; by default age first, then PGP, then the
rest. Every key is still tried if those fail. A repeated key type in it makes
the hook exit with code 2.
Remote key services (`sops decrypt --keyservice`) are not supported.

The hook runs as a single process (`require_serial`), so two runs never ask
for a PIN or a touch at the same time, and the history of the staged
encrypted files is read with one `git log` (pre-commit still splits a very
long list of files into a few runs, one after another). It runs serially
without `--check-history` too; set `require_serial: false` in your hook entry
to run it in parallel when you do not use the flag.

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

With `--check-history`, violations are grouped the same way. The commit is the
short hash of the newest commit that holds the matching plaintext version, and
the path of that version is printed only when it is not the checked file:

```
secrets/db.yaml: value at db:password is the same as in a plaintext version in git history (commit 1a2b3c4)
  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)
secrets/db.yaml: comment at db is the same as in a plaintext version in git history (commit 1a2b3c4)
  (rotate the credential and encrypt the new one; if it is not a credential, allow it in .sops-keeper.yaml)
secrets/app.bin: content is the same as a plaintext version in git history (old/app.bin, commit 5d6e7f8)
  (rotate the credentials and encrypt the new ones; if none is a credential, allow the file in .sops-keeper.yaml)
```

and the warning, which does not change the exit code:

```
sops-keeper: warning: secrets/app.bin was in plaintext in git history (commit 1a2b3c4).
  Its content changed, but a credential it held may be unchanged:
  make sure none of them is still active, or rotate them.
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
option, `--config` without a path, an unknown flag), a file that cannot be
read, a file sops cannot walk (an encrypted file with a non-string key, an
integer of 2^63 or more), or active sops auditing. Errors name the file but
never quote its content.
With `--check-history`, code `2` also covers: not inside a git repository or
git failing (`--check-history needs a git repository`, `git failed while
reading history`), a repository git refuses because another user owns it
(`--check-history: git refuses this repository because another user owns it;
if you trust it, add it with git config --global --add safe.directory
<path>`), a shallow
clone (`--check-history needs the full git history (this clone is shallow):
run git fetch --unshallow, or drop the flag`),
missing objects (a partial clone: `--check-history needs the full git history
(objects are missing, a partial clone?): fetch them, or drop the flag`), an
invalid `.sops-keeper.yaml`, a repeated key type in `SOPS_DECRYPTION_ORDER`
(`SOPS_DECRYPTION_ORDER: duplicate decryption key type "age"`), and a file
with plaintext versions that cannot be
decrypted (`<file>: cannot decrypt it to compare with its plaintext history
(are its sops keys available?)`). Leaked credentials are code `1`.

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
