# tosher

## Overview

`tosher` is a Python CLI tool that finds secrets in files and folders before they are shared or published. It looks for API keys and tokens, private keys, passwords in code, configuration files, URLs, and connection strings, password hashes, and files that should not leave the machine, such as `.env`. It scans files on disk, the files git would publish, the changes staged for the next commit, or the whole history of a repository. Findings are shown masked and written to the terminal, a report file, JSON, or CSV. The exit code tells scripts and git hooks whether anything was found. The name comes from the toshers of Victorian London, who searched the sewers for anything of value.

## Files

1. `tosher.py`: The main script containing all logic, the rules, and the built-in help reference.
2. `.tosherignore`: Optional file in a scanned folder. Holds the files and findings that should not be reported.

## Dependencies

- **Python** 3.8 or later
- **rich**: Terminal output. Install with:

  ```sh
  pip3 install rich
  ```

  If `pip3` refuses with `externally-managed-environment` (e.g., Homebrew Python), install into a virtual environment instead:

  ```sh
  python3 -m venv ~/.venvs/tosher
  ~/.venvs/tosher/bin/pip install rich
  ```

- **git**: Needed only for `-g`, `--staged`, and `--history`.

## Installation

Run the script directly:

```sh
python3 tosher.py
```

Or add an alias to your `.zshrc` to call it from anywhere:

```zsh
alias tosher="python3 /path/to/tosher.py"
```

When using a virtual environment, point the alias at its Python:

```zsh
alias tosher="~/.venvs/tosher/bin/python /path/to/tosher.py"
```

To check every commit before it is made, save this as `.git/hooks/pre-commit` in a repository and make it executable with `chmod +x`:

```sh
#!/bin/sh
python3 /path/to/tosher.py --staged
```

## Usage

```text
python3 tosher.py [options] [files or directories...]
python3 tosher.py --staged [options] [repository]
python3 tosher.py --history [options] [repository]
python3 tosher.py rules
```

If no target is given, the current directory is used. Subdirectories are searched only with `-r`.

Without a command, `tosher` scans the given files and directories as they are on disk. With `-g` it scans only the files that git tracks or would add, so files covered by `.gitignore` are left out. With `--staged` it scans what is staged for the next commit, and with `--history` every commit in the repository. `rules` lists the rules and their names.

### Options

| Option | Description |
| --- | --- |
| `-r, --recursive` | Recursively search subdirectories |
| `-d, --depth N` | Recursive search limited to N levels (`2` = one level of subdirectories) |
| `-g, --git` | Scan only files that git tracks or would add |
| `--staged` | Scan what is staged for the next commit |
| `--history` | Scan every commit in the repository |
| `-o, --output FILE` | Write the findings to a file, one line per finding |
| `-f, --force` | Overwrite existing report and export files |
| `-t, --timestamp` | Append a timestamp to output filenames |
| `-q, --quiet` | Suppress per-finding output; show only the summary |
| `-j, --jobs N` | Run N parallel workers (default: CPU count) |
| `-L, --follow` | Follow symbolic links |
| `-A, --all` | Include junk, dev, and binary files |
| `--junk` | Include macOS and Windows junk files |
| `--dev` | Include development directories |
| `--binary` | Scan binary files too |
| `--ext LIST` | Only scan files with these comma-separated extensions |
| `--include LIST` | Only scan files matching these comma-separated glob patterns |
| `--ignore LIST` | Add comma-separated glob ignore patterns |
| `--max-size SIZE` | Skip files larger than SIZE (default: `10M`) |
| `--only LIST` | Use only these comma-separated rules |
| `--skip LIST` | Do not use these comma-separated rules |
| `--reveal` | Show secrets in full instead of masked |
| `--no-ignore` | Do not read `.tosherignore` files or `tosher:ignore` comments |
| `--json FILE` | Export findings as JSON (`-` writes to stdout) |
| `--csv FILE` | Export findings as CSV (`-` writes to stdout) |
| `--dry-run` | Preview what would be scanned without reading any files |
| `--version` | Print version and exit |
| `-h, --help` | Show help |

### Rules

| Group | Finds |
| --- | --- |
| Keys and tokens | AWS, GitHub, GitLab, Slack, Discord, Stripe, Google, Azure Storage, OpenAI, Anthropic, Hugging Face, npm, PyPI, Docker, SendGrid, Telegram, DigitalOcean, Shopify, Atlassian, Grafana, HashiCorp Vault, Postman, age, JSON Web Tokens |
| Private keys | PEM, OpenSSH, and PGP private key blocks |
| Passwords | Values assigned to names such as `password`, `secret`, `token`, or `api_key`, passwords in URLs, connection strings, `Authorization` headers, XML elements, and commands (`curl -u`, `sshpass -p`, `mysql -p`) |
| Password hashes | bcrypt, SHA-256 and SHA-512 crypt, Argon2 |
| File names | `.env` files, key stores (`.p12`, `.pfx`, `.jks`, `.kdbx`, `.ppk`), credential files (`.netrc`, `.git-credentials`, `.pgpass`, `.htpasswd`, `.pypirc`, `master.key`), command history files, Terraform state |

Run `python3 tosher.py rules` to list the rule names used by `--only` and `--skip`.

### Default ignores

| Group | Skipped | Include with |
| --- | --- | --- |
| Junk | `.DS_Store`, `._*`, `.Spotlight-V100`, `.Trashes`, `.fseventsd`, `Thumbs.db`, `desktop.ini`, and similar | `--junk` |
| Dev | `.git`, `.svn`, `node_modules`, `__pycache__`, `venv`, `.venv`, `.terraform`, `*.pyc`, and similar | `--dev` |
| Symlinks | Symbolic links to files and directories | `-L` |
| Binary | Files with binary content | `--binary` |
| Large | Files over 10 MB | `--max-size` |

Hidden files and directories are scanned, because that is where files such as `.env` and `.npmrc` live.

### Ignoring findings

A line that contains `tosher:ignore` is not reported:

```python
SAMPLE_KEY = "..."  # tosher:ignore
```

A `.tosherignore` file in the current or scanned directory is read automatically. It holds one glob pattern or one fingerprint per line, and lines starting with `#` are comments. A pattern leaves files out of the scan. A fingerprint is the 16-character code printed with each finding and silences that one secret wherever it appears:

```text
# test data
tests/fixtures/
*.example
3f9a1c2b7d4e5f60
```

### Examples

Scan all files in the current directory:

```sh
python3 tosher.py
```

Recursively scan a folder:

```sh
python3 tosher.py -r ./project
```

Scan a single file:

```sh
python3 tosher.py config.yml
```

Recursively scan only what git would publish:

```sh
python3 tosher.py -r -g
```

Scan the staged changes before a commit:

```sh
python3 tosher.py --staged
```

Scan the whole history before a repository is made public:

```sh
python3 tosher.py --history
```

Recursively scan a folder and export to JSON:

```sh
python3 tosher.py -r ./project --json findings.json
```

Look only for private keys and AWS keys:

```sh
python3 tosher.py -r --only private-key,aws-access-key,aws-secret-key
```

Dry-run to preview what would be scanned:

```sh
python3 tosher.py -r --dry-run ./project
```

Scan text from another command:

```sh
pbpaste | python3 tosher.py -
```

Stop a script when something is found:

```sh
python3 tosher.py -r -g -q && git push
```

## Output

**Per-finding lines** (suppressed with `-q`):

```text
✗ Environment file: .env  6a6a7cd89dca4b6a
✗ Generic secret: .env:1  DB_PASSWORD = lqsa************  a7ed28d77468f4b9
✗ Private key: config/id_rsa:1  -----BEGIN OPENSSH PRIVATE KEY-----  2f55030005c4a72a
✗ AWS access key: src/app.py:2  AKIA************  dd06e258db295e19
✗ Password in URL: src/app.py:9  postgres://app:f8r***********@db.internal  74d2832462d5026b
```

Each line shows the rule, the file and line number, the masked secret, and the fingerprint. With `--history`, the commit and its date follow.

**Summary** (printed for directory runs):

```text
╭─ tosher ─────────────────────────────────────────────────────────────╮
│                                                                    │
│   Findings       12 in 4 files                                     │
│   Scanned        6 files                                           │
│   Ignored        1                                                 │
│   Skipped        2 (dev 1, binary 1)                               │
│   Failed         0                                                 │
│   Size           1.21 kB                                           │
│   Time           5ms                                               │
│   Rules          Generic secret 5, AWS access key 1, AWS secret    │
│                  key 1, Environment file 1, GitHub token 1,        │
│                  Password in URL 1, Private key 1, Stripe live     │
│                  key 1                                             │
│                                                                    │
╰────────────────────────────────────────────────────────────────────╯
```

The exit code is `0` when nothing is found, `1` when secrets are found, and `2` on errors or unreadable files, making it safe to use in scripts and git hooks.

**Piped output and report files** use one plain line per finding, with the rule name used by `--only` and `--skip`:

```text
.env: env-file 6a6a7cd89dca4b6a
src/app.py:2: aws-access-key dd06e258db295e19 AKIA************
```

With `--history`, each line starts with the commit (e.g., `7829e6ec:docs/quickstart.rst:657: ...`).

**Output file naming**: with `-t`, a timestamp is added to report and export filenames (e.g., `findings.json` → `findings_20261210-143022.json`).

## Notes

- A clean result means that no rule matched. It does not prove that a folder holds no secrets, so treat `tosher` as a safety net and not as a guarantee.
- `tosher` does not check whether a found key still works. A secret that was published should be replaced, even if it was removed afterwards.
- Secrets are masked in the terminal, in report files, and in exports. Use `--reveal` to see them in full. The body of a private key is never printed.
- A fingerprint is made from the rule and the secret, not from the place where it was found. The same secret has the same fingerprint in every file, so one line in `.tosherignore` covers all its copies.
- Values that look like placeholders, variable references, file paths, or plain words are not reported (e.g., `changeme`, `${DB_PASSWORD}`, `your_api_key_here`). This keeps false alarms down, but it also means that a password that is an ordinary word is not reported.
- Anti-forgery tokens (CSRF, XSRF) are not reported, because they are sent to every visitor and are not credentials.
- In source code only quoted values are checked. Unquoted values (e.g., `DB_PASSWORD=...`) are checked in configuration, shell, and text files: `.env`, `.envrc`, `.ini`, `.cfg`, `.conf`, `.cnf`, `.properties`, `.yml`, `.yaml`, `.sh`, `.bash`, `.zsh`, `.txt`, `.log`, `.md`, and files without an extension.
- When one piece of text matches several rules, it is reported once, by the most specific rule.
- `-g` asks git for the tracked files and the untracked files that are not ignored. `--staged` reads the staged content, not the working copy, so it checks exactly what the commit will hold.
- `--history` reads the lines added by every commit on all branches and tags. A secret is reported once per file, with the oldest commit that added it. Removing a secret in a later commit does not remove it from the history.
- Subdirectories that were not searched are counted in the `Skipped` line of the summary, and a note points to `-r`.
- Binary files are recognised by their content and skipped, but the file name rules still apply to them. UTF-16 text files are read as text.
- Archives, compressed files, and office documents are not unpacked.
- Online-only files in cloud folders (e.g., Dropbox, iCloud Drive) are downloaded when they are scanned, because their content has to be read.
- Scans of 3,000 or more files, or of 50 MB or more, are run by a pool of worker processes.
- Existing report and export files are never overwritten without `-f`.
- When the output is piped, only the plain finding lines are written to stdout. The header, progress bar, and summary go to the terminal and do not end up in the pipe.
- A single file given as the only target prints just its findings, without the header and summary.
- Ignore and include patterns are matched against both the filename and the path. Matching is case-insensitive.

## Contributions

Contributions are welcome! Feel free to submit issues or pull requests to improve the tool.
