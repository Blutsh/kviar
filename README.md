# kviar

Reversible word redaction for `.txt` files.

Words from your lists are replaced by keyed-hash tokens (`Acme` becomes something like `KV_9f2c41ab`). `kviar -r` puts them back. There is no mapping file: restore recomputes the tokens from the same word lists and key.

```
$ kviar -v -i -s clientA notes.txt
notes.txt:
     2  Acme
     2  (IPv4 addresses)
     1  dc01.acme.local
     1  John Smith
     6  total
notes.redacted.txt

$ kviar -r -i -s clientA notes.redacted.txt
notes.restored.txt
```

## Install

Copy `kviar` somewhere on your `PATH`. It needs bash 3.2+, awk, and `sha256sum` or `shasum`, which Git Bash, Linux and macOS already have.

## Usage

```
kviar [-v] [-r] [-i] [-f] [-s SCOPE]... [-w WORDFILE]... FILE.txt...
```

| Flag | Effect |
|---|---|
| (none) | Redact `notes.txt` into `notes.redacted.txt` |
| `-r` | Restore into `notes.restored.txt`. Pass the same `-i`, `-s` and `-w` as when redacting |
| `-i` | Also scramble IPv4 addresses into other IPv4 addresses |
| `-v` | Print hits per word on stderr, highest first |
| `-s NAME` | Also load the list `$KVIAR_HOME/NAME` (repeatable) |
| `-w PATH` | Also load a word file from any path (repeatable) |
| `-f` | Overwrite an existing output file |

The original file is never modified, and restore never writes over it.

## Word lists

`KVIAR_HOME` defaults to `~/.kviar`:

```
~/.kviar/
  default     always loaded when present
  clientA     loaded with -s clientA
  key         generated on first use
```

A list has one entry per line. Phrases are allowed, blank lines and lines starting with `#` are ignored.

```
# clients
Acme
John Smith
dc01.acme.local
```

## Matching

- Whole words only: `art` does not hit `party`. A word character is an ASCII letter, a digit or `_`; anything else is a boundary, including accented letters and typographic quotes. This can over-redact (`art` hits `artère`) but never under-redacts because of punctuation.
- Case is ignored for ASCII letters, so `Acme` also hits `ACME` and `acme`. All three get the same token, and restore writes the spelling from the list.
- Entries are literal. `10.0.0.1` and `C++` need no escaping.
- Longer entries are applied first, so `John Smith` wins over `John`.

## IPv4 scrambling (`-i`)

Each octet goes through a keyed permutation of 0..255, one per octet position. The result is another IPv4 address, and addresses sharing a prefix still share one: `10.20.30.40` and `10.20.30.41` might become `15.255.89.115` and `15.255.89.108`.

- This is a substitution, weaker than the word tokens. Someone who knows a few of the real addresses learns those octet mappings.
- Netmasks, loopback and four-part version numbers (`1.2.3.4`) are scrambled too. Dotted numbers with more than four parts or an octet above 255 are left alone.
- An IP listed as a word becomes a token instead.
- IPv6 is not handled.
- `kviar -r` only unscrambles when `-i` is given, and `-r -i` on a file that was redacted without `-i` corrupts its IPs.

## Key

`$KVIAR_HOME/key` holds 32 random bytes, generated on the first redaction. Tokens are the first 8 hex characters of SHA-256 over the key and the lowercased word, so they cannot be reversed or confirmed by guessing without the key. Back it up: without the same key, redacted files cannot be restored.

## Limits

- Case-insensitivity is ASCII only. List both `SOCIÉTÉ` and `société` if both can occur.
- Input must be UTF-8 or ASCII. Files with NUL bytes (UTF-16, binary) are rejected.
- A file without a final newline gains one.
- Restore only knows the words in the lists you load. A word removed from a list since redaction stays a token.
- While running, the key and words are written to a private temporary directory, removed on exit.

## Tests

```
bash test.sh
```
