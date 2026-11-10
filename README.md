# kviar

Redact listed words (and optionally IPv4 addresses) in `.txt` files, reversibly.

## Help

```
Usage: kviar [-v] [-r] [-i] [-f] [-s SCOPE]... [-w WORDFILE]... FILE.txt...

Redact listed words in FILE.txt into FILE.redacted.txt, or restore them.

  -r           restore (writes FILE.restored.txt); pass the same -i/-s/-w as when redacting
  -i           also scramble IPv4 addresses into other IPv4 addresses
  -v           print hits per word on stderr
  -s SCOPE     also load $KVIAR_HOME/SCOPE (repeatable)
  -w WORDFILE  also load this word file (repeatable)
  -f           overwrite an existing output file
  -h           show this help

$KVIAR_HOME/default is always loaded when present.
KVIAR_HOME defaults to ~/.kviar.
```

## Setup

```bash
git clone https://github.com/Blutsh/kviar.git && cd kviar
go build                                        # then put this folder on your PATH, or use: go install
mkdir -p ~/.kviar
printf 'Acme\nJohn Smith\n' > ~/.kviar/default  # words to redact, one per line
kviar -v notes.txt                              # writes notes.redacted.txt
kviar -r notes.redacted.txt                     # writes notes.restored.txt
```

Needs Go 1.21+ to build, nothing to run. The first run creates `~/.kviar/key`; back it up, restore needs it.
