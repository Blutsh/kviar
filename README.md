# kviar

Redact listed words (and optionally IPv4 addresses) in text files and whole directories, reversibly.

## Help

```
Usage: kviar [-v] [-r] [-i] [-f] [-s SCOPE]... [-w WORDFILE]... [FILE|DIR...]

Redact listed words in text files, or restore them.
  FILE  any text file: notes.md is written to notes.redacted.md
  DIR   the whole tree, except .git, is copied to DIR.redacted with its
        text files redacted. Files that are not text (images, PDF,
        .docx...) are copied UNCHANGED, so they are not redacted.
Without FILE, or with -, filter standard input to standard output.

  -r           restore: FILE.redacted.md gives FILE.restored.md, DIR.redacted
               gives DIR.restored; pass the same -i/-s/-w as when redacting
  -i           also scramble IPv4 addresses into other IPv4 addresses
  -v           print hits per word on stderr, and the files not redacted
  -s SCOPE     also load $KVIAR_HOME/SCOPE (repeatable)
  -w WORDFILE  also load this word file (repeatable)
  -f           overwrite existing output files
  -h           show this help

$KVIAR_HOME/default is always loaded when present.
KVIAR_HOME defaults to ~/.kviar.

Examples:
  kviar -v -i -s clientA notes.txt
      Redact with the default and clientA lists, scramble IPs and print
      the hit counts. Writes notes.redacted.txt.
  kviar -v projectX
      Redact every text file below projectX into projectX.redacted.
  grep prod hosts.txt | kviar -i | sort
      The same as a filter: redacted text goes to standard output.
```

## Setup

```bash
go install github.com/Blutsh/kviar@latest       # installs to ~/go/bin, which must be on your PATH
mkdir -p ~/.kviar
printf 'Acme\nJohn Smith\n' > ~/.kviar/default  # words to redact, one per line
kviar -v notes.txt                              # writes notes.redacted.txt
kviar -r notes.redacted.txt                     # writes notes.restored.txt
kviar -v projectX/                              # writes projectX.redacted/
grep prod hosts.txt | kviar -i | sort           # or as a filter in a pipeline
```

`go install` needs Go 1.21+. Without Go, download a prebuilt binary for Linux, macOS or Windows from the [releases page](https://github.com/Blutsh/kviar/releases) and put it on your PATH. Nothing else is needed to run.

The first run creates `~/.kviar/key`; back it up, restore needs it.
