// Command kviar redacts listed words (and optionally IPv4 addresses) in text
// files and directory trees, replacing them with tokens that can be restored
// later.
//
// Everything is byte-oriented and ASCII-only on purpose: the same word gives
// the same token on every machine, whatever the locale.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const prefix = "KV_"

const usage = `Usage: kviar [-v] [-r] [-i] [-f] [-s SCOPE]... [-w WORDFILE]... [FILE|DIR...]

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
KVIAR_HOME defaults to ~/.kviar (currently: %s).

Examples:
  kviar -v -i -s clientA notes.txt
      Redact with the default and clientA lists, scramble IPs and print
      the hit counts. Writes notes.redacted.txt.
  kviar -v projectX
      Redact every text file below projectX into projectX.redacted.
  grep prod hosts.txt | kviar -i | sort
      The same as a filter: redacted text goes to standard output.
`

var (
	errUsage   = errors.New("usage")
	errNotText = errors.New("not UTF-8/ASCII text (NUL bytes found, UTF-16?)")
)

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	switch {
	case err == nil, brokenPipe(err):
	case errors.Is(err, errUsage):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "kviar:", err)
		os.Exit(1)
	}
}

// brokenPipe reports whether err means that whoever was reading our output
// went away, as in "kviar | head". That is not a failure. Unix ends the
// process with SIGPIPE before this is reached; Windows returns an error.
func brokenPipe(err error) bool {
	const windowsBrokenPipe, windowsNoData = syscall.Errno(109), syscall.Errno(232)
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, windowsBrokenPipe) || errors.Is(err, windowsNoData)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	home := os.Getenv("KVIAR_HOME")
	if home == "" {
		dir, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		home = filepath.Join(dir, ".kviar")
	}

	var restore, ips, verbose, force bool
	var lists []string
	if def := filepath.Join(home, "default"); isFile(def) {
		lists = append(lists, def)
	}

	fl := flag.NewFlagSet("kviar", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprintf(stderr, usage, home) }
	fl.BoolVar(&restore, "r", false, "")
	fl.BoolVar(&ips, "i", false, "")
	fl.BoolVar(&verbose, "v", false, "")
	fl.BoolVar(&force, "f", false, "")
	fl.Func("s", "", func(v string) error { lists = append(lists, filepath.Join(home, v)); return nil })
	fl.Func("w", "", func(v string) error { lists = append(lists, v); return nil })
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errUsage
	}
	key, err := loadKey(home, !restore, stderr)
	if err != nil {
		return err
	}
	words, err := loadWords(lists, key)
	if err != nil {
		return err
	}
	if len(words) == 0 && !ips {
		return fmt.Errorf("nothing to redact: fill %s, or pass -s, -w or -i", filepath.Join(home, "default"))
	}

	operands := fl.Args()
	if len(operands) == 0 {
		operands = []string{"-"}
	}
	for _, path := range operands {
		e := newEngine(words, key, restore, ips)
		if path == "-" {
			if err := e.filter("standard input", stdin, stdout); err != nil {
				return err
			}
		} else {
			convert := e.file
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				convert = e.dir
			}
			out, err := convert(path, force)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, out)
		}
		if verbose {
			if path != "-" {
				fmt.Fprintf(stderr, "%s:\n", path)
			}
			e.report(stderr)
		}
	}
	return nil
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// writeFile copies r into path. It refuses to replace an existing file
// unless force is set.
func writeFile(path string, r io.Reader, force bool) error {
	mode := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, mode, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("output exists (use -f to overwrite): %s", path)
	}
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// loadKey reads the secret key, generating it first when create is set.
func loadKey(home string, create bool, stderr io.Writer) (string, error) {
	path := filepath.Join(home, "key")
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if key := strings.TrimSpace(string(data)); key != "" {
		return key, nil
	}
	if !create {
		return "", fmt.Errorf("no key at %s: cannot restore", path)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := hex.EncodeToString(raw)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		return "", err
	}
	fmt.Fprintf(stderr, "kviar: generated key %s (keep a backup: restore needs it)\n", path)
	return key, nil
}

// hashHex is the keyed hash every token and IP table is derived from.
func hashHex(key, s string) string {
	sum := sha256.Sum256([]byte(key + ":" + s))
	return hex.EncodeToString(sum[:])
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// isWord reports whether c, already lowercased, is part of a word. Every
// other byte is a boundary, including the bytes of non-ASCII characters.
func isWord(c byte) bool { return 'a' <= c && c <= 'z' || isDigit(c) || c == '_' }

type word struct {
	low   string // lowercased, used for matching and hashing
	orig  string // spelling from the list, written back on restore
	token string
}

// loadWords reads the word lists: one entry per line, blank lines and
// # comments ignored. The first spelling of a word wins. Longest words come
// first so that "John Smith" is replaced before "John".
func loadWords(paths []string, key string) ([]word, error) {
	var words []word
	seen := map[string]bool{}
	byToken := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("word list: %w", err)
		}
		text := strings.TrimPrefix(string(data), "\xef\xbb\xbf") // UTF-8 BOM
		for _, line := range strings.Split(text, "\n") {
			line = strings.Trim(strings.TrimSuffix(line, "\r"), " \t")
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			low := lowerASCII(line)
			if seen[low] {
				continue
			}
			seen[low] = true
			token := prefix + hashHex(key, low)[:8]
			if other, ok := byToken[token]; ok {
				return nil, fmt.Errorf("token collision on %s: %q and %q", token, other, line)
			}
			byToken[token] = line
			words = append(words, word{low, line, token})
		}
	}
	sort.Slice(words, func(a, b int) bool {
		if len(words[a].low) != len(words[b].low) {
			return len(words[a].low) > len(words[b].low)
		}
		return words[a].token < words[b].token
	})
	return words, nil
}

// ipTable derives one keyed permutation of 0..255 per octet position. Each
// hash is cut into 16 sort keys; the rank of a key is the octet it maps from.
// With inverse set, the tables undo the mapping.
func ipTable(key string, inverse bool) *[4][256]byte {
	type sortKey struct {
		key   string
		octet int
	}
	var table [4][256]byte
	for pos := 0; pos < 4; pos++ {
		keys := make([]sortKey, 0, 256)
		for block := 0; block < 16; block++ {
			h := hashHex(key, fmt.Sprintf("ip:%d:%d", pos+1, block))
			for j := 0; j < 16; j++ {
				keys = append(keys, sortKey{h[4*j : 4*j+4], block*16 + j})
			}
		}
		sort.Slice(keys, func(a, b int) bool {
			if keys[a].key != keys[b].key {
				return keys[a].key < keys[b].key
			}
			return keys[a].octet < keys[b].octet
		})
		for from, k := range keys {
			if inverse {
				table[pos][k.octet] = byte(from)
			} else {
				table[pos][from] = byte(k.octet)
			}
		}
	}
	return &table
}

type entry struct {
	pat  string // lowercase text to look for
	rep  string // what replaces it
	name string // listed spelling, for the report
}

// engine redacts or restores text and counts what it replaced.
type engine struct {
	restore bool
	words   []entry
	hits    []int         // per entry of words
	ip      *[4][256]byte // nil unless IPs are scrambled
	ipHits  int

	unredacted []string // files a directory run copied unchanged or skipped
}

func newEngine(words []word, key string, restore, ips bool) *engine {
	e := &engine{restore: restore, hits: make([]int, len(words))}
	for _, w := range words {
		if restore {
			e.words = append(e.words, entry{lowerASCII(w.token), w.orig, w.orig})
		} else {
			e.words = append(e.words, entry{w.low, w.token, w.orig})
		}
	}
	if ips {
		e.ip = ipTable(key, restore)
	}
	return e
}

// outName names the output for path. ".redacted", or ".restored" in place of
// ".redacted", goes before a file's extension (notes.md, notes.redacted.md,
// notes.restored.md), or at the end of a directory or of a file name without
// extension (Makefile.redacted, .env.redacted).
func outName(path string, restore, isDir bool) string {
	ext := filepath.Ext(path)
	if isDir || ext == ".redacted" || ext == filepath.Base(path) {
		ext = ""
	}
	stem := strings.TrimSuffix(path, ext)
	if !restore {
		return stem + ".redacted" + ext
	}
	return strings.TrimSuffix(stem, ".redacted") + ".restored" + ext
}

// file redacts or restores one text file into a new file next to it, and
// returns the name of the file it wrote.
func (e *engine) file(path string, force bool) (string, error) {
	out := outName(path, e.restore, false)
	_, err := e.convert(path, out, force, false)
	return out, err
}

// dir copies the tree at root to a new directory next to it, redacting or
// restoring its text files and copying the others unchanged, and returns the
// name of that directory. .git, symbolic links and other special files are
// skipped.
func (e *engine) dir(root string, force bool) (string, error) {
	root, err := filepath.Abs(root) // so that "." gets a sibling, not a subdirectory
	if err != nil {
		return "", err
	}
	out := outName(root, e.restore, true)
	err = os.Mkdir(out, 0o755)
	if errors.Is(err, fs.ErrExist) && force {
		err = nil
	}
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("output exists (use -f to overwrite): %s", out)
	}
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == out { // only possible when root is a volume root
			return fs.SkipDir
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(out, rel)
		switch {
		case d.Name() == ".git" && path != root: // history would leak the originals
			e.unredacted = append(e.unredacted, rel+" (skipped, git data)")
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case d.IsDir():
			return os.MkdirAll(dst, 0o755)
		case !d.Type().IsRegular():
			e.unredacted = append(e.unredacted, rel+" (skipped, not a regular file)")
			return nil
		}
		text, err := e.convert(path, dst, force, true)
		if err == nil && !text {
			e.unredacted = append(e.unredacted, rel+" (copied unchanged, not text)")
		}
		return err
	})
	return out, err
}

// convert redacts or restores src into dst. A file with a NUL byte in its
// first 8000 bytes is not text, as git decides: it is copied unchanged when
// copyBinary is set, and refused otherwise. text says which case it was.
func (e *engine) convert(src, dst string, force, copyBinary bool) (text bool, err error) {
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	br := bufio.NewReaderSize(in, 8192)
	if head, _ := br.Peek(8000); bytes.IndexByte(head, 0) >= 0 {
		if !copyBinary {
			return false, fmt.Errorf("%s: %w", src, errNotText)
		}
		return false, writeFile(dst, br, force)
	}
	var buf strings.Builder
	if err := e.filter(src, br, &buf); err != nil {
		return true, err
	}
	return true, writeFile(dst, strings.NewReader(buf.String()), force)
}

// filter copies r to w through the engine one line at a time, so that kviar
// can sit in a pipeline. Output is flushed whenever the input runs dry.
// name says what r is in error messages.
func (e *engine) filter(name string, r io.Reader, w io.Writer) error {
	br, bw := bufio.NewReader(r), bufio.NewWriter(w)
	for {
		line, err := br.ReadString('\n')
		if strings.IndexByte(line, 0) >= 0 {
			return fmt.Errorf("%s: %w", name, errNotText)
		}
		if _, werr := bw.WriteString(e.apply(line)); werr != nil {
			return werr
		}
		if br.Buffered() == 0 {
			if werr := bw.Flush(); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// apply redacts one line, or restores it by undoing the two steps in
// reverse order. No pattern spans lines, so this equals doing the whole text.
func (e *engine) apply(s string) string {
	if e.ip != nil && e.restore {
		s = e.scramble(s)
	}
	low := lowerASCII(s)
	for i := range e.words {
		if strings.Contains(low, e.words[i].pat) {
			s = e.replace(s, low, i)
			low = lowerASCII(s)
		}
	}
	if e.ip != nil && !e.restore {
		s = e.scramble(s)
	}
	return s
}

// replace substitutes every occurrence of word i in s, ignoring ASCII case;
// low is s lowercased. When redacting, a hit must not continue a word on
// either side. When restoring, tokens are replaced wherever they appear.
func (e *engine) replace(s, low string, i int) string {
	w := e.words[i]
	var out strings.Builder
	copied, start := 0, 0
	for {
		off := strings.Index(low[start:], w.pat)
		if off < 0 {
			break
		}
		pos := start + off
		end := pos + len(w.pat)
		joinsLeft := pos > 0 && isWord(low[pos-1]) && isWord(low[pos])
		joinsRight := end < len(low) && isWord(low[end]) && isWord(low[end-1])
		if e.restore || (!joinsLeft && !joinsRight) {
			out.WriteString(s[copied:pos])
			out.WriteString(w.rep)
			copied, start = end, end
			e.hits[i]++
		} else {
			start = pos + 1
		}
	}
	out.WriteString(s[copied:])
	return out.String()
}

var dottedQuad = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)

// scramble maps every IPv4 address in s through the octet tables. A dotted
// quad that is part of a longer dotted number (1.2.3.4.5) or has an octet
// above 255 is left alone.
func (e *engine) scramble(s string) string {
	var out strings.Builder
	copied := 0
	for _, m := range dottedQuad.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		if start >= 2 && s[start-1] == '.' && isDigit(s[start-2]) {
			continue
		}
		if end+1 < len(s) && s[end] == '.' && isDigit(s[end+1]) {
			continue
		}
		octets := strings.Split(s[start:end], ".")
		valid := true
		for pos, o := range octets {
			n, err := strconv.Atoi(o)
			if err != nil || len(o) > 3 || n > 255 {
				valid = false
				break
			}
			octets[pos] = strconv.Itoa(int(e.ip[pos][n]))
		}
		if !valid {
			continue
		}
		out.WriteString(s[copied:start])
		out.WriteString(strings.Join(octets, "."))
		copied = end
		e.ipHits++
	}
	out.WriteString(s[copied:])
	return out.String()
}

// report prints the hits per word, highest first, then the total, then the
// files a directory run did not redact.
func (e *engine) report(w io.Writer) {
	type row struct {
		hits int
		name string
	}
	var rows []row
	total := e.ipHits
	for i, n := range e.hits {
		if n > 0 {
			rows = append(rows, row{n, e.words[i].name})
			total += n
		}
	}
	if e.ipHits > 0 {
		rows = append(rows, row{e.ipHits, "(IPv4 addresses)"})
	}
	sort.Slice(rows, func(a, b int) bool {
		if rows[a].hits != rows[b].hits {
			return rows[a].hits > rows[b].hits
		}
		return rows[a].name < rows[b].name
	})
	for _, r := range rows {
		fmt.Fprintf(w, "%6d  %s\n", r.hits, r.name)
	}
	fmt.Fprintf(w, "%6d  total\n", total)
	for _, s := range e.unredacted {
		fmt.Fprintf(w, "%6s  %s\n", "-", s)
	}
}
