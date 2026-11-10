// Command kviar redacts listed words (and optionally IPv4 addresses) in .txt
// files, replacing them with tokens that can be restored later.
//
// Everything is byte-oriented and ASCII-only on purpose: the same word gives
// the same token on every machine, whatever the locale.
package main

import (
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
)

const prefix = "KV_"

const usage = `Usage: kviar [-v] [-r] [-i] [-f] [-s SCOPE]... [-w WORDFILE]... FILE.txt...

Redact listed words in FILE.txt into FILE.redacted.txt, or restore them.

  -r           restore (writes FILE.restored.txt); pass the same -i/-s/-w as when redacting
  -i           also scramble IPv4 addresses into other IPv4 addresses
  -v           print hits per word on stderr
  -s SCOPE     also load $KVIAR_HOME/SCOPE (repeatable)
  -w WORDFILE  also load this word file (repeatable)
  -f           overwrite an existing output file
  -h           show this help

$KVIAR_HOME/default is always loaded when present.
KVIAR_HOME defaults to ~/.kviar (currently: %s).
`

var errUsage = errors.New("usage")

func main() {
	err := run(os.Args[1:], os.Stdout, os.Stderr)
	switch {
	case err == nil:
	case errors.Is(err, errUsage):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "kviar:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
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
	if fl.NArg() == 0 {
		fl.Usage()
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

	for _, path := range fl.Args() {
		if !strings.HasSuffix(path, ".txt") {
			return fmt.Errorf("only .txt files are supported: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return fmt.Errorf("not UTF-8/ASCII text (NUL bytes found, UTF-16?): %s", path)
		}

		base := strings.TrimSuffix(path, ".txt")
		out := base + ".redacted.txt"
		if restore {
			out = strings.TrimSuffix(base, ".redacted") + ".restored.txt"
		}

		e := newEngine(words, key, restore, ips)
		if err := writeFile(out, e.apply(string(data)), force); err != nil {
			return err
		}
		if verbose {
			fmt.Fprintf(stderr, "%s:\n", path)
			e.report(stderr)
		}
		fmt.Fprintln(stdout, out)
	}
	return nil
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// writeFile refuses to replace an existing file unless force is set.
func writeFile(path, data string, force bool) error {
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
	if _, err := f.WriteString(data); err != nil {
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

// apply redacts s, or restores it by undoing the two steps in reverse order.
func (e *engine) apply(s string) string {
	if e.ip != nil && e.restore {
		s = e.scramble(s)
	}
	for i := range e.words {
		s = e.replace(s, i)
	}
	if e.ip != nil && !e.restore {
		s = e.scramble(s)
	}
	return s
}

// replace substitutes every occurrence of word i in s, ignoring ASCII case.
// When redacting, a hit must not continue a word on either side. When
// restoring, tokens are replaced wherever they appear.
func (e *engine) replace(s string, i int) string {
	w := e.words[i]
	low := lowerASCII(s)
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

// report prints the hits per word, highest first, then the total.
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
}
