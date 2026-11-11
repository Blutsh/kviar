package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	tokenRe = regexp.MustCompile(`KV_[0-9a-f]{8}`)
	ipRe    = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)
)

// newHome points KVIAR_HOME at a fresh directory holding the given default list.
func newHome(t *testing.T, words ...string) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KVIAR_HOME", home)
	if len(words) > 0 {
		write(t, filepath.Join(home, "default"), strings.Join(words, "\n")+"\n")
	}
	return home
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// kviar runs the command with an empty standard input and returns what it printed.
func kviar(args ...string) (stdout, stderr string, err error) {
	return pipe("", args...)
}

// pipe runs the command with input on its standard input.
func pipe(input string, args ...string) (stdout, stderr string, err error) {
	var o, e bytes.Buffer
	err = run(args, strings.NewReader(input), &o, &e)
	return o.String(), e.String(), err
}

// ok runs the command, fails the test on error and returns stderr.
func ok(t *testing.T, args ...string) string {
	t.Helper()
	_, stderr, err := kviar(args...)
	if err != nil {
		t.Fatalf("kviar %v: %v", args, err)
	}
	return stderr
}

func fails(t *testing.T, want string, args ...string) {
	t.Helper()
	_, _, err := kviar(args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("kviar %v: got error %v, want one containing %q", args, err, want)
	}
}

// roundTrip redacts then restores name with the given flags and checks that
// the result is byte-identical. It returns the redacted text.
func roundTrip(t *testing.T, dir, name, content string, flags ...string) string {
	t.Helper()
	base := filepath.Join(dir, name)
	write(t, base+".txt", content)
	ok(t, append(flags, base+".txt")...)
	ok(t, append(append([]string{"-r"}, flags...), base+".redacted.txt")...)
	if got := read(t, base+".restored.txt"); got != content {
		t.Errorf("%s round trip:\n got %q\nwant %q", name, got, content)
	}
	return read(t, base+".redacted.txt")
}

const notes = `Meeting with Acme on Monday. ACME and acme are the same client.
John Smith called; John will follow up.
The party at srv-01.corp.local used C++ on 10.0.0.1, not 10.0.0.12.
State of the art.
`

var defaultList = []string{"# clients", "Acme", "John Smith", "John", "", "  srv-01.corp.local  ", "C++", "10.0.0.1", "art"}

func TestRedactAndRestore(t *testing.T) {
	home := newHome(t, defaultList...)
	dir := t.TempDir()
	in := write(t, filepath.Join(dir, "notes.txt"), notes)
	out := filepath.Join(dir, "notes.redacted.txt")

	stdout, stderr, err := kviar(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stdout) != out {
		t.Errorf("stdout = %q, want the output path %q", stdout, out)
	}
	if !strings.Contains(stderr, "generated key") {
		t.Errorf("first run did not announce the key: %q", stderr)
	}
	if key := read(t, filepath.Join(home, "key")); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(key) {
		t.Errorf("key = %q, want 64 hex chars", key)
	}

	red := read(t, out)
	lines := strings.Split(red, "\n")
	if m := regexp.MustCompile(`(?i)acme|john|smith|srv-01|c\+\+|the art`).FindString(red); m != "" {
		t.Errorf("listed word %q remains in:\n%s", m, red)
	}
	if got := tokenRe.FindAllString(lines[0], -1); len(got) != 3 || got[0] != got[1] || got[1] != got[2] {
		t.Errorf("case variants should share one token, got %v", got)
	}
	if got := tokenRe.FindAllString(lines[1], -1); len(got) != 2 || got[0] == got[1] {
		t.Errorf("phrase and its first word should get two different tokens, got %v", got)
	}
	for _, want := range []string{"The party at", "not 10.0.0.12."} {
		if !strings.Contains(red, want) {
			t.Errorf("whole-word matching should keep %q in:\n%s", want, red)
		}
	}
	if !regexp.MustCompile(`on KV_[0-9a-f]{8}, not`).MatchString(red) {
		t.Errorf("10.0.0.1 should be redacted literally in:\n%s", red)
	}

	fails(t, "output exists", in)
	wantReport := in + ":\n" +
		"     3  Acme\n" +
		"     1  10.0.0.1\n" +
		"     1  C++\n" +
		"     1  John\n" +
		"     1  John Smith\n" +
		"     1  art\n" +
		"     1  srv-01.corp.local\n" +
		"     9  total\n"
	if got := ok(t, "-f", "-v", in); got != wantReport {
		t.Errorf("-v report:\n got %q\nwant %q", got, wantReport)
	}

	ok(t, "-r", out)
	want := strings.NewReplacer("ACME", "Acme", "acme", "Acme").Replace(notes)
	if got := read(t, filepath.Join(dir, "notes.restored.txt")); got != want {
		t.Errorf("restore should write the listed spelling:\n got %q\nwant %q", got, want)
	}
	if read(t, in) != notes {
		t.Error("the original file was modified")
	}
}

func TestScopesAndWordFiles(t *testing.T) {
	home := newHome(t, "Acme")
	dir := t.TempDir()
	write(t, filepath.Join(home, "clientA"), "Initech\n")
	extra := write(t, filepath.Join(dir, "extra.txt"), "Globex\n")
	in := write(t, filepath.Join(dir, "scoped.txt"), "Initech and Globex and Acme.\n")
	out := filepath.Join(dir, "scoped.redacted.txt")

	ok(t, in)
	if red := read(t, out); !regexp.MustCompile(`^Initech and Globex and KV_[0-9a-f]{8}\.\n$`).MatchString(red) {
		t.Errorf("default list alone should only redact Acme, got %q", red)
	}
	acme := tokenRe.FindString(read(t, out))

	ok(t, "-f", "-s", "clientA", "-w", extra, in)
	red := read(t, out)
	if regexp.MustCompile(`Initech|Globex|Acme`).MatchString(red) {
		t.Errorf("-s and -w lists were not applied: %q", red)
	}
	if !strings.Contains(red, acme) {
		t.Errorf("Acme should keep the token %s across runs, got %q", acme, red)
	}
	fails(t, "word list", "-f", "-s", "nope", in)
}

func TestKey(t *testing.T) {
	dir := t.TempDir()
	in := write(t, filepath.Join(dir, "a.txt"), "Acme\n")
	out := filepath.Join(dir, "a.redacted.txt")

	newHome(t, "Acme")
	ok(t, in)
	first := read(t, out)

	newHome(t, "Acme")
	ok(t, "-f", in)
	if read(t, out) == first {
		t.Error("a different key should give different tokens")
	}

	home := newHome(t, "Acme")
	fails(t, "no key", "-r", out)
	if _, err := os.Stat(filepath.Join(home, "key")); err == nil {
		t.Error("a failed restore must not create a key")
	}
}

func TestRejectedInput(t *testing.T) {
	newHome(t, "Acme")
	dir := t.TempDir()
	fails(t, "NUL bytes", write(t, filepath.Join(dir, "logo.png"), "\x89PNG\r\n\x1a\n\x00\x00\x00\rAcme"))
	fails(t, "NUL bytes", write(t, filepath.Join(dir, "utf16.txt"), "A\x00c\x00m\x00e\x00"))
	// Past the first 8000 bytes a file counts as text, but a NUL still stops it.
	fails(t, "NUL bytes", write(t, filepath.Join(dir, "late.log"), strings.Repeat("Acme\n", 2000)+"\x00"))
	fails(t, "nothere.txt", filepath.Join(dir, "nothere.txt"))
	if _, _, err := kviar("-x", "a.txt"); !errors.Is(err, errUsage) {
		t.Errorf("unknown flag: got %v, want a usage error", err)
	}

	newHome(t) // no default list
	fails(t, "nothing to redact", write(t, filepath.Join(dir, "a.txt"), "Acme\n"))
}

func TestAnyTextFile(t *testing.T) {
	newHome(t, "Acme")
	dir := t.TempDir()
	for _, c := range []struct{ in, redacted, restored string }{
		{"report.md", "report.redacted.md", "report.restored.md"},
		{"data.csv", "data.redacted.csv", "data.restored.csv"},
		{"page.html", "page.redacted.html", "page.restored.html"},
		{"Makefile", "Makefile.redacted", "Makefile.restored"},
		{".env", ".env.redacted", ".env.restored"},
	} {
		content := "<b>Acme</b>, acme;ACME\n"
		in := write(t, filepath.Join(dir, c.in), content)
		out, _, err := kviar(in)
		if want := filepath.Join(dir, c.redacted); err != nil || strings.TrimSpace(out) != want {
			t.Errorf("%s: err = %v, wrote %q, want %q", c.in, err, out, want)
			continue
		}
		if red := read(t, filepath.Join(dir, c.redacted)); strings.Contains(lowerASCII(red), "acme") {
			t.Errorf("%s: not redacted: %q", c.in, red)
		}
		out, _, err = kviar("-r", filepath.Join(dir, c.redacted))
		if want := filepath.Join(dir, c.restored); err != nil || strings.TrimSpace(out) != want {
			t.Errorf("%s: restore err = %v, wrote %q, want %q", c.in, err, out, want)
			continue
		}
		if got, want := read(t, filepath.Join(dir, c.restored)), "<b>Acme</b>, Acme;Acme\n"; got != want {
			t.Errorf("%s: restored %q, want %q", c.in, got, want)
		}
	}
}

// tree reads every file below root into a map from relative path to content.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		files[rel] = read(t, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestDirectory(t *testing.T) {
	newHome(t, "Acme")
	dir := t.TempDir()
	src := filepath.Join(dir, "proj")
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rAcme 10.0.0.1"
	for name, content := range map[string]string{
		"notes.md":                        "Acme notes\n",
		filepath.Join("sub", "hosts.csv"): "host,ip\r\nacme,10.0.0.1\r\n",
		filepath.Join(".hidden", "x.txt"): "hidden Acme\n",
		"logo.png":                        png,
		filepath.Join("sub", "deep", "e"): "",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o755)
		write(t, filepath.Join(src, name), content)
	}
	original := tree(t, src)
	os.MkdirAll(filepath.Join(src, ".git", "objects"), 0o755)
	write(t, filepath.Join(src, ".git", "objects", "ab"), "\x00Acme blob")
	write(t, filepath.Join(src, ".git", "HEAD"), "ref: refs/heads/main\n")
	out := filepath.Join(dir, "proj.redacted")

	stdout, report, err := kviar("-v", "-i", src+string(filepath.Separator))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stdout) != out {
		t.Errorf("stdout = %q, want %q", stdout, out)
	}
	red := tree(t, out)
	if len(red) != len(original) {
		t.Errorf("the copy should hold every file but .git, hidden ones too: got %v", red)
	}
	for _, name := range []string{"notes.md", filepath.Join("sub", "hosts.csv"), filepath.Join(".hidden", "x.txt")} {
		if regexp.MustCompile(`(?i)acme|10\.0\.0\.1`).MatchString(red[name]) || !tokenRe.MatchString(red[name]) {
			t.Errorf("%s not redacted: %q", name, red[name])
		}
	}
	if red["logo.png"] != png {
		t.Errorf("a binary file should be copied unchanged, got %q", red["logo.png"])
	}
	wantReport := "     3  Acme\n     1  (IPv4 addresses)\n     4  total\n" +
		"     -  .git (skipped, git data)\n" +
		"     -  logo.png (copied unchanged, not text)\n"
	if !strings.HasSuffix(report, wantReport) {
		t.Errorf("-v report:\n got %q\nwant suffix %q", report, wantReport)
	}
	if got := tree(t, src); got["notes.md"] != original["notes.md"] {
		t.Error("the source tree was modified")
	}

	fails(t, "output exists", src)
	ok(t, "-f", "-i", src)

	ok(t, "-r", "-i", out)
	restored := tree(t, filepath.Join(dir, "proj.restored"))
	for name, want := range original {
		want = strings.ReplaceAll(want, "acme,", "Acme,")
		if restored[name] != want {
			t.Errorf("%s restored as %q, want %q", name, restored[name], want)
		}
	}
	if len(restored) != len(original) {
		t.Errorf("restored %d files, want %d", len(restored), len(original))
	}
}

func TestHelp(t *testing.T) {
	newHome(t)
	_, stderr, err := kviar("-h")
	if err != nil || !strings.Contains(stderr, "Usage: kviar") {
		t.Errorf("-h: err = %v, output = %q", err, stderr)
	}
}

func TestByteExactRoundTrips(t *testing.T) {
	newHome(t, "Acme", "John")
	dir := t.TempDir()

	red := roundTrip(t, dir, "crlf", "Hello Acme\r\nBye John\r\n")
	if regexp.MustCompile(`Acme|John`).MatchString(red) || strings.Count(red, "\r\n") != 2 {
		t.Errorf("CRLF: got %q", red)
	}
	if red := roundTrip(t, dir, "bom", "\xef\xbb\xbfAcme starts here\n"); strings.Contains(red, "Acme") {
		t.Errorf("BOM: first word not redacted: %q", red)
	}
	if red := roundTrip(t, dir, "nonewline", "Hello Acme"); strings.HasSuffix(red, "\n") {
		t.Errorf("a final newline was added: %q", red)
	}
	// Acme followed by a curly apostrophe, and inside guillemets with no-break spaces.
	if red := roundTrip(t, dir, "smart", "Acme’s network, « Acme »\n"); strings.Contains(red, "Acme") {
		t.Errorf("typographic punctuation should be a word boundary: %q", red)
	}
	// A listed word ending in a non-ASCII letter, followed by a letter in the
	// text: the token ends up glued to that letter and must still be restored.
	list := write(t, filepath.Join(dir, "acc.list"), "café\n")
	if red := roundTrip(t, dir, "acc", "Deux cafés.\n", "-w", list); !regexp.MustCompile(`^Deux KV_[0-9a-f]{8}s\.\n$`).MatchString(red) {
		t.Errorf("accented word: got %q", red)
	}
}

func TestWindowsWordFile(t *testing.T) {
	newHome(t)
	dir := t.TempDir()
	list := write(t, filepath.Join(dir, "winlist.txt"), "\xef\xbb\xbfHooli\r\nPied Piper\r\n")
	in := write(t, filepath.Join(dir, "win.txt"), "Hooli bought Pied Piper.\n")
	ok(t, "-w", list, in)
	if red := read(t, filepath.Join(dir, "win.redacted.txt")); regexp.MustCompile(`Hooli|Pied Piper`).MatchString(red) {
		t.Errorf("BOM and CRLF in a word file should be tolerated, got %q", red)
	}
}

const network = `Hosts 10.0.0.5 and 10.0.0.6:443 sit in 10.0.0.0/24; the gateway is 10.0.0.1.
Version 1.2.3.4.5 and 300.1.1.1 are not addresses. Acme owns 192.168.7.9.
`

func TestIPs(t *testing.T) {
	newHome(t, "Acme", "10.0.0.1")
	dir := t.TempDir()
	in := write(t, filepath.Join(dir, "net.txt"), network)
	out := filepath.Join(dir, "net.redacted.txt")

	ok(t, in)
	if red := read(t, out); !strings.Contains(red, "Hosts 10.0.0.5 and 10.0.0.6:443") {
		t.Errorf("without -i, unlisted IPs should be kept: %q", red)
	}

	report := ok(t, "-f", "-i", "-v", in)
	red := read(t, out)
	lines := strings.Split(red, "\n")
	if m := regexp.MustCompile(`10\.0\.0\.[056]|192\.168\.7\.9`).FindString(red); m != "" {
		t.Errorf("IP %s was not scrambled in:\n%s", m, red)
	}
	if !regexp.MustCompile(`^Hosts [0-9.]+ and [0-9.]+:443 sit in [0-9.]+/24; the gateway is KV_[0-9a-f]{8}\.$`).MatchString(lines[0]) {
		t.Errorf("text around the IPs changed, or the listed IP is not a token: %q", lines[0])
	}
	hosts := ipRe.FindAllString(lines[0], -1)
	if len(hosts) != 3 || hosts[0] == hosts[1] || hosts[1] == hosts[2] || hosts[0] == hosts[2] {
		t.Fatalf("want three distinct scrambled IPs, got %v", hosts)
	}
	subnet := hosts[0][:strings.LastIndex(hosts[0], ".")+1]
	for _, h := range hosts {
		if !strings.HasPrefix(h, subnet) {
			t.Errorf("IPs of one subnet should stay together, got %v", hosts)
		}
	}
	if !strings.Contains(lines[1], "Version 1.2.3.4.5 and 300.1.1.1 are") {
		t.Errorf("non-addresses should be left alone: %q", lines[1])
	}
	if !regexp.MustCompile(`addresses\. KV_[0-9a-f]{8} owns`).MatchString(lines[1]) {
		t.Errorf("-i should still redact words: %q", lines[1])
	}
	for _, want := range []string{"     4  (IPv4 addresses)\n", "     6  total\n"} {
		if !strings.Contains(report, want) {
			t.Errorf("-v report should contain %q, got %q", want, report)
		}
	}

	roundTrip(t, dir, "net2", network, "-i")

	newHome(t) // -i needs no word list
	if red := roundTrip(t, dir, "iponly", "Only 172.16.4.20 here.\n", "-i"); strings.Contains(red, "172.16.4.20") {
		t.Errorf("-i alone did not scramble: %q", red)
	}
}

func TestFilter(t *testing.T) {
	newHome(t, "Acme")
	// CRLF, LF and a last line without newline must all come back unchanged.
	const input = "Call Acme at 10.1.2.3\r\nacme again\nlast line, Acme"

	red, stderr, err := pipe(input, "-i", "-v")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^Call KV_[0-9a-f]{8} at [0-9.]+\r\nKV_[0-9a-f]{8} again\nlast line, KV_[0-9a-f]{8}$`).MatchString(red) ||
		strings.Contains(red, "10.1.2.3") {
		t.Errorf("stdout should hold only the redacted text, got %q", red)
	}
	wantReport := "     3  Acme\n     1  (IPv4 addresses)\n     4  total\n"
	if !strings.HasSuffix(stderr, wantReport) {
		t.Errorf("-v report should go to stderr without a file header:\n got %q\nwant %q", stderr, wantReport)
	}

	// "-" is standard input too, and restore works in a pipe.
	back, _, err := pipe(red, "-r", "-i", "-")
	if want := strings.Replace(input, "acme", "Acme", 1); err != nil || back != want {
		t.Errorf("restore through a pipe: err = %v\n got %q\nwant %q", err, back, want)
	}

	if out, _, err := pipe(""); err != nil || out != "" {
		t.Errorf("empty input: err = %v, out = %q", err, out)
	}
	if _, _, err := pipe("A\x00c\x00m\x00e\x00"); !errors.Is(err, errNotText) {
		t.Errorf("NUL bytes on stdin: got %v, want errNotText", err)
	}
}

func TestBrokenPipeIsNotAFailure(t *testing.T) {
	closed := &os.PathError{Op: "write", Path: "/dev/stdout", Err: syscall.Errno(232)} // Windows: the pipe is being closed
	if !brokenPipe(closed) || !brokenPipe(syscall.EPIPE) || brokenPipe(errNotText) {
		t.Error("brokenPipe should accept closed-pipe errors and nothing else")
	}
}

// A filter in a pipeline must emit each line as it arrives, not at end of input.
func TestFilterStreams(t *testing.T) {
	newHome(t, "Acme")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { outW.CloseWithError(run(nil, inR, outW, io.Discard)) }()

	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	for _, in := range []string{"first Acme", "second Acme"} {
		io.WriteString(inW, in+"\n") // standard input stays open
		select {
		case got := <-lines:
			if !tokenRe.MatchString(got) || strings.Contains(got, "Acme") {
				t.Errorf("line %q came out as %q", in, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no output for %q while standard input is still open", in)
		}
	}
	inW.Close()
	if _, more := <-lines; more {
		t.Error("unexpected extra output")
	}
}

// Output of the original bash implementation for a fixed key. Files redacted
// by it must stay restorable, so tokens and IP tables may never change.
func TestMatchesBashImplementation(t *testing.T) {
	home := newHome(t, "Acme", "John Smith", "srv-01.corp.local")
	write(t, filepath.Join(home, "key"), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	in := write(t, filepath.Join(dir, "v.txt"),
		"Acme, John Smith, srv-01.corp.local\n10.20.30.40 192.168.1.1 255.255.255.0 0.0.0.0 8.8.8.8\n")
	ok(t, "-i", in)
	want := "KV_23223934, KV_2f583eb4, KV_02e1f7a9\n230.67.17.178 144.88.1.112 136.236.141.184 78.89.80.184 41.223.52.156\n"
	if got := read(t, filepath.Join(dir, "v.redacted.txt")); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
