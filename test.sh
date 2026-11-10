#!/usr/bin/env bash
# Tests for kviar. Run: bash test.sh
set -uo pipefail
kviar="$(cd "$(dirname "$0")" && pwd)/kviar"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export KVIAR_HOME="$work/home"
mkdir -p "$KVIAR_HOME"
cd "$work" || exit 1

fails=0
check() { # check DESCRIPTION COMMAND... : passes when COMMAND succeeds
  local desc=$1
  shift
  if "$@" > /dev/null 2>&1; then echo "ok   - $desc"; else echo "FAIL - $desc"; fails=$((fails + 1)); fi
}
refute() { # refute DESCRIPTION COMMAND... : passes when COMMAND fails
  local desc=$1
  shift
  if "$@" > /dev/null 2>&1; then echo "FAIL - $desc"; fails=$((fails + 1)); else echo "ok   - $desc"; fi
}
run() { bash "$kviar" "$@"; }
tokens() { grep -o 'KV_[0-9a-f]\{8\}' "$@"; }
count() { wc -l | tr -d ' '; }

printf '%s\n' '# clients' 'Acme' 'John Smith' 'John' '' '  srv-01.corp.local  ' 'C++' '10.0.0.1' 'art' \
  > "$KVIAR_HOME/default"

cat > notes.txt << 'EOF'
Meeting with Acme on Monday. ACME and acme are the same client.
John Smith called; John will follow up.
The party at srv-01.corp.local used C++ on 10.0.0.1, not 10.0.0.12.
State of the art.
EOF

# --- redact ---
check "redact succeeds and generates a key" run notes.txt
check "output is notes.redacted.txt" test -f notes.redacted.txt
check "key is 64 hex chars" grep -Eq '^[0-9a-f]{64}$' "$KVIAR_HOME/key"
refute "no listed word remains" grep -Eiq 'acme|john|smith|srv-01|c\+\+|the art' notes.redacted.txt
check "case variants share one token" test "$(sed -n 1p notes.redacted.txt | tokens | sort -u | count)" = 1
check "all three case variants are hit" test "$(sed -n 1p notes.redacted.txt | tokens | count)" = 3
check "phrase wins over its first word" test "$(sed -n 2p notes.redacted.txt | tokens | sort -u | count)" = 2
check "whole word: party is kept" grep -q 'The party at' notes.redacted.txt
check "whole word: 10.0.0.12 is kept" grep -q 'not 10\.0\.0\.12\.' notes.redacted.txt
check "literal match: 10.0.0.1 is redacted" grep -Eq 'on KV_[0-9a-f]{8}, not' notes.redacted.txt

# --- overwrite, -v ---
refute "refuses to overwrite without -f" run notes.txt
run -f -v notes.txt > /dev/null 2> v.txt
check "-v counts hits per word" grep -Eq '^ +3  Acme$' v.txt
check "-v counts a phrase once" grep -Eq '^ +1  John Smith$' v.txt
check "-v prints the total" grep -Eq '^ +9  total$' v.txt
check "-v lists the highest count first" test "$(sed -n 2p v.txt | tr -s ' ')" = " 3 Acme"

# --- restore ---
run -r notes.redacted.txt > /dev/null 2>&1
sed 's/ACME/Acme/; s/acme/Acme/' notes.txt > notes.expected.txt
check "restore writes notes.restored.txt with listed spelling" cmp notes.expected.txt notes.restored.txt
check "original is untouched" grep -q 'ACME and acme' notes.txt

# --- scopes and ad-hoc lists ---
printf 'Initech\n' > "$KVIAR_HOME/clientA"
printf 'Globex\n' > extra.txt
printf 'Initech and Globex and Acme.\n' > scoped.txt
run scoped.txt > /dev/null 2>&1
check "default list alone leaves scoped words" grep -q 'Initech and Globex and KV_' scoped.redacted.txt
run -f -s clientA -w extra.txt scoped.txt > /dev/null 2>&1
refute "-s and -w lists are applied" grep -Eq 'Initech|Globex|Acme' scoped.redacted.txt
refute "missing scope is an error" run -f -s nope scoped.txt
check "same word, same token across files" \
  test "$(tokens scoped.redacted.txt | tail -1)" = "$(sed -n 1p notes.redacted.txt | tokens | head -1)"

# --- key ---
mkdir other
cp "$KVIAR_HOME/default" other/default
cp notes.txt other.txt
KVIAR_HOME="$work/other" run other.txt > /dev/null 2>&1
refute "a different key gives different tokens" cmp -s notes.redacted.txt other.redacted.txt
mkdir nokey
cp "$KVIAR_HOME/default" nokey/default
refute "restore without a key fails" env KVIAR_HOME="$work/nokey" bash "$kviar" -r notes.redacted.txt
refute "failed restore does not create a key" test -e nokey/key

# --- input validation ---
cp notes.txt notes.md
refute "non-.txt target is rejected" run notes.md
printf 'A\0c\0m\0e\0' > utf16.txt
refute "file with NUL bytes is rejected" run utf16.txt
refute "missing target is an error" run nothere.txt
refute "no arguments is an error" run

# --- Windows text: CRLF and BOM ---
printf 'Hello Acme\r\nBye John\r\n' > crlf.txt
run crlf.txt > /dev/null 2>&1 && run -r crlf.redacted.txt > /dev/null 2>&1
refute "CRLF: words at line end are redacted" grep -Eq 'Acme|John' crlf.redacted.txt
check "CRLF: round trip is byte-identical" cmp crlf.txt crlf.restored.txt
printf '\357\273\277Acme starts here\n' > bom.txt
run bom.txt > /dev/null 2>&1 && run -r bom.redacted.txt > /dev/null 2>&1
refute "BOM in target: first word is redacted" grep -q 'Acme' bom.redacted.txt
check "BOM in target: round trip is byte-identical" cmp bom.txt bom.restored.txt
printf '\357\273\277Hooli\r\nPied Piper\r\n' > winlist.txt
printf 'Hooli bought Pied Piper.\n' > win.txt
run -w winlist.txt win.txt > /dev/null 2>&1
refute "BOM and CRLF in word file are tolerated" grep -Eq 'Hooli|Pied Piper' win.redacted.txt

# --- non-ASCII neighbours ---
# Acme followed by a curly apostrophe, and inside guillemets with no-break spaces.
printf 'Acme\342\200\231s network, \302\253\302\240Acme\302\240\302\273\n' > smart.txt
run smart.txt > /dev/null 2>&1 && run -r smart.redacted.txt > /dev/null 2>&1
refute "typographic punctuation is a word boundary" grep -q 'Acme' smart.redacted.txt
check "typographic punctuation: round trip" cmp smart.txt smart.restored.txt
# A listed word ending in a non-ASCII letter, followed by a letter in the text.
printf 'caf\303\251\n' > acc.list
printf 'Deux caf\303\251s.\n' > acc.txt
run -w acc.list acc.txt > /dev/null 2>&1 && run -r -w acc.list acc.redacted.txt > /dev/null 2>&1
check "token glued to a letter is still restored" cmp acc.txt acc.restored.txt

# --- IPv4 scrambling (-i) ---
ips() { grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$@"; }
cat > net.txt << 'EOF'
Hosts 10.0.0.5 and 10.0.0.6:443 sit in 10.0.0.0/24; the gateway is 10.0.0.1.
Version 1.2.3.4.5 and 300.1.1.1 are not addresses. Acme owns 192.168.7.9.
EOF
run net.txt > /dev/null 2>&1
check "without -i, unlisted IPs are kept" grep -q 'Hosts 10\.0\.0\.5 and 10\.0\.0\.6:443' net.redacted.txt
run -f -i -v net.txt > /dev/null 2> vi.txt
refute "-i scrambles IPs" grep -Eq '10\.0\.0\.[56]|192\.168\.7\.9' net.redacted.txt
check "-i keeps the text around the IPs" grep -Eq '^Hosts [0-9.]+ and [0-9.]+:443 sit in [0-9.]+/24; the gateway is KV_[0-9a-f]{8}\.$' net.redacted.txt
check "-i keeps IPs of one subnet together" test "$(sed -n 1p net.redacted.txt | ips | cut -d. -f1-3 | sort -u | count)" = 1
check "-i gives distinct hosts distinct IPs" test "$(sed -n 1p net.redacted.txt | ips | sort -u | count)" = 3
check "-i leaves non-addresses alone" grep -q 'Version 1\.2\.3\.4\.5 and 300\.1\.1\.1 are' net.redacted.txt
check "-i still redacts words" grep -Eq 'addresses\. KV_[0-9a-f]{8} owns' net.redacted.txt
check "-v counts scrambled IPs" grep -Eq '^ +4  \(IPv4 addresses\)$' vi.txt
check "-v total includes IPs" grep -Eq '^ +6  total$' vi.txt
run -r -i net.redacted.txt > /dev/null 2>&1
check "-i round trip, including a listed IP" cmp net.txt net.restored.txt
mkdir iponly
printf 'Only 172.16.4.20 here.\n' > iponly.txt
check "-i works without any word list" env KVIAR_HOME="$work/iponly" bash "$kviar" -i iponly.txt
refute "-i alone scrambles the IP" grep -q '172\.16\.4\.20' iponly.redacted.txt
KVIAR_HOME="$work/iponly" run -r -i iponly.redacted.txt > /dev/null 2>&1
check "-i alone round trip" cmp iponly.txt iponly.restored.txt

echo
if [ "$fails" -eq 0 ]; then echo "all tests passed"; else echo "$fails test(s) failed"; fi
exit "$fails"
