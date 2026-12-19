#!/bin/bash
#
# SMTP Spool Receiver test (vesmail built with --with-smtp-spool).
#
# Encrypts one message as a VESmail account, then delivers copies of it to
# `vesmail spool` (inetd mode, stdin/stdout) and to `vesmail daemon` (TCP,
# STARTTLS), and checks the replies and the spool.
# Creates one VES item (the test message) in the account's vesmail vault.
#
#   SPOOL_TEST_ACCOUNT=<email> SPOOL_TEST_VESKEY=<vesmail VESkey> \
#     ./spool-test.sh [path/to/vesmail]
#

VM=$(readlink -f "${1:-../vesmail}")
ACCT=${SPOOL_TEST_ACCOUNT:?set SPOOL_TEST_ACCOUNT}
VK=${SPOOL_TEST_VESKEY:?set SPOOL_TEST_VESKEY}
T=$(mktemp -d "${TMPDIR:-/tmp}/vesmail-spool-test.XXXXXX")
PORT=${SPOOL_TEST_PORT:-17025}
cd "$T" || exit 1
mkdir spool

pass=0
fail=0
check() {
    if eval "$2"; then
	echo "ok   $1"
	pass=$((pass + 1))
    else
	echo "FAIL $1"
	fail=$((fail + 1))
    fi
}

echo '{}' > enc.conf
cat > spool.conf <<EOF
{
    "*": {
	"now": {"dir": "$T/spool", "url": "https://now.example/now?msgid="}
    },
    "spool": {
	"spool-rcpt": ["now@spool.test", "@spool2.test"]
    },
    "now": {
	"tls": {"level": "optional"}
    }
}
EOF

MSGID="spool-test-$(date +%s)-$$@vesmail.test"
printf 'From: %s\r\nTo: %s\r\nSubject: spool test\r\nDate: %s\r\nMessage-ID: <%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello spool\r\n.a line that starts with a dot\r\n' \
    "$ACCT" "$ACCT" "$(date -R)" "$MSGID" \
    | timeout 60 "$VM" encrypt --conf enc.conf -a "$ACCT" -u "$VK" > enc.eml
check "encrypt" '[ -s enc.eml ] && grep -qi "^X-VESmail-Verify:" enc.eml'

# The copy as the sender's provider delivers it: trace headers added in transit
{
    printf 'Received: from mail.sender.example (mail.sender.example [203.0.113.5])\r\n\tby mx.provider.example with ESMTPS;\r\n\t%s\r\n' "$(date -R)"
    printf 'X-Originating-IP: [198.51.100.7]\r\n'
    printf 'Authentication-Results: mx.provider.example; spf=pass client-ip=203.0.113.5\r\n'
    tr -d '\r' < enc.eml | sed 's/$/\r/'
} > copy.eml
sed 's/^\(X-VESmail-Verify: *\).*/\1junk0token0value\r/I' copy.eml > badtoken.eml
printf 'From: a@sender.example\r\nTo: now@spool.test\r\nSubject: plain\r\nMessage-ID: <plain-%s@sender.example>\r\n\r\nnot encrypted\r\n' "$$" > plain.eml

# smtp <rcpt> <message file> [extra commands before QUIT]
smtp() {
    {
	printf 'EHLO tester.example\r\nMAIL FROM:<%s>\r\nRCPT TO:<%s>\r\nDATA\r\n' "$ACCT" "$1"
	tr -d '\r' < "$2" | sed -e 's/^\./../' -e 's/$/\r/'
	printf '.\r\n%sQUIT\r\n' "$3"
    } | timeout 60 env $SMTPENV "$VM" spool --conf "$SPOOLCONF" 2>&1
}
SMTPENV=
SPOOLCONF=spool.conf
spooled() { find spool -type f | wc -l; }
reply() { tr -d '\r' | grep "^$1" | tail -1; }
# hdr <name|name...>: how many of these top-level headers the stored copy has
hdr() { tr -d '\r' < "$(find spool -type f | head -1)" | sed '/^$/q' | grep -ciE "^($1):"; }

out=$(smtp now@spool.test copy.eml)
check "store: 250 Spooled" '[ "$(echo "$out" | reply "250 2.0.0")" = "250 2.0.0 Spooled" ]'
check "store: one file" '[ "$(spooled)" = 1 ]'
F=$(find spool -type f | head -1)
check "store: file named under the creator" 'case "$F" in spool/*"$ACCT"*/*) true;; *) false;; esac'
check "store: no Received/X-Originating-IP/Authentication-Results" '! grep -qiE "^(Received|X-Originating-IP|Authentication-Results):" "$F"'
check "store: VESmail headers kept" 'grep -qi "^X-VESmail-" "$F" && grep -qi "^Message-ID:" "$F"'
check "store: From, To and Date kept by default" '[ "$(hdr "from|to|date")" = 3 ]'
check "ehlo: no AUTH, no XVES" '! echo "$out" | grep -qE "^250[- ](AUTH|XVES)"'
H1=$(md5sum < "$F")

out=$(smtp now@spool.test copy.eml)
check "duplicate: 250 Already spooled" 'echo "$out" | grep -q "^250 2.0.0 Already spooled"'
check "duplicate: file unchanged" '[ "$(md5sum < "$F")" = "$H1" ]'

out=$(smtp now@spool.test badtoken.eml)
check "bad token: 550" 'echo "$out" | grep -q "^550 5.7.1 The X-VESmail-Verify token is not valid"'
out=$(smtp now@spool.test plain.eml)
check "plain message: 550" 'echo "$out" | grep -q "^550 5.7.1 Not a VESmail message"'
check "rejections stored nothing" '[ "$(spooled)" = 1 ]'

out=$(smtp other@else.test copy.eml)
check "other rcpt: 550 Relaying denied" 'echo "$out" | grep -q "^550 5.7.1 Relaying denied"'
check "other rcpt: DATA refused" 'echo "$out" | grep -q "^503 5.5.1 No valid recipients"'
out=$(printf 'EHLO t\r\nMAIL FROM:<>\r\nRCPT TO:<Anyone@SPOOL2.test>\r\nRSET\r\nQUIT\r\n' | timeout 30 "$VM" spool --conf spool.conf 2>&1)
check "@domain rcpt, null sender" '[ "$(echo "$out" | tr -d "\r" | grep -c "^250 2.1.5 Ok")" = 1 ] && echo "$out" | grep -q "^250 2.1.0 Ok"'
out=$(printf 'MAIL FROM:<a@b.example>\r\nEHLO t\r\nAUTH PLAIN AGEAYg==\r\nXVES MODE\r\nVRFY now\r\nQUIT\r\n' | timeout 30 "$VM" spool --conf spool.conf 2>&1)
check "MAIL before EHLO: 503" 'echo "$out" | grep -q "^503 5.5.1 Use EHLO first"'
check "AUTH: 502" '[ "$(echo "$out" | grep -c "^502 5.5.1")" = 2 ]'
check "VRFY: 252" 'echo "$out" | grep -q "^252 "'

rm -f "$F"
SMTPENV="https_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9"
out=$(smtp now@spool.test copy.eml)
SMTPENV=
check "VES unreachable: 451" 'echo "$out" | grep -q "^451 4.4.0"'
check "VES unreachable: nothing stored" '[ "$(spooled)" = 0 ]'

# A session cut off inside DATA leaves no partial file behind
{
    printf 'EHLO t\r\nMAIL FROM:<%s>\r\nRCPT TO:<now@spool.test>\r\nDATA\r\n' "$ACCT"
    tr -d '\r' < copy.eml | sed -e 's/^\./../' -e 's/$/\r/' | head -c $(($(wc -c < copy.eml) - 200))
} | timeout 60 "$VM" spool --conf spool.conf > /dev/null 2>&1
check "cut off in DATA: no partial file" '[ "$(spooled)" = 0 ]'
out=$(smtp now@spool.test copy.eml)
check "retry after cut-off: 250 Spooled" 'echo "$out" | grep -q "^250 2.0.0 Spooled"'
F=$(find spool -type f | head -1)
HS=$(md5sum < "$F")

# The Now viewer's retrieval returns the spooled copy
TOKEN=$(tr -d '\r' < enc.eml | sed -n 's/^X-VESmail-Verify: *\([^ ;,]*\).*/\1/Ip' | head -1)
printf '{"messageId": "%s", "token": "%s"}' "$MSGID" "$TOKEN" > get.json
out=$(timeout 60 "$VM" now --conf spool.conf --input='POST / HTTP/1.0\r\nContent-Type: application/json\r\n\r\n' < get.json 2>&1)
check "now retrieval: 200" 'echo "$out" | head -1 | grep -q " 200"'
check "now retrieval: the spooled copy" 'echo "$out" | tr -d "\r" | sed "1,/^\$/d" | md5sum | grep -qF "$(tr -d "\r" < "$F" | md5sum)"'

# Now options for a host that only serves the spool
cat > locked.conf <<EOF
{
    "*": {
	"now": {"dir": "$T/spool", "url": "https://now.example/now?msgid="}
    },
    "now": {
	"tls": {"level": "optional"},
	"now": {"put": false, "decrypt": false, "probe": false}
    }
}
EOF
nowst() { timeout 60 "$VM" now --conf "$1" --input="$2" < "$3" 2>&1 | head -1; }
POSTH='POST / HTTP/1.0\r\nContent-Type: application/json\r\n\r\n'
PUTH='PUT / HTTP/1.0\r\nContent-Type: message/rfc822\r\n\r\n'
printf '{"messageId": "%s", "token": "%s", "VESkey": "not-the-key"}' "$MSGID" "$TOKEN" > getkey.json
printf '{"probe": {"imap": {"host": "127.0.0.1", "port": "9"}}, "token": "x"}' > probe.json
tr -d '\r' < enc.eml | sed 's/$/\r/' > enc-crlf.eml
printf '{"messageId": "nosuch-%s@vesmail.test", "token": "junk"}' "$$" > junk.json
check "now retrieval, junk token: 403" 'nowst spool.conf "$POSTH" junk.json | grep -q " 403"'
check "locked: retrieval 200" 'nowst locked.conf "$POSTH" get.json | grep -q " 200"'
check "locked: VESkey 403" 'nowst locked.conf "$POSTH" getkey.json | grep -q " 403"'
check "default: VESkey goes to unlock, 401" 'nowst spool.conf "$POSTH" getkey.json | grep -q " 401"'
check "locked: probe 403" 'nowst locked.conf "$POSTH" probe.json | grep -q " 403"'
check "default: probe not refused" '! nowst spool.conf "$POSTH" probe.json | grep -q " 403"'
check "locked: PUT 405" 'nowst locked.conf "$PUTH" enc-crlf.eml | grep -q " 405"'
check "locked: nothing more stored" '[ "$(spooled)" = 1 ]'

# The Now PUT path still stores (shared store code), and the spooled copy
# is what PUT stores from the proxy's output, less the transit headers
rm -f spool/*/*
out=$(timeout 60 "$VM" now --conf spool.conf --input="$PUTH" < enc-crlf.eml 2>&1)
check "now PUT: 201" 'echo "$out" | head -1 | grep -q " 201"'
check "now PUT: one file" '[ "$(spooled)" = 1 ]'
check "spooled copy = PUT copy" '[ "$(md5sum < "$F")" = "$HS" ]'
rm -f spool/*/*

# spool-strip: the headers not stored
strip_conf() {
    cat > strip.conf <<EOF
{
    "*": {
	"now": {"dir": "$T/spool", "url": "https://now.example/now?msgid="}
    },
    "spool": {
	"spool-rcpt": ["now@spool.test"],
	"spool-strip": $1
    }
}
EOF
}
SPOOLCONF=strip.conf
strip_conf '["to", "authentication-*", "message-id", "x-vesmail-*", "content-type"]'
out=$(smtp now@spool.test copy.eml)
check "strip list: 250 Spooled" 'echo "$out" | grep -q "^250 2.0.0 Spooled"'
check "strip list: To and authentication-* not stored" '[ "$(hdr "to|authentication-results")" = 0 ]'
check "strip list: transit headers not listed are stored" '[ "$(hdr "received|x-originating-ip")" = 2 ]'
check "strip list: decryption headers stored anyway" '[ "$(hdr "message-id|x-vesmail-id|content-type")" = 3 ]'
check "strip list: From stored" '[ "$(hdr "from")" = 1 ]'
rm -f spool/*/*
strip_conf '[]'
out=$(smtp now@spool.test copy.eml)
check "strip []: every header but the token stored" '[ "$(tr -d "\r" < copy.eml | sed "/^\$/q" | grep -viE "^x-vesmail-verify:" | md5sum)" = "$(tr -d "\r" < "$(find spool -type f | head -1)" | sed "/^\$/q" | md5sum)" ]'
rm -f spool/*/*
SPOOLCONF=spool.conf

# Daemon mode over TCP, with STARTTLS
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 1 -subj /CN=localhost > /dev/null 2>&1
cat > daemon.conf <<EOF
{
    "*": {
	"now": {"dir": "$T/spool", "url": "https://now.example/now?msgid="},
	"log": "$T/vesmail.log"
    },
    "spool": {
	"spool-rcpt": ["now@spool.test"],
	"tls": {"cert": "$T/cert.pem", "pkey": "$T/key.pem", "level": "optional"}
    },
    "daemons": [
	{"server": "spool", "host": "127.0.0.1", "port": $PORT}
    ]
}
EOF
timeout 120 "$VM" daemon --conf daemon.conf > daemon.out 2>&1 &
DPID=$!
sleep 2
out=$(timeout 60 python3 - "$PORT" "$ACCT" copy.eml <<'EOF'
import smtplib, ssl, sys
port, acct, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = smtplib.SMTP('127.0.0.1', port, timeout=30)
code, ehlo = s.ehlo('tester.example')
print('ehlo-starttls', b'STARTTLS' in ehlo)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
print('starttls', s.starttls(context=ctx)[0])
s.ehlo('tester.example')
print('mail', s.mail(acct)[0])
print('rcpt', s.rcpt('now@spool.test')[0])
print('data', *s.data(open(path, 'rb').read()))
s.quit()
EOF
)
kill $DPID 2>/dev/null
wait $DPID 2>/dev/null
check "daemon: STARTTLS offered" 'echo "$out" | grep -q "^ehlo-starttls True"'
check "daemon: STARTTLS 220" 'echo "$out" | grep -q "^starttls 220"'
check "daemon: 250 Spooled over TLS" 'echo "$out" | grep -q "^data 250 b.2.0.0 Spooled"'
check "daemon: one file" '[ "$(spooled)" = 1 ]'
check "daemon: logged without the message ID" 'grep -q "spool code=250 peer=" vesmail.log && ! grep -qF "${MSGID%@*}" vesmail.log'

echo "pass=$pass fail=$fail dir=$T"
[ "$fail" = 0 ] && rm -rf "$T"
exit $((fail > 0))
