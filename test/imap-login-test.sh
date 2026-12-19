#!/bin/bash
#
# IMAP proxy: LOGIN and AUTHENTICATE arguments that are not strings.
#
# A parenthesized list, or an atom with a [section], where LOGIN expects a
# string used to pass a NULL source to memcpy() and kill the process: in
# daemon mode, every session the worker served. The proxy answers every
# command here before it connects upstream, so no account, no VESkey and no
# network are needed.
#
#   ./imap-login-test.sh [path/to/vesmail]
#

VM=$(readlink -f "${1:-../vesmail}")
T=$(mktemp -d "${TMPDIR:-/tmp}/vesmail-imap-login-test.XXXXXX")
PORT=${IMAP_TEST_PORT:-17143}
cd "$T" || exit 1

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

echo "{\"*\": {\"log\": \"$T/vesmail.log\"}}" > imap.conf

# imap <commands>: one session in inetd mode, the commands then LOGOUT.
# Prints the replies and the exit status.
imap() {
    printf "$1"'z9 LOGOUT\r\n' | timeout 30 "$VM" imap --conf imap.conf 2>&1 | tr -d '\r'
    echo "exit=${PIPESTATUS[1]}"
}
# survived: the session answered LOGOUT and the process exited 0
survived() { echo "$out" | grep -q "^z9 OK" && echo "$out" | grep -q "^exit=0$"; }

out=$(imap 'a1 NOOP\r\n')
check "control: NOOP" 'echo "$out" | grep -q "^a1 OK" && survived'
out=$(imap 'a1 LOGIN u p\r\n')
check "control: LOGIN atoms, refused before TLS" 'echo "$out" | grep -q "^a1 NO .*STARTTLS first" && survived'
out=$(imap 'a1 LOGIN "u" "p"\r\n')
check "control: LOGIN quoted, refused before TLS" 'echo "$out" | grep -q "^a1 NO .*STARTTLS first" && survived'
out=$(imap 'a1 LOGIN {1}\r\nu {1}\r\np\r\n')
check "control: LOGIN literals, continued then refused" '[ "$(echo "$out" | grep -c "^+ ")" = 2 ] && echo "$out" | grep -q "^a1 NO .*STARTTLS first" && survived'

out=$(imap 'a1 LOGIN (x) (y)\r\na2 NOOP\r\n')
check "LOGIN (x) (y): BAD" 'echo "$out" | grep -q "^a1 BAD"'
check "LOGIN (x) (y): the session goes on" 'echo "$out" | grep -q "^a2 OK" && survived'
out=$(imap 'a1 LOGIN x[y] p\r\na2 NOOP\r\n')
check "LOGIN x[y] p: BAD, the session goes on" 'echo "$out" | grep -q "^a1 BAD" && echo "$out" | grep -q "^a2 OK" && survived'
out=$(imap 'a1 LOGIN u (y)\r\na2 NOOP\r\n')
check "LOGIN u (y): BAD, the session goes on" 'echo "$out" | grep -q "^a1 BAD" && echo "$out" | grep -q "^a2 OK" && survived'
out=$(imap 'a1 AUTHENTICATE PLAIN (x)\r\na2 NOOP\r\n')
check "AUTHENTICATE PLAIN (x): BAD, the session goes on" 'echo "$out" | grep -q "^a1 BAD" && echo "$out" | grep -q "^a2 OK" && survived'

# Daemon mode with the guard (the shipped unit runs "daemon -GG"; one worker
# here, so the attacking and the idle session share it)
cat > daemon.conf <<EOF
{
    "*": {"log": "$T/vesmail.log"},
    "daemons": [
	{"server": "imap", "host": "127.0.0.1", "port": $PORT}
    ]
}
EOF
timeout 120 "$VM" daemon -G --conf daemon.conf > daemon.out 2>&1 &
DPID=$!
sleep 3
out=$(timeout 60 python3 - "$PORT" <<'EOF'
import socket, sys
port = int(sys.argv[1])
def session():
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    return s, s.makefile('rb')
def reply(f, tag):
    # the tagged reply, "EOF" or the error
    try:
        while True:
            l = f.readline()
            if not l:
                return 'EOF'
            l = l.decode(errors='replace').rstrip('\r\n')
            if l.startswith(tag + ' '):
                return l
    except Exception as e:
        return type(e).__name__
idle, fi = session()
print('idle', reply(fi, '*'))
att, fa = session()
print('attack', reply(fa, '*'))
att.sendall(b'a1 LOGIN (x) (y)\r\n')
print('attack', reply(fa, 'a1'))
idle.sendall(b'a2 NOOP\r\n')
print('after', reply(fi, 'a2'))
try:
    new, fn = session()
    print('new', reply(fn, '*'))
except Exception as e:
    print('new', type(e).__name__)
EOF
)
kill $DPID 2>/dev/null
wait $DPID 2>/dev/null
check "daemon: greeting" 'echo "$out" | grep -q "^idle \* OK"'
check "daemon: LOGIN (x) (y) BAD" 'echo "$out" | grep -q "^attack a1 BAD"'
check "daemon: the idle session goes on" 'echo "$out" | grep -q "^after a2 OK"'
check "daemon: a new session is greeted" 'echo "$out" | grep -q "^new \* OK"'

echo "pass=$pass fail=$fail dir=$T"
[ "$fail" = 0 ] && rm -rf "$T"
exit $((fail > 0))
