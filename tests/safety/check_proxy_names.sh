#!/bin/sh
# An address must be refused even when its reverse name claims to be an approved service.
set -u
export MSYS_NO_PATHCONV=1  # keeps Git Bash on Windows from changing paths
id=$(docker run -d --rm --read-only --tmpfs /tmp --cap-drop ALL --network none \
  --add-host www.gstatic.com:203.0.113.5 phish-tracker-proxy:local)
sleep 3
reply=$(docker exec "$id" sh -c \
  'printf "CONNECT 203.0.113.5:443 HTTP/1.1\r\nHost: 203.0.113.5:443\r\n\r\n" | nc -w 8 127.0.0.1 3128' | head -1)
docker stop "$id" >/dev/null
echo "$reply"
case "$reply" in *" 403 "*) echo "PASS false reverse name is refused" ;; *) echo "FAIL false reverse name"; exit 1 ;; esac
