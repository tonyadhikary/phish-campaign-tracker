FROM postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
COPY db/ /docker-entrypoint-initdb.d/
# gosu only drops root rights. This container never starts as root, so the program is not needed.
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu
