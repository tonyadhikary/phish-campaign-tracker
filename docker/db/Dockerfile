FROM postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8
COPY db/ /docker-entrypoint-initdb.d/
# gosu only drops root rights. This container never starts as root, so the program is not needed.
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu
