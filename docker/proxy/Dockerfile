FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk upgrade --no-cache && apk add --no-cache squid
COPY docker/proxy/squid.conf /etc/squid/squid.conf
USER squid:squid
ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]
