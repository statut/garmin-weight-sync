# Tiny allowlist proxy: the only way out of the internal network.
FROM alpine:3

RUN apk add --no-cache tinyproxy

COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY allowlist      /etc/tinyproxy/allowlist

# Run as "nobody". Port 8888 needs no privileges.
USER 65534:65534
EXPOSE 8888

ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
