FROM alpine:3.23

RUN apk add --no-cache nodejs npm python3 ca-certificates \
    && addgroup -g 1000 sandbox \
    && adduser -u 1000 -G sandbox -h /home/sandbox -D sandbox \
    && mkdir -p /mnt/user-data /home/sandbox/.cache \
    && chown -R 1000:1000 /home/sandbox /mnt/user-data

USER 1000:1000
WORKDIR /mnt/user-data
ENTRYPOINT ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
