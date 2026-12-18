# Reference Community Capability Plugin: Flutter & Dart SDK (non-root 1000:1000)
#
# Build locally (replace FLUTTER_CHANNEL/VERSION as needed):
#   docker build -t sandbox/flutter:local examples/plugins/flutter
#
# Validate manifest before enabling:
#   sandbox capability validate examples/plugins/flutter
FROM debian:bookworm-slim

ARG FLUTTER_VERSION=3.29.3
ENV DEBIAN_FRONTEND=noninteractive \
    FLUTTER_HOME=/opt/flutter \
    PUB_CACHE=/home/sandbox/.cache/pub-cache \
    GRADLE_USER_HOME=/home/sandbox/.gradle \
    FLUTTER_SUPPRESS_ANALYTICS=true \
    DART_SUPPRESS_ANALYTICS=true \
    PATH=/opt/flutter/bin:/opt/flutter/bin/cache/dart-sdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git unzip xz-utils zip libglu1-mesa \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 sandbox \
    && useradd -m -u 1000 -g 1000 -s /bin/bash sandbox \
    && git clone --depth 1 --branch "${FLUTTER_VERSION}" https://github.com/flutter/flutter.git "${FLUTTER_HOME}" \
    && chown -R 1000:1000 "${FLUTTER_HOME}" /home/sandbox \
    && mkdir -p /mnt/user-data /home/sandbox/.cache /home/sandbox/.gradle \
    && chown -R 1000:1000 /mnt/user-data /home/sandbox/.cache /home/sandbox/.gradle

USER 1000:1000
WORKDIR /mnt/user-data

# Pre-warm Dart SDK and Flutter artifacts into the image so NetworkMode=none
# sandbox execution runs `flutter analyze` / `flutter test` offline instantly.
RUN flutter --disable-analytics && flutter precache --universal --no-ios --no-android --no-web --no-linux --no-macos --no-windows

CMD ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
