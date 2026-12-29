# Built from the root of the repository: docker build -f homeassistant/cyberhomeguard/Dockerfile .
FROM python:3.13-alpine AS base
RUN apk add --no-cache iproute2 tzdata
COPY cyberhomeguard /opt/cyberhomeguard/cyberhomeguard
COPY homeassistant/cyberhomeguard/run.sh /usr/local/bin/cyberhomeguard
RUN chmod 755 /usr/local/bin/cyberhomeguard && python3 -m compileall -q /opt/cyberhomeguard
ENV PYTHONPATH=/opt/cyberhomeguard PYTHONUNBUFFERED=1 CYBERHOMEGUARD_CONFIG=/data/config.toml CYBERHOMEGUARD_ADDON=1
WORKDIR /
VOLUME /data
CMD ["cyberhomeguard", "start"]

# Home Assistant has its own names for the architectures
FROM base AS image-amd64
LABEL io.hass.arch="amd64"
FROM base AS image-arm64
LABEL io.hass.arch="aarch64"

ARG TARGETARCH
FROM image-${TARGETARCH}
ARG VERSION=dev
LABEL io.hass.type="app" io.hass.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/bartlomiejwulff/CyberHomeGuard" \
      org.opencontainers.image.version="${VERSION}" org.opencontainers.image.licenses="GPL-3.0-only"
