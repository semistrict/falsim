FROM debian:bookworm-slim

ARG TARGETARCH
ARG FDB_VERSION=8.0.1

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      iproute2 \
      procps \
      python3 \
 && rm -rf /var/lib/apt/lists/* \
 && case "${TARGETARCH}" in \
      arm64) FDB_ARCH="aarch64" ;; \
      amd64) FDB_ARCH="x86_64" ;; \
      *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && BASE_URL="https://github.com/apple/foundationdb/releases/download/${FDB_VERSION}" \
 && curl -fsSL -o /usr/local/bin/fdbserver "${BASE_URL}/fdbserver.${FDB_ARCH}" \
 && curl -fsSL -o /usr/local/bin/fdbcli "${BASE_URL}/fdbcli.${FDB_ARCH}" \
 && curl -fsSL -o /usr/lib/libfdb_c.so "${BASE_URL}/libfdb_c.${FDB_ARCH}.so" \
 && chmod +x /usr/local/bin/fdbserver /usr/local/bin/fdbcli \
 && mkdir -p /var/lib/fdb /var/log/fdb /build
