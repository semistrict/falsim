FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    make \
    ca-certificates \
    gdb \
    jq \
    nodejs \
    openjdk-21-jdk-headless \
    python3 \
    sqlite3 \
    zstd \
    && rm -rf /var/lib/apt/lists/*
