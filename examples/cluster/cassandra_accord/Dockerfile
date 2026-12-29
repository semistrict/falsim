FROM eclipse-temurin:17-jre-jammy

ARG CASSANDRA_VERSION=6.0-alpha2

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      netcat-openbsd \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/cassandra \
 && curl -fsSL "https://archive.apache.org/dist/cassandra/${CASSANDRA_VERSION}/apache-cassandra-${CASSANDRA_VERSION}-bin.tar.gz" \
      | tar -xz -C /opt/cassandra --strip-components=1

COPY cassandra-node.sh /usr/local/bin/cassandra-node
RUN chmod +x /usr/local/bin/cassandra-node
