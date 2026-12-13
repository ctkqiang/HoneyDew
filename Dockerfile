# syntax=docker/dockerfile:1
FROM ubuntu:24.04 AS build

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential cmake pkg-config libssh-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
 && cmake --build build --parallel

FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libssh-4 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 honeydew \
 && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/honeydew \
      --shell /usr/sbin/nologin --no-create-home honeydew \
 && install -d -m 0750 -o 10001 -g 10001 /var/lib/honeydew \
 && install -d -m 0750 -o root -g 10001 /etc/honeydew

COPY --from=build /src/build/honeydew /usr/local/bin/honeydew
COPY --from=build /src/build/honeydew-mcp /usr/local/bin/honeydew-mcp
COPY config/honeydew.json /etc/honeydew/honeydew.json
COPY config/honeydew.production.json /etc/honeydew/honeydew.production.json

WORKDIR /var/lib/honeydew
USER 10001:10001

EXPOSE 8080 2222 2121 2323 2525 1100 1430 5354 13306 15432 16379 18812 \
       5901 11080 11883 11433 14450 21211 15060 11161 11123 16969 19200

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["/usr/local/bin/honeydew", "--config", "/etc/honeydew/honeydew.json", "--check-config"]

ENTRYPOINT ["/usr/local/bin/honeydew"]
CMD ["--config", "/etc/honeydew/honeydew.json", "--foreground"]
