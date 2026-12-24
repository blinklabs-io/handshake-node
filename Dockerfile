FROM ghcr.io/blinklabs-io/go:1.27.5-1@sha256:db1b40150532f37483a2526f39b1d06c101de713a00987b26ac5b6a6a61b648d AS build

ARG VERSION
ARG COMMIT_HASH
ENV VERSION=${VERSION}
ENV COMMIT_HASH=${COMMIT_HASH}

WORKDIR /code
COPY . .
RUN GOBIN=/out make release-install

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

ARG VERSION
ARG COMMIT_HASH

LABEL org.opencontainers.image.title="handshake-node" \
      org.opencontainers.image.description="Handshake blockchain full node" \
      org.opencontainers.image.source="https://github.com/blinklabs-io/handshake-node" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT_HASH}"

# Create the account before upgrading packages: package install scripts also
# allocate system IDs (busybox's klogd takes the first free ones), and the data
# volume's ownership depends on handshake keeping uid 100 and gid 101.
RUN addgroup -S -g 101 handshake && \
    adduser -S -u 100 -G handshake -h /home/handshake handshake && \
    mkdir -p /data && \
    ln -s /data /home/handshake/.handshake-node && \
    chown handshake:handshake /data

# Alpine publishes package fixes before it rebuilds the base image, so upgrade
# installed packages at build time rather than pinning each fixed version.
RUN apk upgrade --no-cache

COPY --from=build /out/handshake-node /out/hnsctl /bin/

ENV HOME=/home/handshake
# Keep Go runtime-managed memory below the supported 8 GiB container budget
# while leaving room for the block index, database, file cache, and other
# non-Go allocations. Operators can override this for a different budget.
ENV GOMEMLIMIT=7GiB
WORKDIR /data
USER 100:101
VOLUME ["/data"]

EXPOSE 12038 12037

ENTRYPOINT ["/bin/handshake-node"]
