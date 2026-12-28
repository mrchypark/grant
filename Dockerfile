# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS builder-base
WORKDIR /workspace
COPY --link go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY --link api ./api
COPY --link internal ./internal
COPY --link cmd ./cmd

FROM builder-base AS builder-grant
ARG TARGETOS
ARG TARGETARCH
ARG GRANT_BUILD_TAGS=""
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
    ${GRANT_BUILD_TAGS:+-tags "$GRANT_BUILD_TAGS"} \
    -o /workspace/grant ./cmd/grant

FROM builder-base AS builder-grant-learner
ARG TARGETOS
ARG TARGETARCH
ARG GRANT_BUILD_TAGS=""
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
    ${GRANT_BUILD_TAGS:+-tags "$GRANT_BUILD_TAGS"} \
    -o /workspace/grant-learner ./cmd/grant-learner

FROM builder-base AS builder-grant-partition-learner
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
    -o /workspace/grant-partition-learner ./cmd/grant-partition-learner

FROM alpine:3.21 AS runtime-base
RUN apk add --no-cache ca-certificates curl \
    && addgroup -g 10001 -S grant \
    && adduser -u 10001 -S -G grant -h /app -s /sbin/nologin grant \
    && mkdir -p /app /var/lib/grant/rhiza /var/lib/grant/backups /tmp \
    && chown -R 10001:10001 /app /var/lib/grant /tmp
WORKDIR /app
USER 10001:10001

FROM runtime-base AS grant-learner
COPY --link --from=builder-grant-learner --chown=10001:10001 /workspace/grant-learner /usr/local/bin/grant-learner
ENV GRANT_BIND_ADDR=0.0.0.0:8080 GRANT_DATA_DIR=/var/lib/grant/rhiza GRANT_RUNTIME_MODE=replica
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/grant-learner"]

FROM runtime-base AS grant-partition-learner
COPY --link --from=builder-grant-partition-learner --chown=10001:10001 /workspace/grant-partition-learner /usr/local/bin/grant-partition-learner
ENV GRANT_BIND_ADDR=0.0.0.0:8080
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/grant-partition-learner"]

# Default final stage preserves `docker build .` compatibility for the voter image.
FROM runtime-base AS grant
COPY --link --from=builder-grant --chown=10001:10001 /workspace/grant /usr/local/bin/grant
USER 0:0
RUN ln -s /usr/local/bin/grant /usr/local/bin/grant-admin \
    && ln -s /usr/local/bin/grant /usr/local/bin/replica-members
USER 10001:10001
ENV GRANT_BIND_ADDR=0.0.0.0:8080 GRANT_DATA_DIR=/var/lib/grant/rhiza GRANT_BACKUP_DIR=/var/lib/grant/backups
EXPOSE 8080 8100/udp
ENTRYPOINT ["/usr/local/bin/grant"]
