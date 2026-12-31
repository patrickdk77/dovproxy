# The dovproxy binary only. It links OpenSSL and zlib from Alpine 3.25, the
# Dovecot image's release, and runs inside the Dovecot image, which has
# doveconf. An init container copies /usr/local/bin/dovproxy into an emptyDir.
# --target static builds a fully static binary with the same OpenSSL linked in,
# for hosts without that Alpine release.

FROM golang:1.27-alpine3.25 AS source
RUN apk --no-cache add gcc musl-dev openssl-dev zlib-dev patch
COPY scripts/go-82536.diff scripts/go-tls13-suites.diff scripts/go-patch.sh /go-patch/
RUN sh /go-patch/go-patch.sh
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .

FROM source AS builder
ARG BUILD_VERSION
RUN CGO_ENABLED=1 go build -trimpath -buildmode=pie \
  -ldflags "-s -w -X dovproxy/internal/metrics.Version=${BUILD_VERSION}" -o /dovproxy .

FROM source AS static-builder
RUN apk --no-cache add openssl-libs-static zlib-static
ARG BUILD_VERSION
RUN CGO_ENABLED=1 go build -trimpath \
  -ldflags "-s -w -linkmode external -extldflags -static -X dovproxy/internal/metrics.Version=${BUILD_VERSION}" -o /dovproxy .

FROM scratch AS static
COPY --from=static-builder /dovproxy /dovproxy

FROM alpine:3.25
COPY --from=builder /dovproxy /usr/local/bin/dovproxy
USER 65534:65534

ARG BUILD_VERSION
ARG BUILD_REF
LABEL org.opencontainers.image.title="dovproxy" \
  org.opencontainers.image.version="${BUILD_VERSION}" \
  org.opencontainers.image.revision="${BUILD_REF}"
