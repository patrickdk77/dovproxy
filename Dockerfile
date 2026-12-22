# The dovproxy binary only. It links OpenSSL and zlib from Alpine 3.25, the
# Dovecot image's release, and runs inside the Dovecot image, which has
# doveconf. An init container copies /usr/local/bin/dovproxy into an emptyDir.

FROM golang:1.27-alpine3.25 AS builder
RUN apk --no-cache add gcc musl-dev openssl-dev zlib-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG BUILD_VERSION
RUN CGO_ENABLED=1 go build -trimpath -buildmode=pie \
  -ldflags "-s -w -X dovproxy/internal/metrics.Version=${BUILD_VERSION}" -o /dovproxy .

FROM alpine:3.25
COPY --from=builder /dovproxy /usr/local/bin/dovproxy
USER 65534:65534

ARG BUILD_VERSION
ARG BUILD_REF
LABEL org.opencontainers.image.title="dovproxy" \
  org.opencontainers.image.version="${BUILD_VERSION}" \
  org.opencontainers.image.revision="${BUILD_REF}"
