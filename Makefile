BUILDFLAGS = -trimpath -buildmode=pie -ldflags "-s -w"
# dovproxy links OpenSSL 3.5 through cgo: builds and tests run in a throwaway
# golang:1.27-alpine3.25 container with openssl-dev, the Dovecot image's release.
CGO = . scripts/env.sh && sh scripts/cgo.sh

.PHONY: build test

build:
	$(CGO) go build $(BUILDFLAGS) -o bin/dovproxy .

test:
	$(CGO) sh -c 'go vet ./... && go test -race -count=1 -timeout 30m ./...'

