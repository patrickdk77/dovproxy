BUILDFLAGS = -trimpath -buildmode=pie -ldflags "-s -w"
# dovproxy links OpenSSL 3.5 through cgo: builds and tests run in a throwaway
# golang:1.27-alpine3.25 container with openssl-dev, the Dovecot image's release.
CGO = . scripts/env.sh && sh scripts/cgo.sh
# make image VERSION=x.y.z IMAGE=registry/name builds the image from git tag
# vx.y.z, not from the working tree, and make push pushes it. REF names another
# git ref to build from.
REF ?= v$(VERSION)

.PHONY: build test image push

build:
	$(CGO) go build $(BUILDFLAGS) -o bin/dovproxy .

test:
	$(CGO) sh -c 'go vet ./... && go test -race -count=1 -timeout 30m ./...'

image:
	@test -n "$(VERSION)" -a -n "$(IMAGE)" || { echo "usage: make image VERSION=x.y.z IMAGE=registry/name" >&2; exit 2; }
	git archive --format=tar "$(REF)" | docker build --build-arg BUILD_VERSION=$(VERSION) \
		--build-arg BUILD_REF=$$(git rev-parse --short "$(REF)^{commit}") -t $(IMAGE):$(VERSION) -

push: image
	docker push $(IMAGE):$(VERSION)

