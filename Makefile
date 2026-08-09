BINARY_NAME ?= vohive
GO_TAGS ?= with_utls nomsgpack
GOOS ?= linux
CGO_ENABLED ?= 0
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo "unknown")
VERSION_TAG = $(if $(filter v%,$(VERSION)),$(VERSION),v$(VERSION))
BUILD_TIME ?= $(shell date "+%Y-%m-%d %H:%M:%S")
DIST_DIR ?= dist

BACKEND_DIR := apps/vohive
WEB_DIR := apps/web
EMBED_DIR := $(BACKEND_DIR)/internal/web/dist
GO_MODULES := $(BACKEND_DIR) packages/qqbot packages/quectel-qmi-go packages/vowifi-go
MAIN_PACKAGE := ./cmd/vohive

LDFLAGS = -s -w -X 'github.com/iniwex5/vohive/internal/global.Version=$(VERSION)' -X 'github.com/iniwex5/vohive/internal/global.BuildTime=$(BUILD_TIME)'
GO_BUILD = go build -trimpath -buildvcs=false -tags "$(GO_TAGS)" -ldflags "$(LDFLAGS)"

AMD64_OUT = $(abspath $(DIST_DIR)/$(BINARY_NAME)_$(VERSION_TAG)_linux_amd64)
ARM64_OUT = $(abspath $(DIST_DIR)/$(BINARY_NAME)_$(VERSION_TAG)_linux_arm64)
ARMV7_OUT = $(abspath $(DIST_DIR)/$(BINARY_NAME)_$(VERSION_TAG)_linux_armv7)

.PHONY: all workspace test check-go vet-go test-go test-web build build-amd64 build-arm64 build-armv7 build-all \
	build-no-frontend build-no-frontend-amd64 build-no-frontend-arm64 build-no-frontend-armv7 frontend-dist clean

all: build-all

workspace:
	go work sync

test: test-go test-web

check-go: vet-go test-go

vet-go:
	@set -e; for module in $(GO_MODULES); do \
		echo "==> go vet ./... ($$module)"; \
		(cd $$module && go vet ./...); \
	done

test-go:
	@set -e; for module in $(GO_MODULES); do \
		echo "==> go test ./... ($$module)"; \
		(cd $$module && go test ./...); \
	done

test-web:
	npm run lint --prefix $(WEB_DIR)
	npm run typecheck --prefix $(WEB_DIR)
	npm test --prefix $(WEB_DIR)

build: build-amd64

build-all: build-amd64 build-arm64 build-armv7

# Reuse the existing embedded frontend in $(EMBED_DIR) without running npm.
build-no-frontend: build-no-frontend-amd64 build-no-frontend-arm64 build-no-frontend-armv7

frontend-dist:
	npm ci --prefix $(WEB_DIR)
	npm run build --prefix $(WEB_DIR)
	rm -rf $(EMBED_DIR)
	mkdir -p $(dir $(EMBED_DIR))
	cp -R $(WEB_DIR)/dist $(EMBED_DIR)

build-amd64: frontend-dist

build-amd64 build-no-frontend-amd64:
	mkdir -p $(DIST_DIR)
	cd $(BACKEND_DIR) && CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=amd64 $(GO_BUILD) -o $(AMD64_OUT) $(MAIN_PACKAGE)

build-arm64: frontend-dist

build-arm64 build-no-frontend-arm64:
	mkdir -p $(DIST_DIR)
	cd $(BACKEND_DIR) && CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=arm64 $(GO_BUILD) -o $(ARM64_OUT) $(MAIN_PACKAGE)

build-armv7: frontend-dist

build-armv7 build-no-frontend-armv7:
	mkdir -p $(DIST_DIR)
	cd $(BACKEND_DIR) && CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=arm GOARM=7 $(GO_BUILD) -o $(ARMV7_OUT) $(MAIN_PACKAGE)

clean:
	rm -rf $(DIST_DIR) $(WEB_DIR)/dist $(EMBED_DIR)
	@for module in $(GO_MODULES); do (cd $$module && go clean); done
