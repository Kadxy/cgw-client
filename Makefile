VERSION ?= dev
NPM_VERSION ?= $(if $(filter dev,$(VERSION)),0.0.0-dev,$(VERSION))
CONTROL_URL := $(strip $(CGW_DEFAULT_CONTROL_URL))
LDFLAGS := -s -w -X main.version=$(VERSION)
ifneq ($(CONTROL_URL),)
LDFLAGS += -X github.com/Kadxy/cgw-client/internal/enroll.DefaultControlURL=$(CONTROL_URL)
endif

.PHONY: test vet build-cli stage-npm build-app check

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...

test:
	go test -race -count=1 ./...

build-cli:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/cgw-cli ./cmd/cgw-cli

stage-npm:
	node scripts/stage-npm.mjs --version $(NPM_VERSION)

build-app:
	cd app/frontend && deno task build
	cd app && go build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/cgw-desktop .

check: vet test
	@if [ -d app/frontend ]; then \
		cd app/frontend && deno fmt --check && deno lint && deno task typecheck && deno task build; \
	fi
	@if [ -f app/go.mod ]; then \
		cd app && go vet ./... && go test -race -count=1 ./... && go build -o ../dist/cgw-desktop .; \
	fi
