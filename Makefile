VERSION ?= dev
CONTROL_URL := $(strip $(CGW_DEFAULT_CONTROL_URL))
LDFLAGS := -s -w -X main.version=$(VERSION)
ifneq ($(CONTROL_URL),)
LDFLAGS += -X github.com/Kadxy/cgw-client/internal/enroll.DefaultControlURL=$(CONTROL_URL)
endif

.PHONY: test vet build-cli build-app check

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...

test:
	go test -race -count=1 ./...

build-cli:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/cgw-cli ./cmd/cgw-cli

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
