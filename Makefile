.PHONY: test test-integration lint build

test:
	go test ./...

# Integration tests run with an empty DOCKER_CONFIG so that no Docker
# credentials or credential helpers (such as the macOS keychain) are used.
# The current context's endpoint is exported as DOCKER_HOST first, because
# the empty config no longer names that context.
test-integration:
	@host="$${DOCKER_HOST:-$$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)}"; \
	cfg="$$(mktemp -d)"; trap 'rm -rf "$$cfg"' EXIT; \
	if [ -n "$$host" ]; then export DOCKER_HOST="$$host"; fi; \
	DOCKER_CONFIG="$$cfg" go test -tags integration ./test/integration/...

lint:
	gofmt -l . | (! grep .)
	go vet ./...
	cd frontend && npx tsc --noEmit

build:
	wails3 build
