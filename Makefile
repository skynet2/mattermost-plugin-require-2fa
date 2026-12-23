PLUGIN_ID := $(shell jq -r .id plugin.json)
VERSION   ?= $(shell jq -r .version plugin.json)
ARCHES    := amd64 arm64

.PHONY: help
help:
	@echo "build     compile the plugin for linux/amd64 and linux/arm64"
	@echo "test      run the tests"
	@echo "test-db   test the database query on the PostgreSQL in TEST_DATABASE_URL"
	@echo "generate  update the mocks"
	@echo "lint      run golangci-lint"
	@echo "dist      make an installable .tar.gz for each architecture in dist/"
	@echo "clean     remove dist/"

.PHONY: build
build: $(ARCHES:%=build-%)

build-%:
	@mkdir -p dist/$*/$(PLUGIN_ID)
	CGO_ENABLED=0 GOOS=linux GOARCH=$* go build -trimpath -ldflags="-s -w" -o dist/$*/$(PLUGIN_ID)/plugin .

.PHONY: test
test:
	go test -p 1 -timeout 60s ./...

.PHONY: test-db
test-db:
	go test -p 1 -timeout 60s -tags postgres ./pkg/sessions

.PHONY: generate
generate:
	go generate ./...

.PHONY: lint
lint:
	golangci-lint run

.PHONY: dist
dist: $(ARCHES:%=dist-%)

# A fixed owner keeps the name of the local user out of the archive.
dist-%: build-%
	@jq --arg version "$(VERSION)" --arg platform "linux-$*" \
		'.version = $$version | .server.executables = {($$platform): "plugin"}' \
		plugin.json > dist/$*/$(PLUGIN_ID)/plugin.json
	@cp LICENSE dist/$*/$(PLUGIN_ID)/
	@if tar --version | grep -q GNU; then owner="--owner=root:0 --group=root:0"; \
		else owner="--uid 0 --gid 0 --uname root --gname root"; fi; \
		COPYFILE_DISABLE=1 tar $$owner -czf dist/$(PLUGIN_ID)-$(VERSION)-linux-$*.tar.gz -C dist/$* $(PLUGIN_ID)
	@echo dist/$(PLUGIN_ID)-$(VERSION)-linux-$*.tar.gz

.PHONY: clean
clean:
	rm -rf dist
