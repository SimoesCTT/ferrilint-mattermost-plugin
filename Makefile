# Build a Mattermost plugin bundle: dist/<plugin-id>.tar.gz
PLUGIN_ID := com.simoesctt.ferrilint
GO ?= go
export GOFLAGS := -mod=mod
export CGO_ENABLED := 0

.PHONY: all test bundle clean
all: test bundle

test:
	cd server && $(GO) vet ./... && $(GO) test ./...

bundle:
	mkdir -p dist/server
	cd server && GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o ../dist/server/plugin-linux-amd64 .
	cd server && GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o ../dist/server/plugin-linux-arm64 .
	cp plugin.json LICENSE README.md dist/
	if [ -d examples ]; then cp -r examples dist/; fi
	mkdir -p dist/assets && cp assets/icon.png assets/icon.svg dist/assets/
	cd dist && tar -czf $(PLUGIN_ID).tar.gz plugin.json LICENSE README.md assets server $(if $(wildcard examples),examples,)
	@ls -lh dist/$(PLUGIN_ID).tar.gz

clean:
	rm -rf dist
