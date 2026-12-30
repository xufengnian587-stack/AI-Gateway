.PHONY: test vet fmt build run clean

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w ./cmd ./internal ./migrations

build:
	CGO_ENABLED=1 go build -trimpath -tags 'embed_webui,netgo,osusergo,sqlite_omit_load_extension' -o ai-gateway ./cmd/ai-gateway

run:
	go run ./cmd/ai-gateway -config ./config.example.yaml

clean:
	rm -f ai-gateway
