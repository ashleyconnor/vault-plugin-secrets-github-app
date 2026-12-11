.PHONY: build test vet fmt
build:
	go build -o bin/vault-plugin-secrets-ghapp .
test:
	go test -race -count=1 ./...
vet:
	go vet ./...
fmt:
	gofmt -l -w .
