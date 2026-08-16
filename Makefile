.PHONY: all test race cover fuzz vet fmt lint clean

all: fmt vet test

test:
	go test ./...

race:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

fuzz:
	go test -run=xxx -fuzz=FuzzParseCertificatePEM -fuzztime=30s .

vet:
	go vet ./...

fmt:
	gofmt -l -w .

lint:
	golangci-lint run

clean:
	rm -f coverage.out
