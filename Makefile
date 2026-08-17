.PHONY: all test race cover fuzz vet fmt lint clean

all: fmt vet test

test:
	go test ./...

race:
	go test -race ./...

# internal/testca is a test helper: it has no tests of its own and would only
# drag the total down.
cover:
	go test -coverprofile=coverage.out $$(go list ./... | grep -v '/internal/')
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
