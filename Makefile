BINARY=zimbra-ssl-updater
VERSION=1.0.0

.PHONY: build run clean tidy

build:
	go build -ldflags="-s -w -X main.version=$(VERSION)" -o $(BINARY) .

run:
	go run . list-server.txt

tidy:
	go mod tidy

clean:
	rm -f $(BINARY)

# Cross-compile for Linux amd64 (for deployment on server)
build-linux:
	GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o $(BINARY)-linux-amd64 .
