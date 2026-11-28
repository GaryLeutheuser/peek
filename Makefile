VERSION ?= 0.1.0
LDFLAGS := -s -w
OUT := dist

.PHONY: build test dist clean
build:
	go build -o bin/peek ./cmd/peek

test:
	go test ./...

dist:
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/peek-macos-arm64     ./cmd/peek
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/peek-macos-amd64     ./cmd/peek
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/peek-linux-amd64     ./cmd/peek
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/peek-linux-arm64     ./cmd/peek
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/peek-windows-amd64.exe ./cmd/peek

clean:
	rm -rf bin $(OUT)
