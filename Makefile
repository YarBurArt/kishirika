PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all build install test clean

all: build

build:
	go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/kishirika ./cmd/kishirika

install: build
	install -Dm755 bin/kishirika $(DESTDIR)$(BINDIR)/kishirika

test:
	go test ./...

clean:
	rm -rf bin
