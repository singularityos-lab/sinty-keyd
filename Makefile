BIN := sinty-keyd
PREFIX ?= /usr
FOUNDATION ?= foundation
FOUNDATIONC ?= foundationc
SCRATCH ?= $(CURDIR)/.test

.PHONY: all build test check install clean

all: build

build:
	$(FOUNDATION) build . -o $(BIN)

test:
	rm -rf $(SCRATCH) && mkdir -p $(SCRATCH)
	cd core && TMPDIR=$(SCRATCH) $(FOUNDATION) test .
	rm -rf $(SCRATCH)

check:
	$(FOUNDATIONC) format --check . && $(FOUNDATIONC) lint .
	cd core && $(FOUNDATIONC) format --check . && $(FOUNDATIONC) lint .

install: build
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/libexec/$(BIN)
	install -Dm644 packaging/sinty-keyd.service $(DESTDIR)$(PREFIX)/lib/systemd/system/sinty-keyd.service
	install -Dm644 packaging/sinty-keyd.conf $(DESTDIR)$(PREFIX)/share/dbus-1/system.d/sinty-keyd.conf
	install -Dm644 packaging/dev.sinty.Key1.service $(DESTDIR)$(PREFIX)/share/dbus-1/system-services/dev.sinty.Key1.service
	install -Dm644 packaging/dev.sinty.key.policy $(DESTDIR)$(PREFIX)/share/polkit-1/actions/dev.sinty.key.policy

clean:
	rm -rf $(BIN) $(SCRATCH)
