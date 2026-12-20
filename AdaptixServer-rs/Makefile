DIST_DIR := dist

.PHONY: all clean rust sidecar test-go test-rust dist

all: rust sidecar

rust:
	@echo "[*] Building adaptix-server (Rust Core)..."
	cargo build --release --bin adaptix-server

sidecar:
	@echo "[*] Building adaptix-extender-host (Go Sidecar)..."
	@mkdir -p $(DIST_DIR)
	cd go-extender-host && CGO_ENABLED=1 go build -ldflags="-s -w" -o ../$(DIST_DIR)/adaptix-extender-host ./cmd/extender-host

dist:
	@mkdir -p $(DIST_DIR)
	cargo build --release --bin adaptix-server
	cp -f target/release/adaptix-server $(DIST_DIR)/adaptixserver
	cd go-extender-host && CGO_ENABLED=1 go build -ldflags="-s -w" -o ../$(DIST_DIR)/adaptix-extender-host ./cmd/extender-host
	@cp -f ../AdaptixServer/profile.yaml ../AdaptixServer/404page.html ../AdaptixServer/ssl_gen.sh $(DIST_DIR)/ 2>/dev/null || true
	@echo "[+] Built $(DIST_DIR)/adaptixserver + $(DIST_DIR)/adaptix-extender-host"

test-rust:
	cargo test --workspace

test-go:
	cd go-extender-host && go test ./...

clean:
	cargo clean
	rm -rf $(DIST_DIR)
