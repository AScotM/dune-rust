# Dune — Rust Edition

Linux network anomaly observatory, independently ported from Dune-Go. Targets Rust 2024 edition. GPL-3.0-only.

## Build

```sh
cargo build --release
cargo test
./target/release/dune-rust --exclude-loopback
```

Uses serde and serde_json; no unsafe code in the application. Reads procfs and sysfs without root. The API defaults to loopback port 8080. Do not expose it directly to untrusted networks; it has no authentication or TLS.

## Usage

```sh
cargo run --release -- --interval 2 --include ens3,lo
cargo run --release -- --config config.example.json --quiet
cargo run --release -- --once
```

The once mode takes two samples and emits JSON. Explicit CLI values override JSON settings. NO_COLOR disables ANSI colors.

## API

GET /health, /v1/status, /v1/interfaces, /v1/interfaces/{iface}, /v1/events?severity=critical&limit=20, /v1/config, /prometheus.

Historical rx_bps and tx_bps fields represent bytes per second. Rates use monotonic elapsed time. Counter resets clear the baseline. Rolling Welford statistics are recomputed from bounded admitted samples. Anomalies are excluded from the baseline even during cooldown. Events are in-memory only. Sustained changes can require a restart to relearn the baseline.

## Port limitations

IPv4 identity discovery is not implemented (null); IPv6 is collected from procfs. The small HTTP server supports GET and simple query parameters, not percent decoding, TLS or persistent connections. Process termination uses default OS behavior. API schema compatibility is approximate, not verified against the Go server. Compilation and regression execution are not yet verified.
