# ws-server

A C++20 WebSocket server built on [uWebSockets](https://github.com/uNetworking/uWebSockets)
and [µSockets](https://github.com/uNetworking/uSockets).

The server is multi-threaded: each worker runs its own event loop and binds the
same port with `SO_REUSEPORT`, so the kernel load-balances connections across
the workers. No locking is needed on the message hot path.

## Features

- Fixed-size, allocation-free per-connection state (`SessionData`, ≤ 256 bytes,
  trivially copyable and standard layout).
- Zero-copy frame codec with a compact 6-byte header.
- Opcode dispatch table with a fixed 256-slot table.
- Token-bucket rate limiting with an O(1) hot path.
- JWT authentication (HS256 / RS256) during the HTTP upgrade handshake.
- Channel pub/sub with cross-worker fan-out over `uWS::Loop::defer()`.
- TLS support, configurable through `config/server.json`.

## Requirements

| Dependency | Version | Notes |
| ---------- | ------- | ----- |
| CMake      | ≥ 3.20   | 3.31+ recommended |
| A C++20 compiler | GCC 11+ / Clang 14+ | |
| vcpkg      | any recent | Used in manifest mode, see below |
| Ninja      | optional | Faster builds |

## Building

### With vcpkg (recommended)

The repository ships a `vcpkg.json` manifest. Point CMake at your vcpkg
installation and configure as usual — the dependencies are installed
automatically into the build tree:

```sh
export VCPKG_ROOT="$HOME/opt/vcpkg"
cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build
```

The manifest pins the dependency versions with `builtin-baseline`, so the build
is reproducible.

### Without vcpkg (local dependency checkouts)

If `VCPKG_ROOT` is not set, the build falls back to local dependency checkouts
under `$DEPS_ROOT` (default `~/opt/deps`), wired up by
`scripts/bootstrap-deps.sh`:

```sh
./scripts/bootstrap-deps.sh
cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$HOME/opt/deps/zlib"
cmake --build build
```

## Running

```sh
./build/ws-server --config config/server.json
```

The server reads `config/server.json` at startup. Pass `--config` to point at a
different file. `SIGINT` and `SIGTERM` trigger a graceful shutdown: the
listening sockets are closed and the workers are joined.

## Configuration

`config/server.json` is the single source of truth for the runtime settings.

| Section | Key | Meaning |
| ------- | --- | ------- |
| `server` | `host` / `port` | Listen address |
| `server` | `worker_threads` | Worker count; `0` means hardware concurrency |
| `server` | `max_payload_bytes` | Maximum inbound frame payload |
| `server` | `idle_timeout_ms` | Idle timeout before the socket is closed |
| `server` | `backpressure_high_water_bytes` | Buffered-amount limit before backpressure engages |
| `tls` | `enabled` | Turn TLS on or off |
| `tls` | `cert_file` / `key_file` | Certificate and private key paths |
| `auth` | `enabled` | Turn authentication on or off |
| `auth` | `mode` | `hs256`, `rs256` or `hmac_sha256` |
| `auth` | `jwt_secret` | Shared secret for `hs256` / `hmac_sha256` |
| `auth` | `jwks_url` | JWKS endpoint for `rs256` |
| `rate_limit` | `tokens_per_second` | Sustained message rate per connection |
| `rate_limit` | `burst_capacity` | Bucket size |
| `rate_limit` | `refill_interval_ms` | Minimum interval between refills |
| `logging` | `level` | spdlog level name |

## Application protocol

Every WebSocket message carries an application frame:

```
| opcode:u16 | payload_len:u32 | payload:bytes... |
```

The 6-byte header is little-endian. Opcopes below 16 are system opcodes;
opcodes from 16 upwards are application opcodes.

| Opcode | Name | Payload |
| ------ | ---- | ------- |
| 4  | subscribe   | `{"channel":"<name>"}` |
| 5  | unsubscribe | `{"channel":"<name>"}` |
| 6  | ack         | `{"type":"ack","channel":"<name>"}` |
| 7  | error       | `{"type":"error","code":"<code>","message":"<text>"}` |
| 16 | echo        | opaque bytes, echoed back unchanged |
| 17 | publish     | `{"channel":"<name>","payload":"<text>"}` |

A published message is delivered to every subscriber of the channel as
`{"type":"event","channel":"<name>","payload":"<text>"}`. Subscribers on other
workers receive the event through `uWS::Loop::defer()`, so delivery always
happens on the thread that owns the socket.

## Authentication

The upgrade handshake accepts a bearer token from three sources, in priority
order:

1. `Authorization: Bearer <token>`
2. `Sec-WebSocket-Protocol: <token>`
3. `?token=<token>` query parameter

When `auth.enabled` is `false` the handshake is accepted without a token and
the connection receives read and write permissions.

### Token formats

- `hs256` — a standard JWT: `base64url(header).base64url(claims).base64url(signature)`,
  where the signature is `HMAC-SHA256(jwt_secret, header.claims)`.
- `rs256` — a standard JWT signed with an RSA key from the JWKS endpoint.
- `hmac_sha256` — `<payload>.<signature>`, where the signature is
  `base64url(HMAC-SHA256(jwt_secret, payload))`. The account id is derived
  from the signed payload.

## Tests

The C++ test suite uses Catch2:

```sh
cmake --build build
./build/ws-server-tests
```

The integration test client drives a running server over a real WebSocket
connection. It only needs the Python standard library:

```sh
./build/ws-server --config config/server.json &
python3 tests/test_client.py --url ws://127.0.0.1:8080/
```

## Layout

```
config/            runtime configuration
src/config/        configuration loader
src/handlers/      echo, pub/sub and the channel/delivery registries
src/protocol/      frame codec, JSON envelopes, opcode router
src/security/      authentication and rate limiting
src/server/        server core, session state, cross-thread dispatcher
tests/             Catch2 suite and the Python integration client
scripts/           dependency bootstrap and build helpers
```
