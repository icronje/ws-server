#!/usr/bin/env python3
"""Integration test client for the ws-server WebSocket server.

The client speaks the application framing protocol directly:

    | opcode:u16 | payload_len:u32 | payload:bytes... |

The header is 6 bytes, little-endian. Opcodes below 16 are reserved for the
system opcodes; opcodes from 16 upwards are application opcodes:

    16  echo
    17  publish
    4   subscribe
    5   unsubscribe
    6   ack
    7   error

The client needs only the Python standard library, so it runs anywhere the
server runs.

Usage:
    python3 tests/test_client.py --url ws://127.0.0.1:8080/
    python3 tests/test_client.py --url ws://host:port/ --token "$JWT"
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import sys
import urllib.parse

# System opcodes.
OPCODE_CLOSE = 0
OPCODE_PING = 1
OPCODE_PONG = 2
OPCODE_AUTH = 3
OPCODE_SUBSCRIBE = 4
OPCODE_UNSUBSCRIBE = 5
OPCODE_ACK = 6
OPCODE_ERROR = 7

# Application opcodes.
OPCODE_ECHO = 16
OPCODE_PUBLISH = 17

HEADER_FORMAT = "<HI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# WebSocket opcodes on the wire (RFC 6455).
WS_OPCODE_CONTINUATION = 0x0
WS_OPCODE_TEXT = 0x1
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8
WS_OPCODE_PING = 0x9
WS_OPCODE_PONG = 0xA


class TestFailure(Exception):
    """Raised when an assertion in the integration test fails."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def encode_frame(opcode: int, payload: bytes) -> bytes:
    """Build an application frame: | opcode:u16 | payload_len:u32 | payload |."""
    return struct.pack(HEADER_FORMAT, opcode, len(payload)) + payload


def decode_frame(data: bytes) -> tuple[int, bytes]:
    """Decode an application frame. Raises TestFailure on a malformed frame."""
    if len(data) < HEADER_SIZE:
        raise TestFailure(f"frame too short: {len(data)} bytes")
    opcode, length = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
    body = data[HEADER_SIZE:HEADER_SIZE + length]
    if len(body) != length:
        raise TestFailure(
            f"truncated payload: expected {length} bytes, got {len(body)}")
    return opcode, body


def encode_frame_payload(opcode: int, payload: str) -> bytes:
    return encode_frame(opcode, payload.encode("utf-8"))


class WebSocketClient:
    """A minimal RFC 6455 client, just enough to drive the server."""

    def __init__(self, host: str, port: int, path: str = "/", token: str | None = None):
        self.host = host
        self.port = port
        self.path = path
        self.token = token
        self.sock: socket.socket | None = None
        self.buffer = b""

    # -- connection -------------------------------------------------------

    def connect(self, timeout: float = 5.0) -> None:
        """Open the TCP connection and perform the WebSocket handshake."""
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.settimeout(timeout)

        key = base64.b64encode(os.urandom(16)).decode("ascii")

        lines = [
            f"GET {self.path} HTTP/1.1",
            f"Host: {self.host}:{self.port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if self.token:
            lines.append(f"Authorization: Bearer {self.token}")
        request = "\r\n".join(lines) + "\r\n\r\n"
        self.sock.sendall(request.encode("ascii"))

        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise TestFailure("connection closed during handshake")
            response += chunk

        header_blob, _, rest = response.partition(b"\r\n\r\n")
        status_line = header_blob.split(b"\r\n", 1)[0].decode("latin-1")
        if "101" not in status_line:
            raise TestFailure(f"handshake failed: {status_line}")

        self.buffer = rest

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __enter__(self) -> "WebSocketClient":
        self.connect()
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # -- framing ----------------------------------------------------------

    def _recv_exactly(self, count: int) -> bytes:
        while len(self.buffer) < count:
            assert self.sock is not None
            chunk = self.sock.recv(65536)
            if not chunk:
                raise TestFailure("connection closed while reading")
            self.buffer += chunk
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def send_ws_frame(self, opcode: int, payload: bytes) -> None:
        """Send a masked WebSocket frame (client frames must be masked)."""
        assert self.sock is not None
        header = bytearray()
        header.append(0x80 | opcode)  # FIN + opcode

        mask_bit = 0x80
        length = len(payload)
        if length < 126:
            header.append(mask_bit | length)
        elif length < (1 << 16):
            header.append(mask_bit | 126)
            header += struct.pack("!H", length)
        else:
            header.append(mask_bit | 127)
            header += struct.pack("!Q", length)

        mask = os.urandom(4)
        header += mask
        masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_ws_frame(self) -> tuple[int, bytes]:
        """Receive one unmasked WebSocket frame."""
        first, second = self._recv_exactly(2)
        opcode = first & 0x0F
        masked = bool(second & 0x80)
        length = second & 0x7F

        if length == 126:
            (length,) = struct.unpack("!H", self._recv_exactly(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._recv_exactly(8))

        mask = self._recv_exactly(4) if masked else b""
        payload = self._recv_exactly(length)
        if masked:
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        return opcode, payload

    # -- application protocol ---------------------------------------------

    def send(self, opcode: int, payload: str) -> None:
        self.send_ws_frame(WS_OPCODE_BINARY, encode_frame_payload(opcode, payload))

    def send_bytes(self, opcode: int, payload: bytes) -> None:
        self.send_ws_frame(WS_OPCODE_BINARY, encode_frame(opcode, payload))

    def recv(self) -> tuple[int, bytes]:
        """Read the next application frame, skipping WebSocket control frames."""
        while True:
            ws_opcode, payload = self.recv_ws_frame()
            if ws_opcode == WS_OPCODE_CLOSE:
                raise TestFailure("server closed the connection")
            if ws_opcode == WS_OPCODE_PING:
                self.send_ws_frame(WS_OPCODE_PONG, payload)
                continue
            if ws_opcode == WS_OPCODE_PONG:
                continue
            if ws_opcode in (WS_OPCODE_BINARY, WS_OPCODE_TEXT):
                return decode_frame(payload)

    def recv_json(self) -> tuple[int, dict]:
        opcode, payload = self.recv()
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise TestFailure(f"payload is not valid JSON: {error}") from error
        check(isinstance(document, dict), "payload is not a JSON object")
        return opcode, document


# -- individual test cases -------------------------------------------------

def test_echo(client: WebSocketClient) -> None:
    """The echo handler returns the payload unchanged."""
    client.send(OPCODE_ECHO, "hello ws-server")
    opcode, payload = client.recv()
    check(opcode == OPCODE_ECHO, f"expected echo opcode {OPCODE_ECHO}, got {opcode}")
    check(payload == b"hello ws-server", f"unexpected echo payload: {payload!r}")


def test_echo_binary(client: WebSocketClient) -> None:
    """The echo handler preserves binary payloads byte for byte."""
    blob = bytes(range(256))
    client.send_bytes(OPCODE_ECHO, blob)
    opcode, payload = client.recv()
    check(opcode == OPCODE_ECHO, f"expected echo opcode {OPCODE_ECHO}, got {opcode}")
    check(payload == blob, "echo did not preserve the binary payload")


def test_subscribe_ack(client: WebSocketClient) -> None:
    """Subscribing to a channel returns an ack envelope."""
    client.send(OPCODE_SUBSCRIBE, json.dumps({"channel": "news"}))
    opcode, document = client.recv_json()
    check(opcode == OPCODE_ACK, f"expected ack opcode {OPCODE_ACK}, got {opcode}")
    check(document.get("type") == "ack", f"unexpected envelope type: {document.get('type')}")
    check(document.get("channel") == "news", f"unexpected channel: {document.get('channel')}")


def test_unsubscribe_ack(client: WebSocketClient) -> None:
    """Unsubscribing from a channel returns an ack envelope."""
    client.send(OPCODE_SUBSCRIBE, json.dumps({"channel": "news"}))
    client.recv_json()

    client.send(OPCODE_UNSUBSCRIBE, json.dumps({"channel": "news"}))
    opcode, document = client.recv_json()
    check(opcode == OPCODE_ACK, f"expected ack opcode {OPCODE_ACK}, got {opcode}")
    check(document.get("type") == "ack", f"unexpected envelope type: {document.get('type')}")


def test_publish_delivery(client: WebSocketClient) -> None:
    """A published event reaches a subscriber of the channel."""
    client.send(OPCODE_SUBSCRIBE, json.dumps({"channel": "room-1"}))
    opcode, document = client.recv_json()
    check(opcode == OPCODE_ACK, f"expected ack opcode {OPCODE_ACK}, got {opcode}")
    check(document.get("channel") == "room-1", "unexpected channel in the ack")

    client.send(OPCODE_PUBLISH, json.dumps({"channel": "room-1", "payload": "ping"}))
    opcode, document = client.recv_json()
    check(opcode == OPCODE_PUBLISH, f"expected publish opcode {OPCODE_PUBLISH}, got {opcode}")
    check(document.get("type") == "event", f"unexpected envelope type: {document.get('type')}")
    check(document.get("channel") == "room-1", "unexpected channel in the event")
    check(document.get("payload") == "ping", "unexpected payload in the event")


def test_publish_to_other_subscriber(publisher: WebSocketClient,
                                    subscriber: WebSocketClient) -> None:
    """A publisher and a subscriber on separate connections see the event."""
    subscriber.send(OPCODE_SUBSCRIBE, json.dumps({"channel": "shared"}))
    opcode, _ = subscriber.recv_json()
    check(opcode == OPCODE_ACK, f"expected ack opcode {OPCODE_ACK}, got {opcode}")

    publisher.send(OPCODE_PUBLISH, json.dumps({"channel": "shared", "payload": "cross"}))
    opcode, document = subscriber.recv_json()
    check(opcode == OPCODE_PUBLISH, f"expected publish opcode {OPCODE_PUBLISH}, got {opcode}")
    check(document.get("payload") == "cross", "unexpected payload in the event")


def test_bad_envelope(client: WebSocketClient) -> None:
    """A malformed subscribe envelope is rejected with an error envelope."""
    client.send(OPCODE_SUBSCRIBE, "not json at all")
    opcode, document = client.recv_json()
    check(opcode == OPCODE_ERROR, f"expected error opcode {OPCODE_ERROR}, got {opcode}")
    check(document.get("type") == "error", f"unexpected envelope type: {document.get('type')}")
    check("code" in document, "error envelope has no code")


def test_unknown_opcode(client: WebSocketClient) -> None:
    """An unregistered opcode is rejected with an error envelope."""
    client.send(200, "payload")
    opcode, document = client.recv_json()
    check(opcode == OPCODE_ERROR, f"expected error opcode {OPCODE_ERROR}, got {opcode}")
    check(document.get("code") == "UNKNOWN_OPCODE",
          f"unexpected error code: {document.get('code')}")


# -- driver -----------------------------------------------------------------

def parse_url(url: str) -> tuple[str, int, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("ws", "http"):
        raise ValueError(f"unsupported scheme: {parsed.scheme}")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8080
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, port, path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="ws://127.0.0.1:8080/",
                        help="server URL (default: ws://127.0.0.1:8080/)")
    parser.add_argument("--token", default=os.environ.get("WS_TOKEN"),
                        help="bearer token for the upgrade handshake")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="socket timeout in seconds (default: 5)")
    args = parser.parse_args(argv)

    host, port, path = parse_url(args.url)

    failures: list[str] = []
    passed = 0

    def run(name: str, function, *extra) -> None:
        nonlocal passed
        clients = []
        try:
            clients = [WebSocketClient(host, port, path, args.token) for _ in range(1 + len(extra))]
            for client in clients:
                client.connect(timeout=args.timeout)
            function(*clients)
        except TestFailure as error:
            failures.append(f"{name}: {error}")
            print(f"FAIL {name}: {error}", file=sys.stderr)
        except OSError as error:
            failures.append(f"{name}: {error}")
            print(f"FAIL {name}: {error}", file=sys.stderr)
        else:
            passed += 1
            print(f"PASS {name}")
        finally:
            for client in clients:
                client.close()

    run("echo", test_echo)
    run("echo_binary", test_echo_binary)
    run("subscribe_ack", test_subscribe_ack)
    run("unsubscribe_ack", test_unsubscribe_ack)
    run("publish_delivery", test_publish_delivery)
    # Two connections: the publisher and the subscriber on a separate socket.
    run("publish_to_other_subscriber", test_publish_to_other_subscriber, None)
    run("bad_envelope", test_bad_envelope)
    run("unknown_opcode", test_unknown_opcode)

    print(f"\n{passed} passed, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
