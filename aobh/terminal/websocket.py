"""websocket.py — minimal RFC 6455 server over the stdlib http.server.

The project is stdlib-only by design (no FastAPI/Flask/aiohttp — confirmed at
inspection), so the WebSocket endpoint is implemented here: the HTTP handler
detects ``Upgrade: websocket`` and hands the raw connection to this module.

Implemented per RFC 6455: the opening handshake (SHA-1 accept key), frame
header parsing with the three length encodings, client-frame unmasking,
fragmentation (continuation frames), ping/pong, close handshake, and a payload
size cap. Server→client frames are unmasked as required.

A small ``WebSocketClient`` is included for tests and local scripting — the
e2e test drives a real handshake + frames through it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct

from aobh.terminal.security import MAX_WS_PAYLOAD

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


def accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key + _GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def upgrade_response(client_key: str) -> bytes:
    """The 101 handshake response bytes (headers only; body follows as frames)."""
    return (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_key(client_key)}\r\n"
        "\r\n"
    ).encode("ascii")


class ConnectionClosed(Exception):
    def __init__(self, code: int = 1005, reason: str = ""):
        super().__init__(f"websocket closed ({code}) {reason}")
        self.code = code
        self.reason = reason


class WebSocketConnection:
    """One upgraded connection. Not thread-safe: send from one thread, recv from
    another is fine (two locks); concurrent sends are serialized."""

    def __init__(self, sock: socket.socket, rfile=None):
        self.sock = sock
        self._r = rfile if rfile is not None else sock.makefile("rb")
        self._send_lock = __import__("threading").Lock()
        self._frag_op = None
        self._frag_buf = b""

    # ---------------- receive ----------------
    def recv(self, timeout_s: float | None = None) -> tuple[int, bytes]:
        """Return (opcode, payload) for the next data frame. Control frames are
        handled internally (ping→pong); a close frame raises ConnectionClosed."""
        if timeout_s is not None:
            self.sock.settimeout(timeout_s)
        while True:
            opcode, payload = self._recv_frame()
            if opcode == OP_TEXT or opcode == OP_BIN:
                if self._frame_fin:
                    return opcode, payload
                self._frag_op, self._frag_buf = opcode, payload   # fragmented start
                continue
            if opcode == OP_CONT:
                if self._frag_op is None:
                    raise ConnectionClosed(1002, "continuation without start")
                self._frag_buf += payload
                if len(self._frag_buf) > MAX_WS_PAYLOAD:
                    raise ConnectionClosed(1009, "fragmented payload too large")
                if not self._frame_fin:
                    continue
                op, data, self._frag_op, self._frag_buf = self._frag_op, self._frag_buf, None, b""
                return op, data
            if opcode == OP_PING:
                self._send_frame(OP_PONG, payload)
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                try:
                    self._send_frame(OP_CLOSE, payload[:2])
                except Exception:
                    pass
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1005
                raise ConnectionClosed(code, "peer closed")
            raise ConnectionClosed(1002, f"reserved opcode {opcode}")

    def recv_text(self, timeout_s: float | None = None) -> str:
        op, payload = self.recv(timeout_s)
        if op != OP_TEXT:
            raise ConnectionClosed(1003, "binary frame where text expected")
        return payload.decode("utf-8", "replace")

    def _recv_frame(self) -> tuple[int, bytes]:
        head = self._read_exact(2)
        fin = bool(head[0] & 0x80)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        if length > MAX_WS_PAYLOAD:
            raise ConnectionClosed(1009, "payload too large")
        mask = self._read_exact(4) if masked else None
        payload = self._read_exact(length) if length else b""
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._frame_fin = fin
        return opcode, payload

    def _read_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self._r.read(n - len(buf))
            if not chunk:
                raise ConnectionClosed(1006, "socket eof")
            buf += chunk
        return buf

    # ---------------- send ----------------
    def _send_frame(self, opcode: int, payload: bytes = b"") -> None:
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(n)
        elif n < 65536:
            header.append(126)
            header += struct.pack("!H", n)
        else:
            header.append(127)
            header += struct.pack("!Q", n)
        with self._send_lock:
            self.sock.sendall(bytes(header) + payload)

    def send_text(self, text: str) -> None:
        self._send_frame(OP_TEXT, text.encode("utf-8"))

    def send_json(self, obj) -> None:
        self.send_text(json.dumps(obj, ensure_ascii=False))

    def ping(self) -> None:
        self._send_frame(OP_PING, b"hb")

    def close(self, code: int = 1000, reason: str = "") -> None:
        try:
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:120]
            self._send_frame(OP_CLOSE, payload)
        except Exception:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class WebSocketClient:
    """Minimal client (tests + local scripting): loopback handshake + frames."""

    def __init__(self, host: str, port: int, path: str, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                   "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(request.encode())
        self.sock.settimeout(timeout)
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionClosed(1006, "handshake eof")
            response += chunk
        head, _, rest = response.partition(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0].decode()
        self.status = int(status.split()[1])
        self.upgraded = self.status == 101
        self._buf = rest
        self.sock.settimeout(timeout)

    def _read_exact(self, n: int) -> bytes:
        buf = self._buf
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionClosed(1006, "eof")
            buf += chunk
        self._buf, data = buf[n:], buf[:n]
        return data

    def recv_frame(self) -> tuple[int, bytes]:
        head = self._read_exact(2)
        opcode = head[0] & 0x0F
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        return opcode, self._read_exact(length) if length else b""

    def recv_json(self, timeout: float | None = None) -> dict:
        if timeout is not None:
            self.sock.settimeout(timeout)
        while True:
            opcode, payload = self.recv_frame()
            if opcode == OP_TEXT:
                return json.loads(payload.decode("utf-8"))
            if opcode == OP_CLOSE:
                raise ConnectionClosed(1000, "server closed")

    def send_text(self, text: str) -> None:
        raw = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        n = len(raw)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(raw))
        self.sock.sendall(bytes(header) + masked)

    def send_json(self, obj) -> None:
        self.send_text(json.dumps(obj))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass
