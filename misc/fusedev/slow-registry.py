#!/usr/bin/env python3
"""A registry whose blob reads can be held back, for prefetch-umount.sh.

Usage: slow-registry.py <blob dir> <port file>

Serves GET/HEAD /v2/<repo>/blobs/sha256:<id> from <blob dir>/<id>, honouring Range. Between
GET /hold and GET /release, a read of 512 KiB or more is counted but not answered; between
GET /hold-small and GET /release-small, a smaller one.
GET /stats prints "<large reads so far> <large reads unanswered> <small reads unanswered>".
"""

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LARGE = 512 << 10
BLOBS, PORT_FILE = sys.argv[1:3]
large_released, small_released = threading.Event(), threading.Event()
large_released.set()
small_released.set()
CONTROL = {
    "/hold": large_released.clear,
    "/release": large_released.set,
    "/hold-small": small_released.clear,
    "/release-small": small_released.set,
}
lock = threading.Lock()
large_reads = large_pending = small_pending = 0


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, body, status=200, headers=()):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        global large_reads, large_pending, small_pending
        if self.path in CONTROL:
            CONTROL[self.path]()
            return self.reply(b"")
        if self.path == "/stats":
            with lock:
                return self.reply(f"{large_reads} {large_pending} {small_pending}\n".encode())
        blob = os.path.join(BLOBS, os.path.basename(self.path.partition("sha256:")[2]))
        if not os.path.isfile(blob):
            return self.reply(b"", 404)
        with open(blob, "rb") as f:
            data = f.read()
        total, status, headers = len(data), 200, ()
        if "Range" in self.headers:
            first, _, last = self.headers["Range"].removeprefix("bytes=").partition("-")
            first, last = int(first), min(int(last or total - 1), total - 1)
            data, status = data[first : last + 1], 206
            headers = [("Content-Range", f"bytes {first}-{last}/{total}")]
        if self.command == "HEAD":
            return self.reply(data, status, headers)
        large = len(data) >= LARGE
        with lock:
            large_reads += large
            large_pending += large
            small_pending += not large
        try:
            (large_released if large else small_released).wait()
            self.reply(data, status, headers)
        finally:
            with lock:
                large_pending -= large
                small_pending -= not large

    do_HEAD = do_GET


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.daemon_threads = True
with open(PORT_FILE + ".tmp", "w") as f:
    f.write(str(server.server_port))
os.rename(PORT_FILE + ".tmp", PORT_FILE)
server.serve_forever()
