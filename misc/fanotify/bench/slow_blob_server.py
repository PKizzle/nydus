#!/usr/bin/env python3
# Blob server for the http-proxy backend: HEAD/GET (Range) on /blobs<i>/<id> from DIR, each
# request delayed by DELAY_MS (requests under SLOW_PREFIX wait SLOW_MS instead), standing in for
# registry latency.
import os, re, sys, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

DIR, PORT = sys.argv[1], int(sys.argv[2])
DELAY = float(os.environ.get("DELAY_MS", "0")) / 1000
SLOW_PREFIX = os.environ.get("SLOW_PREFIX", "")
SLOW = float(os.environ.get("SLOW_MS", "0")) / 1000


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _file(self):
        slow = SLOW_PREFIX and self.path.startswith(SLOW_PREFIX + "/")
        time.sleep(SLOW if slow else DELAY)
        return os.path.join(DIR, os.path.basename(self.path).split("?")[0])

    def do_HEAD(self):
        p = self._file()
        self.send_response(200)
        self.send_header("Content-Length", str(os.path.getsize(p)))
        self.end_headers()

    def do_GET(self):
        p = self._file()
        size = os.path.getsize(p)
        m = re.match(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
        start, end = (int(m.group(1)), int(m.group(2) or size - 1)) if m else (0, size - 1)
        end = min(end, size - 1)
        with open(p, "rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        self.send_response(206 if m else 200)
        self.send_header("Content-Length", str(len(data)))
        if m:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        self.wfile.write(data)


ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
