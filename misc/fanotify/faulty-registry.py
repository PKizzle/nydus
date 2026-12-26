"""An OCI registry serving `GET`/`HEAD /v2/<repo>/blobs/sha256:<id>` from a directory. While
`<dir>/faults-on` exists, a request that touches bytes [first, end) of a blob fails in the way
its repository is named after:

    500, 503, 429   that status, without data
    cut             half of the body, then the connection closes
    short           a complete response that holds only half of the requested range
    stall           half of the body, then nothing until the client gives up

Usage: faulty-registry.py <dir> <first> <end>. The first line printed is the port; every
injected fault is printed as `fault <repo>`.
"""

import http.server
import os
import re
import sys

ROOT, FIRST, END = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])


class Registry(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        repo, blob = re.fullmatch(r"/v2/(\w+)/blobs/sha256:(\w+)", self.path).groups()
        with open(os.path.join(ROOT, blob), "rb") as f:
            size = os.fstat(f.fileno()).st_size
            asked = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range", "bytes=0-"))
            start = int(asked[1])
            stop = min(int(asked[2] or size - 1), size - 1) + 1
            f.seek(start)
            body = f.read(stop - start)
        faulty = start < END and stop > FIRST and os.path.exists(os.path.join(ROOT, "faults-on"))
        if faulty:
            print("fault", repo, flush=True)
        if faulty and repo.isdigit():
            self.send_response(int(repo))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        sent = body[: len(body) // 2] if faulty else body
        if faulty and repo == "short":
            body = sent
        self.send_response(206)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Range", f"bytes {start}-{start + len(body) - 1}/{size}")
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(sent)
        if len(sent) < len(body):
            self.close_connection = True
            if repo == "stall":
                self.connection.recv(1)  # returns once the client closes the connection

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
print(server.server_port, flush=True)
server.serve_forever()
