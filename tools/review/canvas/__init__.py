# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2026 Meta Platforms, Inc. and affiliates.

"""Serve the read-only workflow canvas and inspector."""

from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import sys
from threading import Condition, Thread
import time
from urllib.parse import parse_qs, unquote, urlsplit

# A state request waits this many seconds for a new snapshot.
STATE_WAIT = 25


def _body(content):
    """Return a response body as its content tag, its bytes, and its gzip form."""
    compressed = gzip.compress(content)
    tag = hashlib.blake2b(content, digest_size=8).hexdigest()
    return tag, content, compressed if len(compressed) < len(content) else None


@contextmanager
def serve_canvas():
    """Yield publish(snapshot, details) for a workflow's JSON-serializable state."""
    page = _body(Path(__file__).with_name("index.html").read_bytes())
    prefix = f"/{secrets.token_urlsafe(24)}/"
    changed = Condition()
    published = (0, time.monotonic(), {}, {})  # Version, publication time, snapshot, step details.
    closed = False

    def publish(data, details=None):
        nonlocal published
        outputs = details or {}
        snapshot = json.loads(json.dumps(data))
        previous = published[3]
        bodies = {}
        for step in snapshot["steps"]:
            content = json.dumps(outputs.get(step["id"], {})).encode("utf-8")
            body = previous.get(step["id"])
            # Compress the details of a step only when they change.
            if body is None or body[1] != content:
                body = _body(content)
            bodies[step["id"]] = body
            # The page fetches the details of a step again when this tag changes.
            step["detail"] = body[0]
        with changed:
            published = (published[0] + 1, time.monotonic(), snapshot, bodies)
            changed.notify_all()

    class Handler(BaseHTTPRequestHandler):
        # Keep a connection open between requests, and send a response without delay.
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        wbufsize = -1
        timeout = 60

        def do_GET(self):
            try:
                url = urlsplit(self.path)
            except ValueError:
                self.send_error(400)
                return
            if not url.path.startswith(prefix):
                self.send_error(404)
                return
            path = url.path.removeprefix(prefix)
            if not path:
                self.reply(page, "text/html; charset=utf-8")
            elif path == "state":
                after = parse_qs(url.query).get("after", [""])[0]
                with changed:
                    # Hold the request until the snapshot differs from the one the page has.
                    changed.wait_for(lambda: closed or str(published[0]) != after, STATE_WAIT)
                    version, observed, snapshot, _ = published
                # A browser on another device cannot rely on this machine's clock.
                state = {**snapshot, "version": version, "age": time.monotonic() - observed}
                self.reply(_body(json.dumps(state).encode("utf-8")), "application/json")
            elif path.startswith("steps/"):
                body = published[3].get(unquote(path.removeprefix("steps/")))
                if body is None:
                    self.send_error(404)
                else:
                    self.reply(body, "application/json")
            else:
                self.send_error(404)

        def reply(self, body, kind):
            _, content, compressed = body
            self.send_response(200)
            if compressed and "gzip" in self.headers.get("Accept-Encoding", ""):
                content = compressed
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer(("0.0.0.0", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            try:
                # UDP connect selects a source address without sending a packet.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.connect(("192.0.2.1", 9))
                    address = probe.getsockname()[0]
            except OSError:
                address = socket.gethostname()
            print(f"LAN access: http://{address}:{server.server_port}{prefix}", file=sys.stderr)
            yield publish
        finally:
            with changed:
                # Release the requests that wait for a snapshot.
                closed = True
                changed.notify_all()
            server.shutdown()
            thread.join()
