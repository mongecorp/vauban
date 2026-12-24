"""Serves a directory as a static upstream, answering each path named in LIMITED_ONCE 429, with a
wait of one second, the first time it is asked, as an upstream limiting requests does."""

import http.server
import os
import sys
import threading

LIMITED_ONCE = set(filter(None, os.environ.get("LIMITED_ONCE", "").split(",")))
limited = set()
lock = threading.Lock()


class Limiting(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        with lock:
            is_limited = self.path in LIMITED_ONCE and self.path not in limited
            limited.add(self.path)
        if is_limited:
            sys.stderr.write(f"limited {self.path} once\n")
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        super().do_GET()

    def log_message(self, *args):
        pass


port, directory = int(sys.argv[1]), sys.argv[2]
handler = lambda *args: Limiting(*args, directory=directory)
http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()
