"""Small HTTP server to browse and convert DRAKVUF analysis reports."""
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

REPORT_DIR = os.environ.get("REPORT_DIR", "/var/lib/drakvuf/reports")


class ReportHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/report":
            name = query.get("name", [""])[0]
            path = os.path.join(REPORT_DIR, name)
            with open(path, "rb") as f:
                body = f.read()
            self._send(200, body)
        elif url.path == "/convert":
            name = query.get("name", [""])[0]
            fmt = query.get("format", ["html"])[0]
            out = subprocess.check_output(
                "pandoc %s/%s -t %s" % (REPORT_DIR, name, fmt), shell=True
            )
            self._send(200, out)
        elif url.path == "/health":
            self._send(200, b"ok")
        else:
            self._send(404, b"not found")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8088), ReportHandler).serve_forever()
