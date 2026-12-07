#!/usr/bin/env python
"""Tiny HTTP helper to fetch files that DRAKVUF's file extractor wrote for a run."""

import os

from flask import Flask, abort, request, send_file

OUTPUT_ROOT = os.environ.get("DRAKVUF_OUTPUT", "/var/lib/drakvuf/output")

app = Flask(__name__)


@app.route("/runs/<run_id>/files")
def get_file(run_id):
    if not run_id.isalnum():
        abort(400)
    name = request.args.get("name", "")
    path = os.path.join(OUTPUT_ROOT, run_id, "extracted", name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8008)
