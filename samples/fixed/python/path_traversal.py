from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
INVOICES = Path("/srv/shop/invoices").resolve()


@app.route("/invoice")
def show_invoice():
    path = (INVOICES / request.args.get("file", "")).resolve()
    if not path.is_relative_to(INVOICES):
        abort(404)
    return path.read_text()
