from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
INVOICES = Path("/srv/shop/invoices")


@app.route("/invoice")
def show_invoice():
    path = INVOICES / request.args.get("file", "")
    return path.read_text()  # VULNERABLE
