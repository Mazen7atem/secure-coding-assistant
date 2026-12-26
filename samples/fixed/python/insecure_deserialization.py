import base64
import json

from flask import Flask, request

app = Flask(__name__)


@app.route("/cart")
def show_cart():
    cookie = request.cookies.get("cart", "")
    cart = json.loads(base64.b64decode(cookie))
    return {"items": len(cart)}
