import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def find_user():
    name = request.args.get("name", "")
    query = "SELECT id, email FROM users WHERE name = ?"
    rows = sqlite3.connect("shop.db").execute(query, (name,))
    return {"users": rows.fetchall()}
