import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    command = ["ping", "-c", "1", "--", host]
    result = subprocess.run(command, capture_output=True, text=True)
    return result.stdout
