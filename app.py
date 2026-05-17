import os
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS
from base64 import b64encode

app = Flask(__name__)
CORS(app, origins=["chrome-extension://*"])

CLIENT_ID = os.environ["QBO_CLIENT_ID"]
CLIENT_SECRET = os.environ["QBO_CLIENT_SECRET"]
TOKEN_ENDPOINT = "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer"


def _auth_header():
    credentials = b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    return {"Authorization": f"Basic {credentials}", "Accept": "application/json"}


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/token/exchange", methods=["POST"])
def exchange_token():
    data = request.json
    code = data.get("code")
    redirect_uri = data.get("redirect_uri")
    code_verifier = data.get("code_verifier")

    if not all([code, redirect_uri, code_verifier]):
        return jsonify({"error": "Missing required fields"}), 400

    resp = requests.post(
        TOKEN_ENDPOINT,
        headers={**_auth_header(), "Content-Type": "application/x-www-form-urlencoded"},
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        },
    )

    if not resp.ok:
        return jsonify({"error": resp.text}), resp.status_code
    return jsonify(resp.json())


@app.route("/token/refresh", methods=["POST"])
def refresh_token():
    data = request.json
    refresh_token = data.get("refresh_token")

    if not refresh_token:
        return jsonify({"error": "Missing refresh_token"}), 400

    resp = requests.post(
        TOKEN_ENDPOINT,
        headers={**_auth_header(), "Content-Type": "application/x-www-form-urlencoded"},
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        },
    )

    if not resp.ok:
        return jsonify({"error": resp.text}), resp.status_code
    return jsonify(resp.json())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
