"""Intentionally vulnerable synthetic application for REK evaluation.

Run only on loopback. Every account, secret-shaped value and record is fictional.
The /secure/* routes are true-negative controls for the /vuln/* routes.
"""
from __future__ import annotations

import argparse
import json
import uuid
from html import escape

from flask import Flask, jsonify, redirect, request
from werkzeug.serving import make_server

USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@synthetic.rek", "tenant": "acme"},
    2: {"id": 2, "username": "bob", "email": "bob@synthetic.rek", "tenant": "globex"},
}
SESSIONS = {}


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(SECRET_KEY="synthetic-lab-only")

    @app.get("/")
    def home():
        return """<!doctype html><title>REK Synthetic Lab</title>
        <h1>REK Synthetic Lab</h1>
        <form action='/vuln/search'><input name='q'><button>Search</button></form>
        <a href='/vuln/redirect?next=/'>Redirect</a>
        <a href='/vuln/cors'>CORS</a>
        <a href='/vuln/users/1'>User one</a>
        <a href='/vuln/users/2'>User two</a>
        <a href='/secure/search?q=test'>Secure search</a>
        <a href='/login'>Login</a>
        <a href='/static/app.js'>JavaScript</a>
        <a href='/api/schema'>Schema</a>"""

    def search(vulnerable: bool):
        query = request.args.get("q", "")
        if vulnerable and query == "'":
            return "<pre>sqlite3.OperationalError: near \"'\": syntax error</pre>", 500
        rendered = query if vulnerable else escape(query)
        return f"<!doctype html><title>Search</title><p id='result'>{rendered}</p>"

    @app.get("/vuln/search")
    def vuln_search():
        return search(True)

    @app.get("/secure/search")
    def secure_search():
        return search(False)

    def redirect_route(vulnerable: bool):
        destination = request.args.get("next", "/")
        if not vulnerable and not destination.startswith("/"):
            destination = "/"
        return redirect(destination)

    @app.get("/vuln/redirect")
    def vuln_redirect():
        return redirect_route(True)

    @app.get("/secure/redirect")
    def secure_redirect():
        return redirect_route(False)

    def cors(vulnerable: bool):
        response = jsonify({"data": "synthetic"})
        origin = request.headers.get("Origin")
        if vulnerable and origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
        elif not vulnerable and origin == "https://trusted.example":
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
        return response

    @app.get("/vuln/cors")
    def vuln_cors():
        return cors(True)

    @app.get("/secure/cors")
    def secure_cors():
        return cors(False)

    def user(vulnerable: bool, user_id: int):
        identity = request.headers.get("X-User-Id", type=int)
        if identity is None:
            return jsonify({"error": "authentication required"}), 401
        record = USERS.get(user_id)
        if record is None:
            return jsonify({"error": "not found"}), 404
        if not vulnerable and identity != user_id:
            return jsonify({"error": "forbidden"}), 403
        return jsonify(record)

    @app.get("/vuln/users/<int:user_id>")
    def vuln_user(user_id: int):
        return user(True, user_id)

    @app.get("/secure/users/<int:user_id>")
    def secure_user(user_id: int):
        return user(False, user_id)

    @app.get("/static/app.js")
    def javascript():
        return (
            "const SYNTHETIC_KEY = 'sk_live_synthetic_not_real';\n"
            "const userEndpoint = '/vuln/users/2';\n"
            "fetch(userEndpoint);",
            200,
            {"Content-Type": "application/javascript"},
        )

    @app.get("/secure/app.js")
    def secure_javascript():
        return (
            "const PUBLIC_ANALYTICS_ID = 'public-analytics';\n"
            "const userEndpoint = '/secure/users/2';\n",
            200,
            {"Content-Type": "application/javascript"},
        )

    @app.get("/api/schema")
    def schema():
        return jsonify({
            "openapi": "3.1.0",
            "info": {"title": "REK Synthetic API", "version": "1.0"},
            "paths": {
                "/vuln/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True}]}},
                "/secure/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True}]}},
                "/vuln/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
            },
        })

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return """<!doctype html><title>Login</title><form method='post'>
            <input name='username' id='username'><input name='password' id='password' type='password'>
            <button id='submit'>Login</button></form>"""
        username = request.form.get("username")
        password = request.form.get("password")
        expected = {"alice": "lab-password", "bob": "lab-password"}
        if expected.get(username) != password:
            return "invalid synthetic credentials", 401
        session = uuid.uuid4().hex
        SESSIONS[session] = 1 if username == "alice" else 2
        response = redirect("/account")
        response.set_cookie("rek_session", session, httponly=True, samesite="Lax")
        return response

    @app.get("/account")
    def account():
        session = request.cookies.get("rek_session")
        user_id = SESSIONS.get(session)
        if not user_id:
            return "login required", 401
        return jsonify(USERS[user_id])

    @app.get("/logout")
    def logout():
        session = request.cookies.get("rek_session")
        SESSIONS.pop(session, None)
        response = redirect("/login")
        response.delete_cookie("rek_session")
        return response

    @app.post("/__lab/reset")
    def reset():
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            return jsonify({"error": "loopback only"}), 403
        SESSIONS.clear()
        return jsonify({"reset": True})

    @app.get("/__lab/manifest")
    def manifest():
        return jsonify({
            "warning": "Intentionally vulnerable synthetic loopback application",
            "positive_controls": ["/vuln/search", "/vuln/redirect", "/vuln/cors", "/vuln/users/2", "/static/app.js"],
            "negative_controls": ["/secure/search", "/secure/redirect", "/secure/cors", "/secure/users/2", "/secure/app.js"],
        })

    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=5055, type=int)
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "::1"}:
        parser.error("the vulnerable lab only binds to loopback")
    app = create_app()
    server = make_server(args.host, args.port, app, threaded=True)
    print(json.dumps({"url": f"http://{args.host}:{server.server_port}", "warning": "synthetic loopback only"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
