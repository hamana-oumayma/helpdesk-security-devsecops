"""Secure HelpDesk training app. The unsafe historical baseline lives in labs/ only."""
import functools
import hmac
import json
import logging
import os
import secrets
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import click
from flask import (
    Flask, abort, flash, g, jsonify, redirect, render_template,
    request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import close_db, get_db, init_db

SECURITY_EVENTS = {"forbidden_ticket", "suspicious_search", "login_failed"}


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        DATABASE_PATH=os.environ.get("DATABASE_PATH", str(Path(app.instance_path) / "helpdesk.sqlite3")),
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        MAX_CONTENT_LENGTH=32 * 1024,
        PERMANENT_SESSION_LIFETIME=1800,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY absent: executer 'python scripts/init_env.py' et charger .env")
    Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    app.extensions["security_counters"] = Counter()
    app.extensions["http_counters"] = Counter()

    logger = logging.getLogger("helpdesk.security")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    def security_event(event):
        """Record event type, request id and actor id; never log payloads or tokens."""
        assert event in SECURITY_EVENTS
        app.extensions["security_counters"][event] += 1
        logger.warning(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": "warning", "kind": "security_event",
            "event": event, "request_id": g.request_id,
            "actor_id": session.get("user_id"),
            "route": request.endpoint,
        }))

    def ensure_csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return session["csrf"]

    def verify_csrf():
        expected = session.get("csrf", "")
        supplied = request.form.get("csrf_token", "")
        if not (expected and supplied and hmac.compare_digest(expected, supplied)):
            abort(400, description="Invalid CSRF token")

    def login_required(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    @app.before_request
    def prepare_request():
        g.request_id = secrets.token_hex(8)
        g.user = None
        if session.get("user_id"):
            g.user = get_db().execute(
                "SELECT id, email, role FROM users WHERE id = ?", (session["user_id"],)
            ).fetchone()
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            verify_csrf()

    @app.after_request
    def security_headers(response):
        response.headers["X-Request-ID"] = g.get("request_id", "-")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        key = (request.endpoint or "unknown", str(response.status_code))
        app.extensions["http_counters"][key] += 1
        logger.info(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(), "level": "info",
            "kind": "http_request", "request_id": g.get("request_id", "-"),
            "route": request.endpoint, "method": request.method,
            "status": response.status_code,
        }))
        return response

    @app.context_processor
    def template_context():
        return {"csrf_token": ensure_csrf, "current_user": g.get("user")}

    @app.get("/")
    def home():
        return render_template("home.html")

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.get("/metrics")
    def metrics():
        """Aggregate metrics only: no user identifiers or sensitive values."""
        lines = ["# TYPE helpdesk_security_events_total counter"]
        for event in sorted(SECURITY_EVENTS):
            value = app.extensions["security_counters"].get(event, 0)
            lines.append(f'helpdesk_security_events_total{{event="{event}"}} {value}')
        lines.append("# TYPE helpdesk_http_requests_total counter")
        for (route, status), count in app.extensions["http_counters"].items():
            lines.append(f'helpdesk_http_requests_total{{route="{route}",status="{status}"}} {count}')
        return "\n".join(lines) + "\n", 200, {"Content-Type": "text/plain; version=0.0.4"}

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not (3 <= len(email) <= 120 and "@" in email and len(password) >= 12):
                flash("Email invalide ou mot de passe trop court (12 caractères minimum).", "error")
            else:
                db = get_db()
                try:
                    db.execute("INSERT INTO users(email, password_hash, role) VALUES (?, ?, 'user')",
                               (email, generate_password_hash(password)))
                    db.commit()
                    flash("Compte créé. Connectez-vous.", "success")
                    return redirect(url_for("login"))
                except __import__("sqlite3").IntegrityError:
                    flash("Compte impossible à créer avec cet email.", "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            row = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                session.clear()
                session["user_id"] = row["id"]
                session.permanent = True
                return redirect(url_for("tickets"))
            security_event("login_failed")
            flash("Identifiants incorrects.", "error")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("home"))

    @app.get("/tickets")
    @login_required
    def tickets():
        if g.user["role"] == "admin":
            rows = get_db().execute(
                "SELECT t.*, u.email AS owner FROM tickets t JOIN users u ON u.id=t.owner_id ORDER BY t.id DESC"
            ).fetchall()
        else:
            rows = get_db().execute(
                "SELECT t.*, u.email AS owner FROM tickets t JOIN users u ON u.id=t.owner_id WHERE t.owner_id=? ORDER BY t.id DESC",
                (g.user["id"],)
            ).fetchall()
        return render_template("tickets.html", tickets=rows)

    @app.route("/tickets/new", methods=["GET", "POST"])
    @login_required
    def new_ticket():
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            if not (3 <= len(title) <= 120 and 5 <= len(description) <= 2000):
                flash("Titre ou description invalide.", "error")
            else:
                db = get_db()
                db.execute("INSERT INTO tickets(title,description,owner_id) VALUES (?,?,?)",
                           (title, description, g.user["id"]))
                db.commit()
                return redirect(url_for("tickets"))
        return render_template("new_ticket.html")

    @app.get("/tickets/<int:ticket_id>")
    @login_required
    def ticket_detail(ticket_id):
        ticket = get_db().execute(
            "SELECT t.*, u.email AS owner FROM tickets t JOIN users u ON u.id=t.owner_id WHERE t.id = ?",
            (ticket_id,)
        ).fetchone()
        if ticket is None:
            abort(404)
        if g.user["role"] != "admin" and ticket["owner_id"] != g.user["id"]:
            security_event("forbidden_ticket")
            abort(403)
        return render_template("ticket_detail.html", ticket=ticket)

    @app.post("/tickets/<int:ticket_id>/status")
    @login_required
    def update_status(ticket_id):
        if g.user["role"] != "admin":
            security_event("forbidden_ticket")
            abort(403)
        status = request.form.get("status", "")
        if status not in {"open", "in_progress", "closed"}:
            abort(400)
        db = get_db()
        cursor = db.execute("UPDATE tickets SET status=? WHERE id=?", (status, ticket_id))
        db.commit()
        if cursor.rowcount == 0:
            abort(404)
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.get("/search")
    @login_required
    def search():
        q = request.args.get("q", "")[:100]
        # Safe SQL: bound parameters, with SQL wildcards escaped.
        if any(token in q.lower() for token in ("' or ", "union select", "--", "1=1")):
            security_event("suspicious_search")
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        db = get_db()
        if g.user["role"] == "admin":
            rows = db.execute(
                "SELECT * FROM tickets WHERE title LIKE ? ESCAPE '\\' ORDER BY id DESC", (pattern,)
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM tickets WHERE owner_id=? AND title LIKE ? ESCAPE '\\' ORDER BY id DESC",
                (g.user["id"], pattern)
            ).fetchall()
        return render_template("search.html", tickets=rows, query=q)

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def error_page(error):
        return render_template("error.html", status=error.code, message=error.name), error.code

    @app.cli.command("create-user")
    @click.argument("email")
    @click.option("--role", type=click.Choice(["admin", "user"]), default="user")
    @click.password_option(confirmation_prompt=True)
    def create_user(email, role, password):
        """Create demo account interactively. NEVER paste passwords in the command line."""
        if len(password) < 12:
            raise click.ClickException("Minimum 12 caractères")
        try:
            db = get_db()
            db.execute("INSERT INTO users(email,password_hash,role) VALUES (?,?,?)",
                       (email.strip().lower(), generate_password_hash(password), role))
            db.commit()
        except __import__("sqlite3").IntegrityError as error:
            raise click.ClickException("Email déjà existant") from error
        click.echo("Compte créé avec succès.")

    with app.app_context():
        init_db()
    return app
