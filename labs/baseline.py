"""INTENTIONALLY INSECURE educational baseline. LOCAL TESTING ONLY.

Never deploy this program on Kubernetes, the internet, or a shared machine.
Do not scan any external target.
"""
import os
import secrets
import sqlite3
from pathlib import Path
from flask import Flask, abort, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

HERE = Path(__file__).resolve().parent


def create_lab_app(db_path=None):
    if os.environ.get("LAB_ONLY") != "1":
        raise RuntimeError("Refus: definir LAB_ONLY=1 pour activer le laboratoire isolé")
    app = Flask(__name__)
    app.secret_key = secrets.token_urlsafe(48)
    app.config.update(
        DATABASE=str(db_path or HERE / "lab.sqlite3"),
        SESSION_COOKIE_HTTPONLY=False,  # LAB-04: intentionally weak session cookie
        SESSION_COOKIE_SAMESITE=None,
        TESTING=False,
    )
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT,password_hash TEXT);
        CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,title TEXT,description TEXT,owner_id INT);
        """)
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            password = os.environ.get("LAB_PASSWORD", "")
            if len(password) < 12:
                raise RuntimeError("Definir LAB_PASSWORD avec un mot de passe fictif >= 12 caracteres")
            for i, email in [(1, "alice@lab.invalid"), (2, "bob@lab.invalid")]:
                db.execute("INSERT INTO users VALUES(?,?,?)", (i, email, generate_password_hash(password)))
            db.execute("INSERT INTO tickets VALUES(1,'Alice secret','Alice private lab',1)")
            db.execute("INSERT INTO tickets VALUES(2,'Bob secret','Bob private lab',2)")
        db.commit()

    def dbconn():
        db = sqlite3.connect(app.config["DATABASE"])
        db.row_factory = sqlite3.Row
        return db

    @app.route("/")
    def index():
        return '<h1>UNSAFE LAB - localhost only</h1><a href="/login">Login</a>'

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            with dbconn() as db:
                row = db.execute("SELECT * FROM users WHERE email=?", (request.form.get("email"),)).fetchone()
            if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
                session["uid"] = row["id"]
                return redirect("/tickets/1")
        return '<form method="post"><label for="email">Email</label><input id="email" name="email" type="email"><label for="password">Password</label><input id="password" name="password" type="password"><button>Login</button></form>'

    @app.get("/tickets/<int:ticket_id>")
    def ticket(ticket_id):
        if not session.get("uid"):
            return redirect("/login")
        with dbconn() as db:
            row = db.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        if row is None:
            abort(404)
        # LAB-01: NO ownership check => IDOR.
        # LAB-02: `safe` renders user input as untrusted HTML => stored XSS.
        return render_template_string("<h1>{{ t.title|safe }}</h1><p>{{ t.description|safe }}</p>", t=row)

    @app.route("/new", methods=["GET", "POST"])
    def new():
        if not session.get("uid"):
            return redirect("/login")
        if request.method == "POST":
            with dbconn() as db:
                db.execute("INSERT INTO tickets(title,description,owner_id) VALUES(?,?,?)",
                           (request.form.get("title"), request.form.get("description"), session["uid"]))
                db.commit()
            return redirect("/tickets/3")
        return '<form method="post"><input name="title"><textarea name="description"></textarea><button>Save</button></form>'

    @app.get("/search")
    def search():
        if not session.get("uid"):
            return redirect("/login")
        q = request.args.get("q", "")
        # LAB-03: intentionally interpolates user input into SQL; SQL injection.
        query = f"SELECT id,title FROM tickets WHERE owner_id = {session['uid']} AND title LIKE '%{q}%'"
        with dbconn() as db:
            try:
                rows = db.execute(query).fetchall()
            except sqlite3.OperationalError:
                return "Invalid query", 400
        # LAB-02b: reflected XSS, intentionally unsafe and local only.
        return render_template_string("<h2>Result for {{ q|safe }}</h2><ul>{% for t in rows %}<li>{{ t.title|safe }}</li>{% endfor %}</ul>", q=q, rows=rows)

    return app


if __name__ == "__main__":
    app = create_lab_app()
    app.run(host="127.0.0.1", port=8089, debug=False)
