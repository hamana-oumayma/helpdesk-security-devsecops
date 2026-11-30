import pytest
from werkzeug.security import generate_password_hash
from app import create_app
from app.db import get_db

@pytest.fixture
def app(tmp_path):
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "unit-test-only-generated-outside-production",
        "DATABASE_PATH": str(tmp_path / "test.db"),
    })
    with application.app_context():
        db = get_db()
        for email, role in [("alice@example.invalid", "user"),
                            ("bob@example.invalid", "user"),
                            ("admin@example.invalid", "admin")]:
            db.execute("INSERT INTO users(email,password_hash,role) VALUES (?,?,?)",
                       (email, generate_password_hash("NotARealPassword123!"), role))
        db.execute("INSERT INTO tickets(id,title,description,owner_id) VALUES (1,'Alice ticket','private alice',1)")
        db.execute("INSERT INTO tickets(id,title,description,owner_id) VALUES (2,'Bob ticket','private bob',2)")
        db.commit()
    return application

@pytest.fixture
def client(app):
    return app.test_client()
