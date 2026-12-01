import pytest
from sqlalchemy import inspect

from app import create_app, hash_password
from technician_portal.models import (
    Technician,
    TechnicianNote,
    User,
    db,
    username_digest,
)


@pytest.fixture
def app():
    test_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        }
    )
    with test_app.app_context():
        db.create_all()
    yield test_app
    with test_app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def sample_technician(app):
    with app.app_context():
        technician = Technician(
            technician_ID=12345,
            full_name="Alp Test",
            email="alp@email.com",
        )
        user = User(
            technician=technician,
            username_hash=username_digest("alp-test", app.config["SECRET_KEY"]),
            password_hash=hash_password("password123"),
            role="technician",
        )
        db.session.add(user)
        db.session.flush()
        technician.user_ID = user.user_ID
        db.session.commit()
        db.session.refresh(technician)
        yield technician


def test_client_fixture(client):
    assert client is not None


def test_sample_technician(sample_technician):
    assert sample_technician.technician_ID == 12345
    assert sample_technician.full_name == "Alp Test"
    assert sample_technician.email == "alp@email.com"


def test_database_schema_uses_technician_names_and_excludes_visa(app):
    with app.app_context():
        inspector = inspect(db.engine)
        tables = set(inspector.get_table_names())
        columns = {
            table: {column["name"] for column in inspector.get_columns(table)}
            for table in ("coursedetails", "technicians", "technician_notes", "users")
        }

    assert "technicians" in tables
    assert "technician_notes" in tables
    assert "students" not in tables
    assert "student_notes" not in tables
    assert "visa" not in tables
    assert all("technician_ID" in table_columns for table_columns in columns.values())
    assert all(
        not any("student" in column.lower() for column in table_columns)
        for table_columns in columns.values()
    )


def test_update_personal_info(app, client, sample_technician):
    with client.session_transaction() as session:
        session["user_id"] = sample_technician.user.user_ID
        session["csrf_token"] = "test-csrf-token"

    response = client.post(
        "/update-personal",
        data={
            "csrf_token": "test-csrf-token",
            "full_name": "Alp Updated",
            "email": "alp.updated@email.com",
            "phone": "1234567890",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    with app.app_context():
        updated_technician = db.session.get(Technician, 12345)
        assert updated_technician.full_name == "Alp Updated"
        assert updated_technician.email == "alp.updated@email.com"
        assert updated_technician.phone == "1234567890"


def test_technician_can_add_notes(
    app, client, sample_technician
):
    with client.session_transaction() as session:
        session["user_id"] = sample_technician.user.user_ID
        session["csrf_token"] = "test-csrf-token"

    for note in ("First note", "Most recent note"):
        response = client.post(
            "/technician-notes",
            data={"csrf_token": "test-csrf-token", "note_text": note},
            follow_redirects=True,
        )
        assert response.status_code == 200

    with app.app_context():
        notes = db.session.scalars(
            db.select(TechnicianNote).where(
                TechnicianNote.technician_ID == 12345
            )
        ).all()
        assert [note.note_text for note in notes] == [
            "First note",
            "Most recent note",
        ]
        assert all(note.created_at is not None for note in notes)


def test_technician_note_cannot_be_empty(client, sample_technician):
    with client.session_transaction() as session:
        session["user_id"] = sample_technician.user.user_ID
        session["csrf_token"] = "test-csrf-token"

    response = client.post(
        "/technician-notes",
        data={"csrf_token": "test-csrf-token", "note_text": "  "},
        follow_redirects=True,
    )

    assert b"A note cannot be empty." in response.data
