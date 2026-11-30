import pytest

from app import create_app, hash_password
from student_portal.models import Student, StudentNote, User, db, username_digest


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
def sample_student(app):
    with app.app_context():
        student = Student(
            student_ID=12345,
            full_name="Alp Test",
            email="alp@email.com",
        )
        user = User(
            student=student,
            username_hash=username_digest("alp-test", app.config["SECRET_KEY"]),
            password_hash=hash_password("password123"),
            role="student",
        )
        db.session.add(user)
        db.session.flush()
        student.user_ID = user.user_ID
        db.session.commit()
        db.session.refresh(student)
        yield student


def test_client_fixture(client):
    assert client is not None


def test_sample_student(sample_student):
    assert sample_student.student_ID == 12345
    assert sample_student.full_name == "Alp Test"
    assert sample_student.email == "alp@email.com"


def test_update_personal_info(app, client, sample_student):
    with client.session_transaction() as session:
        session["user_id"] = sample_student.user.user_ID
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
        updated_student = db.session.get(Student, 12345)
        assert updated_student.full_name == "Alp Updated"
        assert updated_student.email == "alp.updated@email.com"
        assert updated_student.phone == "1234567890"


def test_student_can_add_notes_and_dashboard_shows_latest(
    app, client, sample_student
):
    with client.session_transaction() as session:
        session["user_id"] = sample_student.user.user_ID
        session["csrf_token"] = "test-csrf-token"

    for note in ("First note", "Most recent note"):
        response = client.post(
            "/student-notes",
            data={"csrf_token": "test-csrf-token", "note_text": note},
            follow_redirects=True,
        )
        assert response.status_code == 200

    assert b"Most recent note" in response.data
    assert b"First note" not in response.data

    with app.app_context():
        notes = db.session.scalars(
            db.select(StudentNote).where(StudentNote.student_ID == 12345)
        ).all()
        assert [note.note_text for note in notes] == [
            "First note",
            "Most recent note",
        ]
        assert all(note.created_at is not None for note in notes)


def test_student_note_cannot_be_empty(client, sample_student):
    with client.session_transaction() as session:
        session["user_id"] = sample_student.user.user_ID
        session["csrf_token"] = "test-csrf-token"

    response = client.post(
        "/student-notes",
        data={"csrf_token": "test-csrf-token", "note_text": "  "},
        follow_redirects=True,
    )

    assert b"A note cannot be empty." in response.data
