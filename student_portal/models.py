import hashlib
import hmac
from datetime import datetime

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Engine, event, inspect, select, text, update

db = SQLAlchemy()


def username_digest(username, secret_key):
    normalized = username.strip().lower().encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


class CourseDetails(db.Model):
    __tablename__ = "coursedetails"

    programme_name = db.Column(db.String(120), primary_key=True)
    student_ID = db.Column(db.Integer, db.ForeignKey("students.student_ID"))


class Student(db.Model):
    __tablename__ = "students"

    student_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_ID = db.Column(db.Integer, db.ForeignKey("users.user_ID"))
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), unique=True)
    course = db.Column(db.String(255))
    phone = db.Column(db.String(32))
    address = db.Column(db.String(500))
    notes = db.Column(db.Text, nullable=False, default="")
    programme_name = db.Column(
        db.String(120), db.ForeignKey("coursedetails.programme_name")
    )
    user = db.relationship(
        "User",
        foreign_keys="User.student_ID",
        back_populates="student",
        uselist=False,
    )


class StudentNote(db.Model):
    __tablename__ = "student_notes"

    note_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_ID = db.Column(
        db.Integer, db.ForeignKey("students.student_ID"), nullable=False
    )
    note_text = db.Column(db.Text, nullable=False)
    created_at = db.Column(
        db.DateTime, nullable=False, server_default=db.func.current_timestamp()
    )


class User(db.Model):
    __tablename__ = "users"

    user_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_ID = db.Column(
        db.Integer,
        db.ForeignKey("students.student_ID"),
        nullable=False,
        unique=True,
    )
    username_hash = db.Column(db.String(64), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="student")
    created_at = db.Column(
        db.DateTime, nullable=False, server_default=db.func.current_timestamp()
    )
    student = db.relationship(
        "Student",
        foreign_keys=[student_ID],
        back_populates="user",
        uselist=False,
    )


class Visa(db.Model):
    __tablename__ = "visa"

    visa_ID = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_ID = db.Column(
        db.Integer, db.ForeignKey("students.student_ID"), nullable=False
    )
    visa_type = db.Column(db.String(120))
    visa_status = db.Column(db.String(64))
    visa_expiry = db.Column(db.String(32))
    part_time_employed = db.Column(db.Integer)
    weekly_hours = db.Column(db.Integer)
    notes = db.Column(db.Text)


@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(connection, _record):
    if connection.__class__.__module__.startswith("sqlite3"):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _legacy_datetime(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def initialize_database(app):
    with app.app_context():
        engine = db.engine
        tables = set(inspect(engine).get_table_names())
        legacy_exists = "users_legacy" in tables

        if "users" in tables:
            user_columns = {
                column["name"] for column in inspect(engine).get_columns("users")
            }
            if "user_ID" not in user_columns:
                if legacy_exists:
                    raise RuntimeError("Both legacy and current user tables exist.")
                with engine.begin() as connection:
                    connection.exec_driver_sql(
                        "ALTER TABLE users RENAME TO users_legacy"
                    )
                legacy_exists = True

        db.create_all()

        student_columns = {
            column["name"] for column in inspect(engine).get_columns("students")
        }
        if "user_ID" not in student_columns:
            with engine.begin() as connection:
                connection.exec_driver_sql(
                    'ALTER TABLE students ADD COLUMN "user_ID" '
                    'INTEGER REFERENCES users ("user_ID")'
                )
        db.session.execute(
            update(Student)
            .where(Student.user_ID.is_(None))
            .values(
                user_ID=select(User.user_ID)
                .where(User.student_ID == Student.student_ID)
                .scalar_subquery()
            )
        )
        db.session.commit()

        if legacy_exists:
            with engine.connect() as connection:
                legacy_users = connection.execute(
                    text("SELECT * FROM users_legacy ORDER BY id")
                ).mappings().all()

            existing_hashes = set(
                db.session.scalars(db.select(User.username_hash)).all()
            )
            for row in legacy_users:
                username_hash = row.get("username_hash")
                if not username_hash or username_hash in existing_hashes:
                    continue
                student = Student(
                    student_ID=row["id"],
                    full_name=row.get("full_name") or "Student",
                    email=row.get("email") or None,
                    phone=row.get("phone") or None,
                    notes=row.get("admin_notes") or row.get("notes") or "",
                )
                user = User(
                    user_ID=row["id"],
                    student=student,
                    username_hash=username_hash,
                    password_hash=row["password_hash"],
                    role=row.get("role") or "student",
                )
                created_at = _legacy_datetime(row.get("created_at"))
                if created_at is not None:
                    user.created_at = created_at
                db.session.add(user)
                db.session.flush()
                student.user_ID = user.user_ID
                existing_hashes.add(username_hash)

            db.session.commit()
            with engine.begin() as connection:
                connection.exec_driver_sql("DROP TABLE users_legacy")
