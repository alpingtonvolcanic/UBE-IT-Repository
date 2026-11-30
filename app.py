import os
import re
import secrets
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

from student_portal.config import Config
from student_portal.models import (
    Student,
    StudentNote,
    User,
    db,
    initialize_database,
    username_digest,
)

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
STUDENT_NOTE_MAX_LENGTH = 2000


def hash_password(password):
    return generate_password_hash(password)


def create_app(test_config=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
        if "DATABASE_PATH" in test_config and "SQLALCHEMY_DATABASE_URI" not in test_config:
            database_path = Path(test_config["DATABASE_PATH"]).resolve()
            app.config["SQLALCHEMY_DATABASE_URI"] = (
                f"sqlite:///{database_path.as_posix()}"
            )
    database_url = make_url(app.config["SQLALCHEMY_DATABASE_URI"])
    if database_url.get_backend_name() == "sqlite" and database_url.database not in {
        None,
        ":memory:",
    }:
        Path(database_url.database).parent.mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    initialize_database(app)
    admin_password_hash = (
        generate_password_hash(app.config["ADMIN_PASSWORD"])
        if app.config["ADMIN_PASSWORD"]
        else None
    )

    @app.context_processor
    def security_context():
        token = session.get("csrf_token")
        if token is None:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return {"csrf_token": token}

    @app.before_request
    def protect_state_changes():
        if request.method in {"GET", "HEAD", "OPTIONS", "TRACE"}:
            return
        expected = session.get("csrf_token")
        submitted = request.form.get("csrf_token") or request.headers.get(
            "X-CSRF-Token"
        )
        if not expected or not submitted or not secrets.compare_digest(
            expected, submitted
        ):
            abort(400, description="Invalid or missing CSRF token.")

    @app.before_request
    def load_logged_in_user():
        user_id = session.get("user_id")
        g.user = None
        if user_id is not None:
            g.user = db.session.get(User, user_id)
            if g.user is None:
                session.clear()

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'"
        )
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/", methods=("GET",))
    def index():
        if session.get("admin_logged_in"):
            return redirect(url_for("admin_dashboard"))
        if g.user is not None:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = db.session.scalar(
                select(User).where(
                    User.username_hash
                    == username_digest(username, app.config["SECRET_KEY"])
                )
            )
            if user is None or not check_password_hash(user.password_hash, password):
                flash("Invalid username or password.", "error")
            else:
                session.clear()
                session["user_id"] = user.user_ID
                return redirect(url_for("dashboard"))
        return render_template("auth/login.html")

    @app.route("/signup", methods=("GET", "POST"))
    def signup():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirmation", "")
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip()
            phone = request.form.get("phone", "").strip()

            error = None
            if not USERNAME_PATTERN.fullmatch(username):
                error = "Username must be 3-32 characters using letters, numbers, '.', '_' or '-'."
            elif not 12 <= len(password) <= 128:
                error = "Password must be between 12 and 128 characters."
            elif password != confirmation:
                error = "Passwords must match."
            elif not full_name or len(full_name) > 120:
                error = "Enter a name of 1-120 characters."
            elif len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
                error = "Enter a valid email address."
            elif len(phone) > 32:
                error = "Phone number must be 32 characters or fewer."

            if error:
                flash(error, "error")
            else:
                student = Student(full_name=full_name, email=email, phone=phone)
                user = User(
                    student=student,
                    username_hash=username_digest(username, app.config["SECRET_KEY"]),
                    password_hash=hash_password(password),
                )
                db.session.add(user)
                try:
                    db.session.flush()
                    student.user_ID = user.user_ID
                    db.session.commit()
                except IntegrityError:
                    db.session.rollback()
                    flash("That username or email is already registered.", "error")
                else:
                    flash("Account created. You can now sign in.", "success")
                    return redirect(url_for("login"))
        return render_template("auth/signup.html")

    @app.route("/dashboard", methods=("GET",))
    def dashboard():
        if g.user is None:
            flash("Please sign in to view your details.", "error")
            return redirect(url_for("login"))
        latest_note = db.session.scalar(
            select(StudentNote)
            .where(StudentNote.student_ID == g.user.student_ID)
            .order_by(
                StudentNote.created_at.desc(), StudentNote.note_ID.desc()
            )
            .limit(1)
        )
        return render_template(
            "portal/dashboard.html",
            student=g.user.student,
            latest_note=latest_note,
        )

    @app.route("/student-notes", methods=("POST",))
    def add_student_note():
        if g.user is None:
            flash("Please sign in to add a note.", "error")
            return redirect(url_for("login"))

        note_text = request.form.get("note_text", "").strip()
        if not note_text:
            flash("A note cannot be empty.", "error")
        elif len(note_text) > STUDENT_NOTE_MAX_LENGTH:
            flash(
                f"Notes must be {STUDENT_NOTE_MAX_LENGTH} characters or fewer.",
                "error",
            )
        else:
            db.session.add(
                StudentNote(student_ID=g.user.student_ID, note_text=note_text)
            )
            db.session.commit()
            flash("Note added.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/update-personal", methods=("POST",))
    def update_personal():
        if g.user is None:
            return redirect(url_for("login"))

        student = g.user.student
        if student is None:
            flash("Student record not found.", "error")
            return redirect(url_for("dashboard"))
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        if not full_name or len(full_name) > 120:
            flash("Enter a name of 1-120 characters.", "error")
        elif len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            flash("Enter a valid email address.", "error")
        elif len(phone) > 32:
            flash("Phone number must be 32 characters or fewer.", "error")
        else:
            student.full_name = full_name
            student.email = email
            student.phone = phone
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash("That email address is already registered.", "error")
            else:
                flash("Personal details updated successfully.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=("POST",))
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/admin", methods=("GET",))
    def admin_login():
        if session.get("admin_logged_in"):
            return redirect(url_for("admin_dashboard"))
        return render_template("admin/login.html")

    @app.route("/admin/login", methods=("POST",))
    def admin_login_submit():
        username = request.form.get("admin_username", "").strip()
        password = request.form.get("admin_password", "")
        if (
            admin_password_hash
            and secrets.compare_digest(username, app.config["ADMIN_USERNAME"])
            and check_password_hash(admin_password_hash, password)
        ):
            session.clear()
            session["admin_logged_in"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Invalid admin credentials or admin access is not configured.", "error")
        return redirect(url_for("admin_login"))

    @app.route("/admin/dashboard", methods=("GET",))
    def admin_dashboard():
        if not session.get("admin_logged_in"):
            flash("Please sign in as an administrator.", "error")
            return redirect(url_for("admin_login"))
        students = db.session.scalars(
            select(Student)
            .options(joinedload(Student.user))
            .order_by(Student.full_name, Student.student_ID)
        ).all()
        return render_template("admin/dashboard.html", students=students)

    @app.route("/admin/students/<int:student_id>/notes", methods=("POST",))
    def update_student_notes(student_id):
        if not session.get("admin_logged_in"):
            flash("Please sign in as an administrator.", "error")
            return redirect(url_for("admin_login"))

        notes = request.form.get("admin_notes", "")
        if len(notes) > 2000:
            flash("Admin notes must be 2000 characters or fewer.", "error")
        else:
            student = db.session.get(Student, student_id)
            if student is None:
                flash("That student account does not exist.", "error")
            else:
                student.notes = notes
                try:
                    db.session.commit()
                except IntegrityError:
                    db.session.rollback()
                    flash("Unable to save student notes.", "error")
                else:
                    flash("Student notes saved.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/logout", methods=("POST",))
    def admin_logout():
        session.clear()
        return redirect(url_for("admin_login"))

    return app


class UBEStudentPortalRequestHandler(WSGIRequestHandler):
    server_version = "UBE Student Portal"
    sys_version = ""


app = create_app()


if __name__ == "__main__":
    app.run(
        debug=os.environ.get("FLASK_DEBUG", "").lower() == "true",
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        request_handler=UBEStudentPortalRequestHandler,
    )
