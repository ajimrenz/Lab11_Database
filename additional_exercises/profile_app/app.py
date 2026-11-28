# CELL 09 - PROFILE MANAGEMENT APPLICATION

import sqlite3
import secrets

from pathlib import Path
from contextlib import closing
from datetime import datetime

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)

from flask_login import (
    LoginManager, UserMixin,
    login_user, login_required,
    logout_user, current_user
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from PIL import Image, UnidentifiedImageError


app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent

INSTANCE = BASE_DIR / "instance"
INSTANCE.mkdir(exist_ok=True)

DATABASE = INSTANCE / "profiles.db"

UPLOAD_FOLDER = BASE_DIR / "static" / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

SECRET_FILE = INSTANCE / "secret.key"

if not SECRET_FILE.exists():

    SECRET_FILE.write_text(
        secrets.token_hex(32),
        encoding="utf-8"
    )

app.config["SECRET_KEY"] = SECRET_FILE.read_text(
    encoding="utf-8"
).strip()

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

CSRFProtect(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"


def get_connection():

    conn = sqlite3.connect(DATABASE)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def initialize_database():

    with closing(get_connection()) as conn:

        conn.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL UNIQUE,

            password_hash TEXT NOT NULL,

            display_name TEXT NOT NULL,

            image_filename TEXT,

            updated_at TEXT
        )
        """)

        conn.commit()


class User(UserMixin):

    def __init__(self, row):

        self.id = row["id"]

        self.username = row["username"]

        self.display_name = row["display_name"]

        self.image_filename = row["image_filename"]

        self.updated_at = row["updated_at"]


@login_manager.user_loader
def load_user(user_id):

    with closing(get_connection()) as conn:

        row = conn.execute("""
        SELECT * FROM users
        WHERE id = ?
        """, (user_id,)).fetchone()

    return User(row) if row else None


@app.route("/")
def home():

    if current_user.is_authenticated:

        return redirect(url_for("profile"))

    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        display_name = request.form.get(
            "display_name", ""
        ).strip()

        if (
            not username
            or len(username) > 50
            or not 2 <= len(display_name) <= 100
            or not 8 <= len(password) <= 128
        ):

            flash(
                "Enter valid account details. "
                "Password must have 8-128 characters.",
                "error"
            )

            return render_template("register.html")

        try:

            with closing(get_connection()) as conn:

                conn.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    display_name,
                    updated_at
                )
                VALUES (?, ?, ?, ?)
                """, (
                    username,
                    generate_password_hash(password),
                    display_name,
                    datetime.now().isoformat(
                        timespec="seconds"
                    )
                ))

                conn.commit()

            flash("Registration successful.", "success")

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash("Username already exists.", "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        with closing(get_connection()) as conn:

            row = conn.execute("""
            SELECT * FROM users
            WHERE username = ?
            """, (username,)).fetchone()

        if row and check_password_hash(
            row["password_hash"], password
        ):

            login_user(User(row))

            flash("Logged in successfully.", "success")

            return redirect(url_for("profile"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():

    if request.method == "POST":

        display_name = request.form.get(
            "display_name", ""
        ).strip()

        if not 2 <= len(display_name) <= 100:

            flash("Invalid display name.", "error")

            return redirect(url_for("profile"))

        image_file = request.files.get(
            "profile_picture"
        )

        old_filename = current_user.image_filename

        filename = old_filename

        if image_file and image_file.filename:

            original_name = secure_filename(
                image_file.filename
            )

            extension = Path(
                original_name
            ).suffix.lower()

            if extension not in {
                ".jpg", ".jpeg", ".png"
            }:

                flash(
                    "Only JPG, JPEG and PNG are allowed.",
                    "error"
                )

                return redirect(url_for("profile"))

            expected_mime = (
                "image/png" if extension == ".png"
                else "image/jpeg"
            )

            if image_file.mimetype != expected_mime:

                flash("Invalid image MIME type.", "error")

                return redirect(url_for("profile"))

            try:

                with Image.open(image_file.stream) as img:

                    expected_format = (
                        "PNG" if extension == ".png"
                        else "JPEG"
                    )

                    if img.format != expected_format:

                        raise ValueError(
                            "Image format mismatch"
                        )

                    if img.width * img.height > 16000000:

                        raise ValueError(
                            "Image dimensions too large"
                        )

                    img.load()

                    img.thumbnail((1000, 1000))

                    filename = (
                        f"{current_user.id}_"
                        f"{secrets.token_hex(12)}.png"
                    )

                    clean = Image.new("RGB", img.size)

                    clean.paste(img.convert("RGB"))

                    clean.save(
                        UPLOAD_FOLDER / filename,
                        "PNG"
                    )

            except (
                OSError,
                ValueError,
                UnidentifiedImageError,
                Image.DecompressionBombError
            ):

                flash("Invalid image file.", "error")

                return redirect(url_for("profile"))

        try:

            with closing(get_connection()) as conn:

                conn.execute("""
                UPDATE users
                SET display_name = ?,
                    image_filename = ?,
                    updated_at = ?
                WHERE id = ?
                """, (
                    display_name,
                    filename,
                    datetime.now().isoformat(
                        timespec="seconds"
                    ),
                    current_user.id
                ))

                conn.commit()

        except sqlite3.Error:

            if filename and filename != old_filename:

                (UPLOAD_FOLDER / filename).unlink(
                    missing_ok=True
                )

            flash("Database update failed.", "error")

            return redirect(url_for("profile"))

        if old_filename and old_filename != filename:

            (UPLOAD_FOLDER / Path(old_filename).name).unlink(
                missing_ok=True
            )

        flash("Profile updated successfully.", "success")

        return redirect(url_for("profile"))

    return render_template("profile.html")


@app.errorhandler(413)
def file_too_large(error):

    flash("Upload exceeds the 2 MB request limit.", "error")

    return redirect(url_for("profile"))


if __name__ == "__main__":

    initialize_database()

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
