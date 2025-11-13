from flask import Flask, render_template, request, redirect, url_for, session, send_file
from flask_bcrypt import Bcrypt
import sqlite3, os, zlib, io, base64
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = "supersecretkey"
bcrypt = Bcrypt(app)

DB_FILE = "users.db"
KEY_FILE = "secret.key"

# ======== DATABASE SETUP ========
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL
                )""")
    c.execute("""CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    action TEXT NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )""")
    conn.commit()
    conn.close()

init_db()

# ======== KEY SETUP ========
def load_or_create_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key

key = load_or_create_key()
cipher = Fernet(key)

# ======== USER AUTH ========
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")
        try:
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed_pw))
            conn.commit()
            conn.close()
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return "Username already exists!"
    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username=?", (username,))
        result = c.fetchone()
        conn.close()
        if result and bcrypt.check_password_hash(result[0], password):
            session["username"] = username
            return redirect(url_for("index"))
        return "Invalid credentials!"
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.pop("username", None)
    return redirect(url_for("login"))

@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    if "username" not in session:
        return redirect(url_for("login"))
    if request.method == "POST":
        old_pw = request.form["old_password"]
        new_pw = request.form["new_password"]

        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username=?", (session["username"],))
        result = c.fetchone()
        if result and bcrypt.check_password_hash(result[0], old_pw):
            hashed_new = bcrypt.generate_password_hash(new_pw).decode("utf-8")
            c.execute("UPDATE users SET password=? WHERE username=?", (hashed_new, session["username"]))
            conn.commit()
            conn.close()
            return "Password updated successfully!"
        conn.close()
        return "Old password incorrect!"
    return render_template("change_password.html")

@app.route("/delete-account", methods=["POST"])
def delete_account():
    if "username" not in session:
        return redirect(url_for("login"))
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE username=?", (session["username"],))
    conn.commit()
    conn.close()
    session.pop("username", None)
    return "Account deleted."

# ======== FILE PROCESSING ========
@app.route("/", methods=["GET", "POST"])
def index():
    if "username" not in session:
        return redirect(url_for("login"))

    message = None
    file_data = None
    download_filename = None

    if request.method == "POST":
        action = request.form.get("action")
        file = request.files.get("file")
        if not file:
            message = "No file uploaded!"
        else:
            filename = file.filename
            data = file.read()

            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()

            if action == "encrypt":
                compressed = zlib.compress(data)
                encrypted = cipher.encrypt(compressed)
                c.execute("INSERT INTO history (username, filename, action) VALUES (?, ?, ?)", (session["username"], filename, "Encrypt"))
                conn.commit()
                message = f"{filename} encrypted successfully."
                file_data = base64.b64encode(encrypted).decode("utf-8")  # store safely for later
                download_filename = filename + ".encrypted"

            elif action == "decrypt":
                try:
                    decrypted = cipher.decrypt(data)
                    decompressed = zlib.decompress(decrypted)
                    c.execute("INSERT INTO history (username, filename, action) VALUES (?, ?, ?)", (session["username"], filename, "Decrypt"))
                    conn.commit()
                    message = f"{filename} decrypted successfully."
                    file_data = base64.b64encode(decompressed).decode("utf-8")
                    download_filename = filename.replace(".encrypted", "")
                except:
                    message = "Decryption failed! Wrong key or corrupted file."

            conn.close()

    return render_template("index.html", message=message, file_data=file_data, download_filename=download_filename, username=session["username"])

@app.route("/download", methods=["POST"])
def download():
    if "username" not in session:
        return redirect(url_for("login"))

    file_data = request.form.get("file_data")
    filename = request.form.get("filename")
    if not file_data:
        return "No file to download!"
    binary_data = base64.b64decode(file_data)
    return send_file(io.BytesIO(binary_data), download_name=filename, as_attachment=True)

@app.route("/history")
def history():
    if "username" not in session:
        return redirect(url_for("login"))
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT filename, action, timestamp FROM history WHERE username=? ORDER BY timestamp DESC", (session["username"],))
    rows = c.fetchall()
    conn.close()
    return render_template("history.html", rows=rows)

if __name__ == "__main__":
    app.run(debug=True)
