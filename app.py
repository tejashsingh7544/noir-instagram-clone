import os, sqlite3, uuid
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE = os.path.abspath(os.path.dirname(__file__))
DB = os.path.join(BASE, "instagram.db")
UPLOAD_DIR = os.path.join(BASE, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
ALLOWED = {"png", "jpg", "jpeg", "gif", "webp"}

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, bio TEXT DEFAULT '',
          avatar TEXT DEFAULT '', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          image TEXT NOT NULL, caption TEXT DEFAULT '', created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS follows (
          follower_id INTEGER NOT NULL, followed_id INTEGER NOT NULL,
          PRIMARY KEY(follower_id, followed_id),
          FOREIGN KEY(follower_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(followed_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS likes (
          user_id INTEGER NOT NULL, post_id INTEGER NOT NULL,
          PRIMARY KEY(user_id, post_id),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS comments (
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          post_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS stories (
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          image TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS notifications (
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          actor_id INTEGER NOT NULL, kind TEXT NOT NULL, post_id INTEGER,
          created_at TEXT NOT NULL, seen INTEGER DEFAULT 0,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL,
          receiver_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
          FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        # Small starter community so Explore/feed aren't empty on first launch.
        count = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        if count == 0:
            demo_hash = generate_password_hash("demo1234")
            c.execute("INSERT INTO users(username,email,password,bio,created_at) VALUES(?,?,?,?,?)",
                      ("demo", "demo@example.com", demo_hash, "Welcome to the dark side ✨", datetime.utcnow().isoformat()))
            c.execute("INSERT INTO users(username,email,password,bio,created_at) VALUES(?,?,?,?,?)",
                      ("creator", "creator@example.com", demo_hash, "Design • Travel • Everyday moments", datetime.utcnow().isoformat()))

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def current_user():
    if not session.get("user_id"): return None
    with db() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()

def allowed_file(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED

def save_upload(file):
    if not file or not file.filename or not allowed_file(file.filename):
        raise ValueError("Choose a PNG, JPG, JPEG, GIF or WEBP image.")
    ext = secure_filename(file.filename).rsplit(".", 1)[1].lower()
    name = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(UPLOAD_DIR, name))
    return name

def notify(user_id, actor_id, kind, post_id=None):
    if user_id == actor_id: return
    with db() as c:
        c.execute("INSERT INTO notifications(user_id,actor_id,kind,post_id,created_at) VALUES(?,?,?,?,?)",
                  (user_id, actor_id, kind, post_id, datetime.utcnow().isoformat()))

@app.context_processor
def inject_globals():
    u = current_user()
    return {"me": u}

@app.route("/")
def index():
    return redirect(url_for("feed") if session.get("user_id") else url_for("login"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8 or "@" not in email:
            flash("Use a username of at least 3 characters, a valid email and a password of 8+ characters.", "error")
        else:
            try:
                with db() as c:
                    cur = c.execute("INSERT INTO users(username,email,password,created_at) VALUES(?,?,?,?)",
                                    (username, email, generate_password_hash(password), datetime.utcnow().isoformat()))
                    session["user_id"] = cur.lastrowid
                return redirect(url_for("feed"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
    return render_template("auth.html", mode="signup")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity, password = request.form.get("identity", "").strip().lower(), request.form.get("password", "")
        with db() as c:
            user = c.execute("SELECT * FROM users WHERE username=? OR email=?", (identity, identity)).fetchone()
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("feed"))
        flash("Incorrect username/email or password.", "error")
    return render_template("auth.html", mode="login")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/feed")
@login_required
def feed():
    uid = session["user_id"]
    with db() as c:
        posts = c.execute("""
          SELECT p.*, u.username, u.avatar,
          (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) likes,
          (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) comments,
          EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) liked
          FROM posts p JOIN users u ON u.id=p.user_id
          WHERE p.user_id=? OR p.user_id IN (SELECT followed_id FROM follows WHERE follower_id=?)
          ORDER BY p.id DESC
        """, (uid, uid, uid)).fetchall()
        stories = c.execute("""
          SELECT s.*,u.username,u.avatar FROM stories s JOIN users u ON u.id=s.user_id
          WHERE datetime(s.created_at) >= datetime('now','-1 day') ORDER BY s.id DESC
        """).fetchall()
        comments = c.execute("""
          SELECT cm.*,u.username FROM comments cm JOIN users u ON u.id=cm.user_id
          ORDER BY cm.id DESC
        """).fetchall()
    return render_template("feed.html", posts=posts, stories=stories, comments=comments)

@app.route("/upload", methods=["POST"])
@login_required
def upload():
    try:
        image = save_upload(request.files.get("image"))
        caption = request.form.get("caption", "").strip()[:2200]
        with db() as c:
            c.execute("INSERT INTO posts(user_id,image,caption,created_at) VALUES(?,?,?,?)",
                      (session["user_id"], image, caption, datetime.utcnow().isoformat()))
        flash("Your post is live.", "success")
    except ValueError as e: flash(str(e), "error")
    return redirect(request.referrer or url_for("feed"))

@app.route("/story", methods=["POST"])
@login_required
def add_story():
    try:
        image = save_upload(request.files.get("image"))
        with db() as c:
            c.execute("INSERT INTO stories(user_id,image,created_at) VALUES(?,?,?)",
                      (session["user_id"], image, datetime.utcnow().isoformat()))
        flash("Story added for 24 hours.", "success")
    except ValueError as e: flash(str(e), "error")
    return redirect(request.referrer or url_for("feed"))

@app.route("/like/<int:post_id>", methods=["POST"])
@login_required
def like(post_id):
    uid = session["user_id"]
    with db() as c:
        post = c.execute("SELECT user_id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not post: abort(404)
        existing = c.execute("SELECT 1 FROM likes WHERE user_id=? AND post_id=?", (uid, post_id)).fetchone()
        if existing: c.execute("DELETE FROM likes WHERE user_id=? AND post_id=?", (uid, post_id))
        else:
            c.execute("INSERT INTO likes(user_id,post_id) VALUES(?,?)", (uid, post_id))
            notify(post["user_id"], uid, "liked your post", post_id)
        count = c.execute("SELECT COUNT(*) n FROM likes WHERE post_id=?", (post_id,)).fetchone()["n"]
    return jsonify({"liked": not bool(existing), "count": count})

@app.route("/comment/<int:post_id>", methods=["POST"])
@login_required
def comment(post_id):
    body = request.form.get("body", "").strip()[:1000]
    if not body: return redirect(request.referrer or url_for("feed"))
    with db() as c:
        post = c.execute("SELECT user_id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not post: abort(404)
        c.execute("INSERT INTO comments(user_id,post_id,body,created_at) VALUES(?,?,?,?)",
                  (session["user_id"], post_id, body, datetime.utcnow().isoformat()))
        notify(post["user_id"], session["user_id"], "commented on your post", post_id)
    return redirect(request.referrer or url_for("feed"))

@app.route("/explore")
@login_required
def explore():
    q = request.args.get("q", "").strip()
    with db() as c:
        posts = c.execute("""SELECT p.*,u.username,u.avatar FROM posts p JOIN users u ON u.id=p.user_id
          WHERE p.caption LIKE ? OR u.username LIKE ? ORDER BY p.id DESC""", (f"%{q}%", f"%{q}%")).fetchall()
        users = c.execute("SELECT id,username,bio,avatar FROM users WHERE username LIKE ? AND id<>? LIMIT 20",
                          (f"%{q}%", session["user_id"])).fetchall()
    return render_template("explore.html", posts=posts, users=users, q=q)

@app.route("/profile/<username>")
@login_required
def profile(username):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user: abort(404)
        posts = c.execute("SELECT * FROM posts WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
        followers = c.execute("SELECT COUNT(*) n FROM follows WHERE followed_id=?", (user["id"],)).fetchone()["n"]
        following = c.execute("SELECT COUNT(*) n FROM follows WHERE follower_id=?", (user["id"],)).fetchone()["n"]
        is_following = c.execute("SELECT 1 FROM follows WHERE follower_id=? AND followed_id=?",
                                 (session["user_id"], user["id"])).fetchone()
    return render_template("profile.html", user=user, posts=posts, followers=followers,
                           following=following, is_following=bool(is_following))

@app.route("/follow/<int:user_id>", methods=["POST"])
@login_required
def follow(user_id):
    uid = session["user_id"]
    if uid == user_id: abort(400)
    with db() as c:
        target = c.execute("SELECT id FROM users WHERE id=?", (user_id,)).fetchone()
        if not target: abort(404)
        exists = c.execute("SELECT 1 FROM follows WHERE follower_id=? AND followed_id=?", (uid,user_id)).fetchone()
        if exists: c.execute("DELETE FROM follows WHERE follower_id=? AND followed_id=?", (uid,user_id))
        else:
            c.execute("INSERT INTO follows(follower_id,followed_id) VALUES(?,?)", (uid,user_id))
            notify(user_id, uid, "started following you")
    return redirect(request.referrer or url_for("explore"))

@app.route("/edit-profile", methods=["POST"])
@login_required
def edit_profile():
    bio = request.form.get("bio", "").strip()[:160]
    avatar = None
    try:
        if request.files.get("avatar") and request.files["avatar"].filename:
            avatar = save_upload(request.files["avatar"])
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("profile", username=current_user()["username"]))
    with db() as c:
        if avatar: c.execute("UPDATE users SET bio=?,avatar=? WHERE id=?", (bio,avatar,session["user_id"]))
        else: c.execute("UPDATE users SET bio=? WHERE id=?", (bio,session["user_id"]))
    flash("Profile updated.", "success")
    return redirect(url_for("profile", username=current_user()["username"]))

@app.route("/notifications")
@login_required
def notifications():
    with db() as c:
        rows = c.execute("""SELECT n.*,u.username,u.avatar FROM notifications n
          JOIN users u ON u.id=n.actor_id WHERE n.user_id=? ORDER BY n.id DESC""", (session["user_id"],)).fetchall()
        c.execute("UPDATE notifications SET seen=1 WHERE user_id=?", (session["user_id"],))
    return render_template("notifications.html", notifications=rows)

@app.route("/messages", methods=["GET", "POST"])
@login_required
def messages():
    uid = session["user_id"]
    with db() as c:
        if request.method == "POST":
            receiver = request.form.get("receiver_id", type=int)
            body = request.form.get("body", "").strip()[:2000]
            if receiver and body and c.execute("SELECT id FROM users WHERE id=?", (receiver,)).fetchone():
                c.execute("INSERT INTO messages(sender_id,receiver_id,body,created_at) VALUES(?,?,?,?)",
                          (uid,receiver,body,datetime.utcnow().isoformat()))
                return redirect(url_for("messages", with_user=receiver))
        people = c.execute("""SELECT DISTINCT u.id,u.username,u.avatar FROM users u
          JOIN messages m ON (m.sender_id=u.id OR m.receiver_id=u.id)
          WHERE (m.sender_id=? OR m.receiver_id=?) AND u.id<>?""", (uid,uid,uid)).fetchall()
        all_users = c.execute("SELECT id,username FROM users WHERE id<>? ORDER BY username", (uid,)).fetchall()
        target = request.args.get("with_user", type=int)
        conversation = []
        if target:
            conversation = c.execute("""SELECT m.*,u.username FROM messages m JOIN users u ON u.id=m.sender_id
              WHERE (m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)
              ORDER BY m.id""", (uid,target,target,uid)).fetchall()
    return render_template("messages.html", people=people, all_users=all_users, target=target, conversation=conversation)

init_db()
if __name__ == "__main__":
    app.run(debug=True)
