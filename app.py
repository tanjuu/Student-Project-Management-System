"""Student Project Management System - Flask + SQLite"""
import os, secrets, sqlite3, sys
from datetime import date
from flask import Flask, g, request, redirect, url_for, send_from_directory, session, flash, abort, render_template
from jinja2 import DictLoader
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(16)
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spms.db")
UPLOADS = os.path.join(os.path.dirname(DB), "uploads")
ALLOWED = {".zip", ".pdf", ".docx", ".pptx"}
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
os.makedirs(UPLOADS, exist_ok=True)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, password TEXT);
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT,
  description TEXT, members TEXT, supervisor TEXT, deadline TEXT);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, project_id INTEGER, title TEXT,
  assignee TEXT, deadline TEXT, status TEXT DEFAULT 'To do');
"""
SCHEMA += "CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, project_id INTEGER, name TEXT, stored TEXT);"
STATUSES = ["To do", "In progress", "Done"]
ROLES = ["student", "teacher", "admin"]
REVIEWS = ["Pending", "Approved", "Rejected"]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def run(sql, *args):
    cur = db().execute(sql, args)
    db().commit()
    return cur

def field(name):
    return request.form.get(name, "").strip()

@app.before_request
def guard():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400)
    session.setdefault("csrf", secrets.token_hex(16))
    if request.endpoint not in ("login", "register", "static") and "uid" not in session:
        return redirect(url_for("login"))

def role():
    if "role" not in g:
        u = db().execute("SELECT role FROM users WHERE id=?", (session.get("uid"),)).fetchone()
        g.role = u["role"] if u else None
    return g.role

app.jinja_env.globals["role"] = role

def my_project(pid, write=False):
    """Owner and admin can change a project. Teacher can only view it."""
    p = db().execute("SELECT p.*, u.name owner FROM projects p JOIN users u ON u.id=p.user_id WHERE p.id=?", (pid,)).fetchone()
    if p and (p["user_id"] == session["uid"] or role() == "admin" or (role() == "teacher" and not write)):
        return p
    abort(404)

@app.route("/project/<int:pid>/edit", methods=["GET", "POST"])
def edit_project(pid):
    p = my_project(pid, write=True)
    if request.method == "POST" and field("title"):
        run("UPDATE projects SET title=?,description=?,members=?,supervisor=?,deadline=?,status='Pending' WHERE id=?",
            field("title"), field("description"), field("members"), field("supervisor"), field("deadline"), pid)
        flash("Project updated. It is now pending review.")
        return redirect(url_for("project", pid=pid))
    return render_template("edit.html", p=p)

@app.route("/project/<int:pid>/review", methods=["POST"])
def review(pid):
    my_project(pid)
    if role() not in ("teacher", "admin"):
        abort(403)
    marks = field("marks")
    if field("status") not in REVIEWS or (marks and not (marks.isdecimal() and int(marks) <= 100)):
        flash("Marks must be a whole number from 0 to 100.")
    else:
        run("UPDATE projects SET status=?, feedback=?, marks=? WHERE id=?", field("status"), field("feedback"), marks, pid)
        flash("Review saved.")
    return redirect(url_for("project", pid=pid))

@app.route("/project/<int:pid>/upload", methods=["POST"])
def upload(pid):
    my_project(pid, write=True)
    f = request.files.get("file")
    ext = os.path.splitext(f.filename)[1].lower() if f and f.filename else ""
    if ext not in ALLOWED:
        flash("Choose a zip, pdf, docx or pptx file.")
    else:
        stored = secrets.token_hex(16) + ext
        f.save(os.path.join(UPLOADS, stored))
        run("INSERT INTO files(project_id,name,stored) VALUES(?,?,?)", pid, os.path.basename(f.filename), stored)
        flash("File uploaded.")
    return redirect(url_for("project", pid=pid))

def one_file(pid, fid):
    return db().execute("SELECT * FROM files WHERE id=? AND project_id=?", (fid, pid)).fetchone() or abort(404)

def remove_file(f):
    path = os.path.join(UPLOADS, f["stored"])
    if os.path.exists(path):
        os.remove(path)
    run("DELETE FROM files WHERE id=?", f["id"])

@app.route("/project/<int:pid>/file/<int:fid>")
def download(pid, fid):
    my_project(pid)
    f = one_file(pid, fid)
    return send_from_directory(UPLOADS, f["stored"], as_attachment=True, download_name=f["name"])

@app.route("/project/<int:pid>/file/<int:fid>/delete", methods=["POST"])
def delete_file(pid, fid):
    my_project(pid, write=True)
    remove_file(one_file(pid, fid))
    return redirect(url_for("project", pid=pid))

@app.errorhandler(413)
def too_big(_):
    return "File is too large. The limit is 10 MB. Go back and choose a smaller file.", 413

@app.route("/users", methods=["GET", "POST"])
def users():
    if role() != "admin":
        abort(403)
    if request.method == "POST" and field("role") in ROLES and field("uid") != str(session["uid"]):
        run("UPDATE users SET role=? WHERE id=?", field("role"), field("uid"))
        flash("Role updated.")
        return redirect(url_for("users"))
    return render_template("users.html", users=db().execute("SELECT * FROM users ORDER BY name").fetchall(), roles=ROLES)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, pw = field("name"), field("email").lower(), field("password")
        if not (name and email and len(pw) >= 6):
            flash("Fill in every field. Password needs at least 6 characters.")
        else:
            try:
                run("INSERT INTO users(name,email,password) VALUES(?,?,?)", name, email, generate_password_hash(pw))
                flash("Account created. Log in now.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("auth.html", register=True)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=?", (field("email").lower(),)).fetchone()
        if u and check_password_hash(u["password"], field("password")):
            session.clear()
            session["uid"], session["name"] = u["id"], u["name"]
            return redirect(url_for("home"))
        flash("Wrong email or password.")
    return render_template("auth.html", register=False)

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        if field("title"):
            run("INSERT INTO projects(user_id,title,description,members,supervisor,deadline) VALUES(?,?,?,?,?,?)",
                session["uid"], field("title"), field("description"), field("members"), field("supervisor"), field("deadline"))
            flash("Project added.")
        return redirect(url_for("home"))
    q = request.args.get("q", "")
    projects = db().execute("""SELECT p.*, u.name owner, COUNT(t.id) total, COALESCE(SUM(t.status='Done'),0) done
        FROM projects p JOIN users u ON u.id=p.user_id LEFT JOIN tasks t ON t.project_id=p.id
        WHERE (p.user_id=? OR ?) AND p.title LIKE ? GROUP BY p.id ORDER BY p.deadline""",
        (session["uid"], role() != "student", f"%{q}%")).fetchall()
    who = (session["uid"], role() != "student")
    stats = db().execute("""SELECT COUNT(*) total, COALESCE(SUM(status='Approved'),0) approved,
        COALESCE(SUM(status='Pending'),0) pending FROM projects WHERE user_id=? OR ?""", who).fetchone()
    overdue = db().execute("""SELECT t.title, t.deadline, p.id pid, p.title project FROM tasks t
        JOIN projects p ON p.id=t.project_id WHERE (p.user_id=? OR ?) AND t.status!='Done'
        AND t.deadline!='' AND t.deadline<? ORDER BY t.deadline""", (*who, date.today().isoformat())).fetchall()
    return render_template("home.html", projects=projects, q=q, stats=stats, overdue=overdue)

@app.route("/project/<int:pid>", methods=["GET", "POST"])
def project(pid):
    p = my_project(pid, write=request.method == "POST")
    if request.method == "POST":
        if field("title"):
            run("INSERT INTO tasks(project_id,title,assignee,deadline) VALUES(?,?,?,?)",
                pid, field("title"), field("assignee"), field("deadline"))
        return redirect(url_for("project", pid=pid))
    tasks = db().execute("SELECT * FROM tasks WHERE project_id=? ORDER BY deadline", (pid,)).fetchall()
    return render_template("project.html", p=p, tasks=tasks, statuses=STATUSES, reviews=REVIEWS,
                           files=db().execute("SELECT * FROM files WHERE project_id=?", (pid,)).fetchall(),
                           can_edit=p["user_id"] == session["uid"] or role() == "admin")

@app.route("/project/<int:pid>/task/<int:tid>", methods=["POST"])
def task(pid, tid):
    my_project(pid, write=True)
    if field("action") == "edit":
        if field("title"):
            run("UPDATE tasks SET title=?,assignee=?,deadline=? WHERE id=? AND project_id=?",
                field("title"), field("assignee"), field("deadline"), tid, pid)
    elif field("action") == "delete":
        run("DELETE FROM tasks WHERE id=? AND project_id=?", tid, pid)
    elif field("status") in STATUSES:
        run("UPDATE tasks SET status=? WHERE id=? AND project_id=?", field("status"), tid, pid)
    return redirect(url_for("project", pid=pid))

@app.route("/project/<int:pid>/delete", methods=["POST"])
def delete_project(pid):
    my_project(pid, write=True)
    for f in db().execute("SELECT * FROM files WHERE project_id=?", (pid,)).fetchall():
        remove_file(f)
    run("DELETE FROM tasks WHERE project_id=?", pid)
    run("DELETE FROM projects WHERE id=?", pid)
    flash("Project deleted.")
    return redirect(url_for("home"))

BASE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Student Project Manager</title>
<style>
body{margin:0;font-family:'Segoe UI',sans-serif;background:#eef2f6;color:#14213d}
header{background:#14213d;color:#fff;padding:14px 20px;display:flex;justify-content:space-between;align-items:center}
header a{color:#fff;text-decoration:none;font-weight:700}
main{max-width:760px;margin:auto;padding:20px}
.box{background:#fff;border:1px solid #d5dde7;border-radius:8px;padding:16px;margin-bottom:14px}
input,textarea,select{box-sizing:border-box;width:100%;padding:9px;margin:5px 0;border:1px solid #b8c4d3;border-radius:5px;font:inherit}
button{background:#1d6f5c;color:#fff;border:0;border-radius:5px;padding:9px 14px;cursor:pointer}
button.del{background:#a83232}
progress{width:100%;accent-color:#1d6f5c}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row select{width:auto}
a{color:#1d4e89}
</style>
<header><a href="/">Student Project Manager</a>
{% if session.uid %}<form method="post" action="/logout" class="row">
<input type="hidden" name="csrf" value="{{session.csrf}}">{% if role()=="admin" %}<a href="/users">Manage users</a>{% endif %} {{session.name}} ({{role()}}) <button>Log out</button></form>{% endif %}</header>
<main>{% for m in get_flashed_messages() %}<div class="box">{{m}}</div>{% endfor %}
{% block body %}{% endblock %}</main></html>"""

AUTH = """{% extends 'base.html' %}{% block body %}<div class="box">
<h2>{{'Create account' if register else 'Log in'}}</h2>
<form method="post"><input type="hidden" name="csrf" value="{{session.csrf}}">
{% if register %}<input name="name" placeholder="Full name" required>{% endif %}
<input name="email" type="email" placeholder="Email" required>
<input name="password" type="password" placeholder="Password" required>
<button>{{'Create account' if register else 'Log in'}}</button></form>
<p><a href="{{'/login' if register else '/register'}}">{{'I already have an account' if register else 'Create a new account'}}</a></p>
</div>{% endblock %}"""

HOME = """{% extends 'base.html' %}{% block body %}
<div class="row">
{% for label, n in [("Projects", stats.total), ("Approved", stats.approved), ("Pending", stats.pending), ("Overdue tasks", overdue|length)] %}
<div class="box" style="flex:1;text-align:center"><h2 style="margin:0">{{n}}</h2>{{label}}</div>{% endfor %}</div>
{% if overdue %}<div class="box"><h3>Overdue tasks</h3>{% for t in overdue %}
<p><a href="/project/{{t.pid}}">{{t.project}}</a>: {{t.title}} (due {{t.deadline}})</p>{% endfor %}</div>{% endif %}
<details class="box"><summary>Add new project</summary>
<form method="post"><input type="hidden" name="csrf" value="{{session.csrf}}">
<input name="title" placeholder="Project title" required>
<textarea name="description" placeholder="Description"></textarea>
<input name="members" placeholder="Team members (comma separated)">
<input name="supervisor" placeholder="Supervisor">
<label>Deadline<input name="deadline" type="date" required></label>
<button>Add project</button></form></details>
<form class="box"><input name="q" value="{{q}}" placeholder="Search by title, then press Enter"></form>
{% for p in projects %}<div class="box">
<h3><a href="/project/{{p.id}}">{{p.title}}</a></h3>
<p>Student: {{p.owner}} | Status: <b>{{p.status}}</b> {% if p.marks %}| Marks: {{p.marks}}{% endif %}</p>
<p>Supervisor: {{p.supervisor or '-'}} | Deadline: {{p.deadline}}</p>
<progress value="{{p.done}}" max="{{p.total or 1}}"></progress>
<small>{{p.done}} of {{p.total}} tasks done</small></div>
{% else %}<p>No projects found. Add one above.</p>{% endfor %}{% endblock %}"""

PROJECT = """{% extends 'base.html' %}{% block body %}
<div class="box"><h2>{{p.title}}</h2><p>{{p.description}}</p>
<p>Members: {{p.members or '-'}}<br>Supervisor: {{p.supervisor or '-'}}<br>Deadline: {{p.deadline}}</p>
<p>Student: {{p.owner}}<br>Status: <b>{{p.status}}</b><br>Marks: {{p.marks or '-'}}<br>Feedback: {{p.feedback or '-'}}</p>
{% if can_edit %}<p><a href="/project/{{p.id}}/edit">Edit project</a></p>
<form method="post" action="/project/{{p.id}}/delete"><input type="hidden" name="csrf" value="{{session.csrf}}">
<details><summary>Delete project</summary><button class="del">Yes, delete it</button></details></form>{% endif %}</div>
<div class="box"><h3>Files</h3>
{% for f in files %}<div class="row"><a href="/project/{{p.id}}/file/{{f.id}}">{{f.name}}</a>
{% if can_edit %}<form method="post" action="/project/{{p.id}}/file/{{f.id}}/delete"><input type="hidden" name="csrf" value="{{session.csrf}}">
<button class="del">Delete</button></form>{% endif %}</div>{% else %}<p>No files yet.</p>{% endfor %}
{% if can_edit %}<form method="post" action="/project/{{p.id}}/upload" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{session.csrf}}">
<input type="file" name="file" accept=".zip,.pdf,.docx,.pptx" required><button>Upload file</button></form>
<small>zip, pdf, docx or pptx, up to 10 MB</small>{% endif %}</div>
{% if role()!="student" %}<div class="box"><h3>Review</h3><form method="post" action="/project/{{p.id}}/review">
<input type="hidden" name="csrf" value="{{session.csrf}}">
<select name="status">{% for r in reviews %}<option {{'selected' if r==p.status}}>{{r}}</option>{% endfor %}</select>
<textarea name="feedback" placeholder="Feedback">{{p.feedback or ''}}</textarea>
<input name="marks" type="number" min="0" max="100" value="{{p.marks or ''}}" placeholder="Marks out of 100">
<button>Save review</button></form></div>{% endif %}
{% if can_edit %}<div class="box"><h3>Add task</h3><form method="post"><input type="hidden" name="csrf" value="{{session.csrf}}">
<input name="title" placeholder="Task name" required><input name="assignee" placeholder="Assigned to">
<input name="deadline" type="date"><button>Add task</button></form></div>{% endif %}
{% for t in tasks %}<div class="box"><b>{{t.title}}</b><p>{{t.assignee or 'Unassigned'}} | {{t.deadline or 'No date'}}</p>
{% if not can_edit %}<small>{{t.status}}</small>{% else %}<form method="post" action="/project/{{p.id}}/task/{{t.id}}" class="row">
<input type="hidden" name="csrf" value="{{session.csrf}}">
<select name="status">{% for s in statuses %}<option {{'selected' if s==t.status}}>{{s}}</option>{% endfor %}</select>
<button>Update</button><button class="del" name="action" value="delete">Delete</button></form>
<details><summary>Edit task</summary><form method="post" action="/project/{{p.id}}/task/{{t.id}}">
<input type="hidden" name="csrf" value="{{session.csrf}}">
<input name="title" value="{{t.title}}" required><input name="assignee" value="{{t.assignee}}">
<input name="deadline" type="date" value="{{t.deadline}}"><button name="action" value="edit">Save task</button></form></details>{% endif %}</div>
{% else %}<p>No tasks yet.</p>{% endfor %}{% endblock %}"""

EDIT = """{% extends 'base.html' %}{% block body %}<div class="box"><h2>Edit project</h2>
<form method="post"><input type="hidden" name="csrf" value="{{session.csrf}}">
<input name="title" value="{{p.title}}" required><textarea name="description">{{p.description}}</textarea>
<input name="members" value="{{p.members}}" placeholder="Team members"><input name="supervisor" value="{{p.supervisor}}" placeholder="Supervisor">
<input name="deadline" type="date" value="{{p.deadline}}" required><button>Save changes</button></form></div>{% endblock %}"""

USERS = """{% extends 'base.html' %}{% block body %}<h2>Manage users</h2>
{% for u in users %}<form method="post" class="box row"><input type="hidden" name="csrf" value="{{session.csrf}}">
<input type="hidden" name="uid" value="{{u.id}}"><span>{{u.name}} ({{u.email}})</span>
<select name="role">{% for r in roles %}<option {{'selected' if r==u.role}}>{{r}}</option>{% endfor %}</select>
<button>Save role</button></form>{% endfor %}{% endblock %}"""

app.jinja_loader = DictLoader({"edit.html": EDIT, "users.html": USERS, "base.html": BASE, "auth.html": AUTH, "home.html": HOME, "project.html": PROJECT})

with sqlite3.connect(DB) as con:
    con.executescript(SCHEMA)
    # add new columns to an older database without losing data
    for table, col, kind in [("users", "role", "TEXT DEFAULT 'student'"), ("projects", "status", "TEXT DEFAULT 'Pending'"),
                             ("projects", "feedback", "TEXT DEFAULT ''"), ("projects", "marks", "TEXT DEFAULT ''")]:
        if col not in [r[1] for r in con.execute(f"PRAGMA table_info({table})")]:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "make-admin":
        with sqlite3.connect(DB) as con:
            n = con.execute("UPDATE users SET role='admin' WHERE email=?", (sys.argv[2].lower(),)).rowcount
        print("Done. This user is now admin." if n else "No account with that email. Register first.")
    else:
        app.run(debug=True)
