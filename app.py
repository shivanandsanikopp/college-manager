import os, secrets, sqlite3
from functools import wraps
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPARTMENTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CV", "AIML"]
SEMESTERS = list(range(1, 9))
FIELDS = ("usn", "name", "department", "semester", "email", "phone")
PER_PAGE = 8


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS students(
        id INTEGER PRIMARY KEY, usn TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        department TEXT NOT NULL, semester INTEGER NOT NULL, email TEXT, phone TEXT);
    """)
    if not db.execute("SELECT 1 FROM users").fetchone():   # first run only
        for user, pw, role in (("admin", "admin123", "admin"),
                               ("student", "student123", "student")):
            db.execute("INSERT INTO users VALUES (?,?,?)",
                       (user, generate_password_hash(pw), role))
        names = ["Aarav Patil", "Diya Kulkarni", "Kiran Desai", "Meera Shetty", "Rahul Naik"]
        for i in range(30):
            dept = DEPARTMENTS[i % 7]
            db.execute("INSERT INTO students(usn,name,department,semester,email,phone) "
                       "VALUES (?,?,?,?,?,?)",
                       (f"2XX23{dept}{i+1:03}", names[i % 5], dept, i % 8 + 1,
                        f"student{i+1}@example.edu", ""))
    db.commit()


def csrf_field():
    token = session.setdefault("csrf", secrets.token_hex(16))
    return Markup(f'<input type="hidden" name="csrf" value="{token}">')


app.jinja_env.globals["csrf_field"] = csrf_field


@app.before_request
def check_csrf():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400, "Form expired. Reload the page and try again.")


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if "role" not in session:
                return redirect(url_for("login"))
            if role and session["role"] != role:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = get_db().execute("SELECT * FROM users WHERE username=?",
                               (request.form.get("username", ""),)).fetchone()
        if row and check_password_hash(row["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=row["username"], role=row["role"])
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/students")
@login_required()
def students():
    q = request.args.get("q", "").strip()
    dept = request.args.get("department", "")
    sem = request.args.get("semester", type=int)
    where, params = [], []
    if q:
        where.append("(instr(lower(name), lower(?)) OR instr(lower(usn), lower(?)))")
        params += [q, q]
    if dept in DEPARTMENTS:
        where.append("department=?")
        params.append(dept)
    if sem in SEMESTERS:
        where.append("semester=?")
        params.append(sem)
    clause = " WHERE " + " AND ".join(where) if where else ""
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + clause, params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db.execute("SELECT * FROM students" + clause + " ORDER BY usn LIMIT ? OFFSET ?",
                      params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("index.html", rows=rows, total=total, page=page, pages=pages,
                           q=q, dept=dept, sem=sem,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/dashboard")
@login_required()
def dashboard():
    db = get_db()
    by_dept = dict(db.execute("SELECT department, COUNT(*) FROM students GROUP BY department"))
    by_sem = dict(db.execute("SELECT semester, COUNT(*) FROM students GROUP BY semester"))
    return render_template("dashboard.html", total=sum(by_dept.values()),
                           departments=DEPARTMENTS, semesters=SEMESTERS,
                           dept_counts=[by_dept.get(d, 0) for d in DEPARTMENTS],
                           sem_counts=[by_sem.get(s, 0) for s in SEMESTERS])


def get_student(sid):
    row = get_db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)
    return row


def student_form(template, sid=None):
    student = dict(get_student(sid)) if sid else {}
    if request.method == "POST":
        student = {f: request.form.get(f, "").strip() for f in FIELDS}
        student["usn"] = student["usn"].upper()
        if (not student["usn"].isalnum() or not student["name"]
                or student["department"] not in DEPARTMENTS
                or student["semester"] not in map(str, SEMESTERS)):
            flash("Enter a valid USN, name, department and semester.")
        else:
            values = [student[f] for f in FIELDS]
            db = get_db()
            try:
                if sid:
                    db.execute("UPDATE students SET usn=?,name=?,department=?,semester=?,"
                               "email=?,phone=? WHERE id=?", values + [sid])
                else:
                    db.execute("INSERT INTO students(usn,name,department,semester,email,phone)"
                               " VALUES (?,?,?,?,?,?)", values)
                db.commit()
                flash("Student saved.")
                return redirect(url_for("students"))
            except sqlite3.IntegrityError:
                flash("A student with this USN already exists.")
    return render_template(template, s=student,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/add", methods=["GET", "POST"])
@login_required("admin")
def add():
    return student_form("add.html")


@app.route("/students/<int:sid>/update", methods=["GET", "POST"])
@login_required("admin")
def update(sid):
    return student_form("update.html", sid)


@app.route("/students/<int:sid>")
@login_required()
def view(sid):
    return render_template("view.html", s=get_student(sid))


@app.route("/students/<int:sid>/delete", methods=["GET", "POST"])
@login_required("admin")
def delete(sid):
    student = get_student(sid)
    if request.method == "POST":
        get_db().execute("DELETE FROM students WHERE id=?", (sid,))
        get_db().commit()
        flash("Student deleted.")
        return redirect(url_for("students"))
    return render_template("delete.html", s=student)


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")