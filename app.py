import os
import sqlite3
import uuid
from contextlib import closing

from flask import Flask, jsonify, render_template, request, session

from analyzer import analyze_email, analyze_url

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
                  MAX_CONTENT_LENGTH=32 * 1024, SESSION_COOKIE_SAMESITE="Strict")
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scores.db")

# (sender, subject, body, is_phishing, explanation). All addresses are fictional examples.
EMAILS = [
    ("alerts@paypa1-secure.xyz", "Account suspended", "Dear customer, verify your password within 24 hours: http://paypa1-secure.xyz/login", True, "Look-alike domain (1 for l), urgency and a password request."),
    ("library@college.example", "Book due Friday", "Hi Asha, 'Networks' is due on Friday. You can renew it at the desk.", False, "Expected, specific, and asks for no secrets or clicks."),
    ("hr@company-payroll.example", "Salary revision", "Open the attached file immediately and sign in with your password.", True, "Urgency plus a sign-in request from an attachment."),
    ("team@project.example", "Meeting notes", "Notes from today are in our usual shared folder. See you Monday.", False, "Normal context with no pressure."),
    ("prize@lucky-draw.top", "You have won!", "You've won a reward. Pay a small processing fee and share your OTP.", True, "Unexpected prize, fee and OTP request."),
    ("boss.office@freemail.example", "Quick favour", "I'm in a meeting. Buy gift cards now and send me the codes. Don't call.", True, "Impersonation, secrecy and gift card payment."),
]


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


with closing(db()) as con, con:
    con.execute("CREATE TABLE IF NOT EXISTS scores (id INTEGER PRIMARY KEY, user TEXT, "
                "score INTEGER, total INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP)")


def payload():
    data = request.get_json(silent=True)  # JSON only, which blocks plain cross-site forms
    if not isinstance(data, dict):
        raise ValueError("Send a JSON object.")
    return data


@app.errorhandler(ValueError)
def bad_input(error):
    return jsonify(error=str(error)), 400


@app.after_request
def secure_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/")
def index():
    session.setdefault("user", uuid.uuid4().hex)
    return render_template("index.html")


@app.get("/api/quiz")
def quiz():
    return jsonify([dict(zip(("sender", "subject", "body"), e[:3])) for e in EMAILS])


@app.post("/api/quiz")
def grade():
    answers = payload().get("answers")
    if not isinstance(answers, list) or len(answers) != len(EMAILS) or not all(isinstance(a, bool) for a in answers):
        raise ValueError("Answer every question.")
    review = [{"correct": a == e[3], "why": e[4]} for a, e in zip(answers, EMAILS)]
    score = sum(r["correct"] for r in review)
    with closing(db()) as con, con:
        con.execute("INSERT INTO scores (user, score, total) VALUES (?, ?, ?)",
                    (session.setdefault("user", uuid.uuid4().hex), score, len(EMAILS)))
    return jsonify(score=score, total=len(EMAILS), review=review)


@app.get("/api/scores")
def scores():
    with closing(db()) as con:
        rows = con.execute("SELECT score, total, created FROM scores WHERE user = ? ORDER BY id DESC",
                           (session.get("user", ""),)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/url")
def check_url():
    return jsonify(analyze_url(str(payload().get("url", ""))))


@app.post("/api/email")
def check_email():
    d = payload()
    return jsonify(analyze_email(*(str(d.get(k, ""))[:10000] for k in ("sender", "subject", "body"))))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
