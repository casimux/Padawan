"""Serve Carnal Calibration with Python 3.9+ and no external dependencies."""
import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile


HTML = Path(__file__).with_name("index.html")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
MAX_BODY = 128 * 1024
ANSWERS = ("yes", "maybe", "no")
SESSION_SCHEMA = """
    CREATE TABLE IF NOT EXISTS sessions (
        owner TEXT PRIMARY KEY,
        guest TEXT NOT NULL UNIQUE,
        invite TEXT,
        questions TEXT NOT NULL,
        owner_answers TEXT,
        guest_answers TEXT,
        matches TEXT
    )
"""


def digest(token):
    return sha256(token.encode("ascii")).hexdigest()


def question_bank():
    html = HTML.read_text(encoding="utf-8")
    match = re.search(r'<script type="application/json" id="question-bank">(.*?)</script>', html, re.S)
    return json.loads(match.group(1))


class Sessions:
    def __init__(self, path):
        self.path = path
        with self.database() as db:
            db.execute("BEGIN IMMEDIATE")
            columns = {column["name"] for column in db.execute("PRAGMA table_info(sessions)")}
            if "expires" in columns:
                # Preserve all existing links, including rows past the old deadline.
                db.execute("ALTER TABLE sessions RENAME TO sessions_with_expiry")
                db.execute(SESSION_SCHEMA)
                db.execute("""
                    INSERT INTO sessions (owner, guest, invite, questions, owner_answers, guest_answers, matches)
                    SELECT owner, guest, invite, questions, owner_answers, guest_answers, matches
                    FROM sessions_with_expiry
                """)
                db.execute("DROP TABLE sessions_with_expiry")
            else:
                db.execute(SESSION_SCHEMA)

    @contextmanager
    def database(self):
        with closing(sqlite3.connect(self.path, isolation_level="IMMEDIATE")) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA secure_delete = ON")
            yield db

    def create(self):
        owner = secrets.token_urlsafe(32)
        guest = secrets.token_urlsafe(32)
        questions = question_bank()
        with self.database() as db:
            db.execute(
                "INSERT INTO sessions (owner, guest, invite, questions) VALUES (?, ?, ?, ?)",
                (digest(owner), digest(guest), guest, json.dumps(questions)),
            )
        return {"token": owner}

    def access(self, token, answers=None, section=None, revision=0, reset=False, reset_all=False):
        hashed = digest(token)
        with self.database() as db:
            if answers is not None or reset:
                db.execute("BEGIN IMMEDIATE")
            session = db.execute(
                "SELECT * FROM sessions WHERE owner = ? OR guest = ?", (hashed, hashed),
            ).fetchone()
            if session is None:
                raise RequestError(404, "Ce lien est invalide.")

            questions = json.loads(session["questions"])
            sections = {}
            for question in questions:
                sections.setdefault(question["category"], []).append(question["id"])
            if section is not None and (not isinstance(section, str) or section not in sections):
                raise RequestError(400, "Cette section est inconnue.")

            is_owner = hashed == session["owner"]
            owner = self.read_participant(session["owner_answers"], sections)
            guest = self.read_participant(session["guest_answers"], sections)
            own, other = (owner, guest) if is_owner else (guest, owner)
            matches = json.loads(session["matches"] or "{}")
            if isinstance(matches, list):
                # Older sessions stored one list for the completed questionnaire.
                previous_matches = set(matches)
                matches = {
                    category: [qid for qid in ids if qid in previous_matches]
                    for category, ids in sections.items()
                }

            if reset:
                if reset_all and is_owner:
                    raise RequestError(403, "Seul le lien de Padawan permet cette réinitialisation.")
                categories = sections if section is None else [section]
                for category in categories:
                    for participant in (own, other) if reset_all else (own,):
                        participant["accepted"].pop(category, None)
                        revisions = participant["revisions"]
                        revisions[category] = revisions.get(category, 0) + 1
                    matches.pop(category, None)
            elif answers is not None:
                submitted = sections if section is None else {section: sections[section]}
                self.validate_answers(answers, [qid for ids in submitted.values() for qid in ids])
                for category, ids in submitted.items():
                    if revision != own["revisions"].get(category, 0):
                        raise RequestError(409, "Cette section a été réinitialisée. Reprends-la avec les réponses à jour.")
                    if category in matches or category in own["accepted"]:
                        continue
                    accepted = [qid for qid in ids if answers[qid] != "no"]
                    own["accepted"][category] = accepted
                    if category in other["accepted"]:
                        shared = set(other["accepted"][category])
                        matches[category] = [qid for qid in accepted if qid in shared]

            if answers is not None or reset:
                db.execute(
                    "UPDATE sessions SET owner_answers = ?, guest_answers = ?, matches = ? WHERE owner = ?",
                    (json.dumps(owner), json.dumps(guest), json.dumps(matches), session["owner"]),
                )

            progress = {
                category: {
                    "answered": category in matches or category in own["accepted"],
                    "matches": matches.get(category),
                    "revision": own["revisions"].get(category, 0),
                    "legacy": category in matches and (
                        category not in own["accepted"] or category not in other["accepted"]
                    ),
                }
                for category in sections
            }
            all_matched = len(matches) == len(sections)
            return {
                "questions": questions,
                "participant": 1 if is_owner else 2,
                "sections": progress,
                "invite": session["invite"] if is_owner and not all_matched else None,
                # Whole-quiz fields still used by older tabs.
                "answered": all(entry["answered"] for entry in progress.values()),
                "matches": [qid for category in sections for qid in matches[category]] if all_matched else None,
            }

    @staticmethod
    def read_participant(value, sections):
        stored = json.loads(value or "{}")
        if "accepted" in stored:
            return stored
        return {
            "accepted": {
                category: [qid for qid in ids if stored[qid] != "no"]
                for category, ids in sections.items()
                if all(qid in stored for qid in ids)
            },
            "revisions": {},
        }

    @staticmethod
    def validate_answers(answers, ids):
        if set(answers) != set(ids) or any(value not in ANSWERS for value in answers.values()):
            raise RequestError(400, "Choisis une réponse pour chaque question de la section.")


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def log_message(self, *_):
        # Do not log request metadata from this application.
        pass

    def send_content(self, value, content_type, status=200, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(value)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(value)

    def send_json(self, value, status=200):
        self.send_content(json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)

    def read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "Format de requête invalide.")
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise RequestError(400, "Requête invalide.") from None
        if not 0 < size <= MAX_BODY:
            raise RequestError(400, "Taille de requête invalide.")
        try:
            data = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            raise RequestError(400, "Requête invalide.") from None
        if not isinstance(data, dict):
            raise RequestError(400, "Requête invalide.")
        return data

    def session_token(self):
        bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if not TOKEN.fullmatch(bearer):
            raise RequestError(404, "Ce lien est invalide.")
        return bearer

    def handle_route(self):
        route = urlsplit(self.path).path
        if self.command in ("GET", "HEAD"):
            if route in ("/", "/index.html"):
                self.send_content(HTML.read_bytes(), "text/html; charset=utf-8")
                return
            if route == "/sources.zip":
                archive = io.BytesIO()
                with ZipFile(archive, "w", ZIP_DEFLATED) as files:
                    files.write(HTML, "index.html")
                    files.write(Path(__file__), "server.py")
                self.send_content(archive.getvalue(), "application/zip", filename="carnal-calibration.zip")
                return
            if route == "/api/session" and self.command == "GET":
                self.send_json(self.server.sessions.access(self.session_token()))
                return
        if self.command == "POST":
            if route == "/api/create":
                self.read_json()
                self.send_json(self.server.sessions.create(), 201)
                return
            if route == "/api/session":
                token = self.session_token()
                payload = self.read_json()
                answers = payload.get("answers")
                if not isinstance(answers, dict):
                    raise RequestError(400, "Réponses invalides.")
                revision = payload.get("revision", 0)
                if type(revision) is not int or revision < 0:
                    raise RequestError(400, "Révision invalide.")
                self.send_json(self.server.sessions.access(token, answers, payload.get("section"), revision))
                return
            if route == "/api/reset":
                token = self.session_token()
                payload = self.read_json()
                scope = payload.get("scope")
                if scope not in ("mine", "duo") or (scope == "duo" and payload.get("section") is not None):
                    raise RequestError(400, "Réinitialisation invalide.")
                self.send_json(self.server.sessions.access(
                    token, section=payload.get("section"), reset=True, reset_all=scope == "duo",
                ))
                return
        raise RequestError(404, "Page introuvable.")

    def do_GET(self):
        try:
            self.handle_route()
        except RequestError as error:
            self.send_json({"error": str(error)}, error.status)
        except (ConnectionError, TimeoutError):
            pass
        except sqlite3.Error:
            self.send_json({"error": "Le serveur est occupé. Réessaie dans un instant."}, 503)

    do_HEAD = do_GET
    do_POST = do_GET


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--db", type=Path, default=Path(".carnal-calibration.sqlite3"))
    options = parser.parse_args()
    os.umask(0o077)
    sessions = Sessions(options.db)
    with ThreadingHTTPServer((options.host, options.port), Handler) as server:
        server.sessions = sessions
        print(f"Carnal Calibration — http://{options.host}:{options.port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
