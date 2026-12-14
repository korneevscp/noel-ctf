import base64
import hashlib
import json
import logging
import os
import re
import secrets
import io
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from functools import wraps

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_file, send_from_directory, session, url_for
from PIL import Image, ImageOps, PngImagePlugin
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.environ.get("DATA_DIR") or os.path.join(BASE, "instance")

FILES_DIR = os.path.join(BASE, "challenge_files")

LOGO_DIR = os.path.join(DATA_DIR, "logos")

LOGO_PENDING_DIR = os.path.join(LOGO_DIR, "pending")

os.makedirs(LOGO_PENDING_DIR, exist_ok=True)

os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "ctf.sqlite3")

SUBMIT_LIMIT = int(os.environ.get("SUBMIT_LIMIT_PER_MIN", "10"))

DEFAULT_LOGO = "⛄"

LOGO_MAX_BYTES = 256 * 1024

LOGO_SIZE = 128

LOGO_FORMATS = {"PNG", "JPEG", "GIF", "WEBP"}

LOGO_NAME_RE = re.compile(r"^[0-9a-f]{32}\.png$")

VT_API = "https://www.virustotal.com/api/v3"

VT_POLL_SECONDS = 15

VT_POLL_TRIES = 8

Image.MAX_IMAGE_PIXELS = 4_000_000

ORGA_LIMIT = 5

ORGA_MIN_PASSWORD = 12

ORGA_WINDOW = 600

TEAM_RE = re.compile(r"^[\w\- .'éèêàùçâîôûëïüÉÈÀÇ]{2,24}$")

from challenges import CHALLENGES

BY_ID = {c["id"]: c for c in CHALLENGES}

BY_SLUG = {c["slug"]: c for c in CHALLENGES}

POINTS_SQL = "CASE challenge_id " + " ".join(f"WHEN {c['id']} THEN {int(c['points'])}" for c in CHALLENGES) + " ELSE 0 END"


def load_secrets():
    raw = os.environ.get("CTF_SECRETS")

    if raw:
        return json.loads(raw)

    for path in (os.environ.get("CTF_SECRETS_FILE"), os.path.join(DATA_DIR, "secrets.json"), os.path.join(BASE, "orga", "secrets.json")):
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8-sig") as fh:
                return json.load(fh)

    return {"flags": {}, "fragments": {}, "decoys": {}}


SECRETS = load_secrets()

FLAGS = {int(k) if k.isdigit() else k: v for k, v in SECRETS.get("flags", {}).items()}

if "egg" in FLAGS:
    FLAGS[7] = FLAGS.pop("egg")

FRAGMENTS = {int(k): v for k, v in SECRETS.get("fragments", {}).items()}

DECOYS = {int(k): [d.casefold() for d in v] for k, v in SECRETS.get("decoys", {}).items()}

HONEYPOTS = {7 if k == "egg" else int(k): v for k, v in SECRETS.get("honeypots", {}).items()}

HONEYPOT_LOOKUP = {v.casefold(): k for k, v in HONEYPOTS.items()}

FAST_SOLVE = {"Facile": 45, "Moyen": 120, "Difficile": 180, "Final": 60}

HINTS = {7 if k == "egg" else int(k): v for k, v in SECRETS.get("hints", {}).items()}

SOLUTIONS = {7 if k == "egg" else int(k): v for k, v in SECRETS.get("solutions", {}).items()}


def prepare_letter_challenge():
    """Replace the accidental plaintext flag in lettre.png with a short metadata puzzle."""
    flag = FLAGS.get(1)
    path = os.path.join(FILES_DIR, "lettre.png")
    if not flag or not os.path.isfile(path):
        return

    try:
        with Image.open(path) as source:
            if source.info.get("AuroreMetadataVersion") == "2":
                return
            image = source.copy().convert("RGBA")

        # Three numbered fragments are shuffled across metadata fields.
        # Each value is Base64 of its fragment written backwards.
        size = (len(flag) + 2) // 3
        parts = [flag[i:i + size] for i in range(0, len(flag), size)]
        while len(parts) < 3:
            parts.append("")
        fields = [
            ("Author", 3, parts[2]),
            ("Title", 1, parts[0]),
            ("Description", 2, parts[1]),
        ]

        metadata = PngImagePlugin.PngInfo()
        metadata.add_text("Author", f"Lutin #7 | 03 | {base64.b64encode(parts[2][::-1].encode()).decode()}")
        metadata.add_text("Title", f"Inventaire du traîneau | 01 | {base64.b64encode(parts[0][::-1].encode()).decode()}")
        metadata.add_text("Description", f"Note de maintenance | 02 | {base64.b64encode(parts[1][::-1].encode()).decode()}")
        metadata.add_text(
            "Comment",
            "Trois champs contiennent chacun un morceau. "
            "Utilise les nombres pour retrouver l'ordre, décode chaque morceau en Base64, "
            "puis remets les caractères de chaque morceau dans le bon sens."
        )
        metadata.add_text("Copyright", "Atelier du Pôle Nord — inventaire 3301")
        metadata.add_text("AuroreMetadataVersion", "2")
        metadata.add_text("Software", "Opération Aurore — inventaire 3301")

        temporary = path + ".tmp"
        image.save(temporary, format="PNG", pnginfo=metadata, optimize=True)
        os.replace(temporary, path)
    except Exception:
        logging.exception("Impossible de préparer les métadonnées de lettre.png")


prepare_letter_challenge()

TZ_NAME = os.environ.get("CTF_TZ", "Europe/Paris")


def local_tz():
    try:
        return ZoneInfo(TZ_NAME)

    except (ZoneInfoNotFoundError, ValueError):
        return datetime.now().astimezone().tzinfo


def load_secret_key():
    env = os.environ.get("FLASK_SECRET_KEY")

    if env and env != "CHANGE-ME":
        return env

    path = os.path.join(DATA_DIR, "secret_key")

    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)

        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))

    except FileExistsError:
        pass

    with open(path) as fh:
        return fh.read().strip()


app = Flask(__name__)

if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)


def parse_time(name):
    value = os.environ.get(name, "").strip()

    if not value:
        return None

    dt = datetime.fromisoformat(value)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt


def ctf_state():
    now = datetime.now(timezone.utc)

    start = parse_time("CTF_START")

    end = parse_time("CTF_END")

    if start and now < start:
        return "avant", start, end

    if end and now >= end:
        return "fini", start, end

    return "en_cours", start, end


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)

    conn.row_factory = sqlite3.Row

    return conn


def init_db():
    with db() as con:
        con.execute("PRAGMA journal_mode=WAL")

        con.execute("""CREATE TABLE IF NOT EXISTS teams (
            name TEXT PRIMARY KEY COLLATE NOCASE,
            pw_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

        con.execute("""CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team TEXT NOT NULL COLLATE NOCASE,
            challenge_id INTEGER NOT NULL,
            submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(team, challenge_id))""")

        con.execute("""CREATE TABLE IF NOT EXISTS attempts (
            scope TEXT NOT NULL,
            at REAL NOT NULL)""")

        con.execute("CREATE INDEX IF NOT EXISTS idx_attempts ON attempts(scope, at)")

        cols = {r["name"] for r in con.execute("PRAGMA table_info(teams)")}

        if "nonce" not in cols:
            con.execute("ALTER TABLE teams ADD COLUMN nonce TEXT")

        if "logo_file" not in cols:
            con.execute("ALTER TABLE teams ADD COLUMN logo_file TEXT")

        if "logo_status" not in cols:
            con.execute("ALTER TABLE teams ADD COLUMN logo_status TEXT")

        con.execute("UPDATE teams SET nonce = lower(hex(randomblob(16))) WHERE nonce IS NULL")

        con.execute("""CREATE TABLE IF NOT EXISTS team_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team TEXT NOT NULL COLLATE NOCASE,
            pseudo TEXT NOT NULL COLLATE NOCASE,
            role TEXT NOT NULL DEFAULT 'member',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(team, pseudo))""")

        submission_cols = {r["name"] for r in con.execute("PRAGMA table_info(submissions)")}
        if "submitted_by" not in submission_cols:
            con.execute("ALTER TABLE submissions ADD COLUMN submitted_by TEXT")

        con.execute("""CREATE TABLE IF NOT EXISTS banned (
            name TEXT PRIMARY KEY COLLATE NOCASE,
            at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

        con.execute("""CREATE TABLE IF NOT EXISTS downloads (
            team TEXT NOT NULL COLLATE NOCASE,
            challenge_id INTEGER NOT NULL,
            at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(team, challenge_id))""")

        con.execute("""CREATE TABLE IF NOT EXISTS suspicions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team TEXT NOT NULL COLLATE NOCASE,
            kind TEXT NOT NULL,
            detail TEXT NOT NULL,
            at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")


init_db()


def throttled(scope, limit, window):
    now = time.time()

    con = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)

    try:
        con.execute("BEGIN IMMEDIATE")

        con.execute("DELETE FROM attempts WHERE at < ?", (now - 3600,))

        count = con.execute("SELECT COUNT(*) FROM attempts WHERE scope=? AND at>?", (scope, now - window)).fetchone()[0]

        if count >= limit:
            con.execute("COMMIT")

            return True

        con.execute("INSERT INTO attempts(scope, at) VALUES (?,?)", (scope, now))

        con.execute("COMMIT")

    finally:
        con.close()

    return False


def any_throttled(*rules):
    return any([throttled(scope, limit, window) for scope, limit, window in rules])


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)

    return session["csrf"]


@app.before_request
def check_csrf():
    if request.endpoint in ("team_create", "team_logo_upload"):
        request.max_content_length = LOGO_MAX_BYTES + 16 * 1024

    if request.method == "POST":
        sent = request.form.get("csrf", "")

        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Jeton CSRF invalide. Recharge la page.")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; media-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

    resp.headers["X-Content-Type-Options"] = "nosniff"

    resp.headers["Referrer-Policy"] = "same-origin"

    resp.headers["X-Frame-Options"] = "DENY"

    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    resp.headers["X-Krampus"] = "les lutins ne regardent jamais les en-tetes"

    return resp


def orga_password():
    return os.environ.get("ORGA_PASSWORD", "")


def orga_fingerprint():
    return hashlib.sha256(("orga|" + orga_password()).encode()).hexdigest()[:32]


def orga_session_valid():
    value = session.get("orga")

    return isinstance(value, str) and len(orga_password()) >= ORGA_MIN_PASSWORD and secrets.compare_digest(value, orga_fingerprint())


def orga_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not orga_session_valid():
            return redirect(url_for("orga_login"))

        return fn(*args, **kwargs)

    return wrapped


def current_team():
    name = session.get("team")

    if not name:
        return None

    nonce = session.get("team_nonce", "")

    with db() as con:
        row = con.execute("SELECT name, nonce FROM teams WHERE name=?", (name,)).fetchone()

    if not row or not nonce or not secrets.compare_digest(nonce, row["nonce"] or ""):
        session.pop("team", None)
        session.pop("team_nonce", None)
        session.pop("member_id", None)
        return None

    member_id = session.get("member_id")
    if member_id:
        with db() as con:
            member = con.execute(
                "SELECT 1 FROM team_members WHERE id=? AND team=?",
                (member_id, row["name"]),
            ).fetchone()
        if not member:
            session.pop("team", None)
            session.pop("team_nonce", None)
            session.pop("member_id", None)
            return None

    return row["name"]


def current_member():
    team = current_team()
    member_id = session.get("member_id")
    if not team or not member_id:
        return None
    with db() as con:
        row = con.execute(
            "SELECT id, team, pseudo, role FROM team_members WHERE id=? AND team=?",
            (member_id, team),
        ).fetchone()
    if not row:
        session.pop("member_id", None)
        return None
    return dict(row)


def member_pseudo():
    member = current_member()
    return member["pseudo"] if member else ""


def is_team_owner():
    member = current_member()
    return bool(member and member["role"] == "owner")


def valid_pseudo(value):
    return bool(re.fullmatch(r"[\w .-]{2,20}", value or "", re.UNICODE))


def with_logo(row):
    clean = row.get("logo_status") in ("clean", "pending") and row.get("logo_file")

    row["logo_url"] = f"/logo/{row['logo_file']}" if clean else ""

    return row


def team_logo_url(name):
    if not name:
        return ""

    with db() as con:
        row = con.execute("SELECT logo_file, logo_status FROM teams WHERE name=?", (name,)).fetchone()

    return with_logo(dict(row))["logo_url"] if row else ""


def team_logo_status(name):
    if not name:
        return None

    with db() as con:
        row = con.execute("SELECT logo_status FROM teams WHERE name=?", (name,)).fetchone()

    return row["logo_status"] if row else None


def is_banned(name):
    with db() as con:
        return con.execute("SELECT 1 FROM banned WHERE name=?", (name,)).fetchone() is not None


def flag_suspect(team, kind, detail):
    with db() as con:
        con.execute("INSERT INTO suspicions(team, kind, detail) VALUES (?,?,?)", (team, kind, detail))


def delete_logo_files(token):
    if not token or not LOGO_NAME_RE.match(token):
        return

    for path in (os.path.join(LOGO_DIR, token), os.path.join(LOGO_PENDING_DIR, token[:-4] + ".bin")):
        try:
            os.remove(path)

        except OSError:
            pass


def sanitize_logo(data):
    try:
        probe = Image.open(io.BytesIO(data))

        if probe.format not in LOGO_FORMATS:
            return None

        probe.verify()

        img = Image.open(io.BytesIO(data))

        img.seek(0)

        img = ImageOps.exif_transpose(img).convert("RGBA")

        img = ImageOps.fit(img, (LOGO_SIZE, LOGO_SIZE), Image.LANCZOS)

        out = io.BytesIO()

        img.save(out, "PNG", optimize=True)

        return out.getvalue()

    except Exception:
        return None


def read_logo_upload():
    upload = request.files.get("logo")

    if upload is None or not upload.filename:
        return None

    raw = upload.stream.read(LOGO_MAX_BYTES + 1)

    if not raw or len(raw) > LOGO_MAX_BYTES:
        return False

    clean = sanitize_logo(raw)

    if clean is None:
        return False

    return {"original": raw, "png": clean}


def vt_request(method, path, key, body=None, content_type=None):
    headers = {"x-apikey": key, "accept": "application/json"}

    if content_type:
        headers["content-type"] = content_type

    req = urllib.request.Request(VT_API + path, data=body, headers=headers, method=method)

    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def vt_verdict(stats):
    total = sum(int(v) for v in (stats or {}).values())

    if not total:
        return None

    bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))

    return ("rejected", f"{bad} moteur(s) VirusTotal signalent le fichier") if bad else ("clean", "aucune détection")


def vt_scan(data):
    key = os.environ.get("VT_API_KEY", "").strip()

    if not key:
        return "error", "VT_API_KEY non configurée : logo non vérifié"

    sha = hashlib.sha256(data).hexdigest()

    try:
        try:
            known = vt_request("GET", f"/files/{sha}", key)

            verdict = vt_verdict(known["data"]["attributes"].get("last_analysis_stats"))

            if verdict:
                return verdict

        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise

        boundary = secrets.token_hex(16)

        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="logo.bin"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + data + f"\r\n--{boundary}--\r\n".encode()

        sent = vt_request("POST", "/files", key, body, f"multipart/form-data; boundary={boundary}")

        analysis_id = sent["data"]["id"]

        for _ in range(VT_POLL_TRIES):
            time.sleep(VT_POLL_SECONDS)

            result = vt_request("GET", f"/analyses/{analysis_id}", key)

            attrs = result["data"]["attributes"]

            if attrs.get("status") == "completed":
                return vt_verdict(attrs.get("stats")) or ("error", "analyse VirusTotal vide")

        return "error", "délai VirusTotal dépassé"

    except Exception as exc:
        return "error", f"erreur VirusTotal : {type(exc).__name__}"


def scan_logo(name, token):
    pending = os.path.join(LOGO_PENDING_DIR, token[:-4] + ".bin")

    try:
        with open(pending, "rb") as fh:
            original = fh.read()

    except OSError:
        return

    status, detail = vt_scan(original)

    # Une erreur réseau, une clé API absente ou un délai dépassé ne signifie
    # pas que le logo est malveillant : on conserve le PNG assaini et la source
    # en attente pour permettre une nouvelle analyse au prochain démarrage.
    if status == "error":
        return

    with db() as con:
        cur = con.execute("UPDATE teams SET logo_status=? WHERE name=? AND logo_file=? AND logo_status='pending'", (status, name, token))

    if not cur.rowcount:
        return

    try:
        os.remove(pending)

    except OSError:
        pass

    # Seul un verdict explicitement négatif retire le logo.
    if status == "rejected":
        try:
            os.remove(os.path.join(LOGO_DIR, token))

        except OSError:
            pass

        flag_suspect(name, "logo refusé", f"logo rejeté par VirusTotal : {detail}")


def start_scan(name, token):
    threading.Thread(target=scan_logo, args=(name, token), daemon=True).start()


def store_logo(name, logo):
    token = secrets.token_hex(16) + ".png"

    with open(os.path.join(LOGO_DIR, token), "wb") as fh:
        fh.write(logo["png"])

    with open(os.path.join(LOGO_PENDING_DIR, token[:-4] + ".bin"), "wb") as fh:
        fh.write(logo["original"])

    with db() as con:
        old = con.execute("SELECT logo_file FROM teams WHERE name=?", (name,)).fetchone()

        con.execute("UPDATE teams SET logo_file=?, logo_status='pending' WHERE name=?", (token, name))

    if old:
        delete_logo_files(old["logo_file"])

    start_scan(name, token)


def resume_pending_scans():
    with db() as con:
        rows = con.execute("SELECT name, logo_file FROM teams WHERE logo_status='pending' AND logo_file IS NOT NULL").fetchall()

    for row in rows:
        start_scan(row["name"], row["logo_file"])


def remove_team(name):
    with db() as con:
        old = con.execute("SELECT logo_file FROM teams WHERE name=?", (name,)).fetchone()

    if old:
        delete_logo_files(old["logo_file"])

    with db() as con:
        for table in ("submissions", "downloads", "suspicions"):
            con.execute(f"DELETE FROM {table} WHERE team=?", (name,))

        con.execute("DELETE FROM teams WHERE name=?", (name,))


def solved_by(team):
    if not team:
        return set()

    with db() as con:
        return {r["challenge_id"] for r in con.execute("SELECT challenge_id FROM submissions WHERE team=?", (team,))}


def is_unlocked(challenge, solved):
    return all(r in solved for r in challenge.get("requires", []))


def ranking(limit=None):
    sql = f"""SELECT s.team, COUNT(*) solved, SUM({POINTS_SQL}) points, MAX(s.submitted_at) last, MAX(t.logo_file) logo_file, MAX(t.logo_status) logo_status
        FROM submissions s LEFT JOIN teams t ON t.name = s.team
        GROUP BY s.team ORDER BY points DESC, last ASC"""

    if limit:
        sql += f" LIMIT {int(limit)}"

    with db() as con:
        return [with_logo(dict(r)) for r in con.execute(sql)]


def all_teams():
    with db() as con:
        return [with_logo(dict(r)) for r in con.execute(f"""SELECT t.name team, t.logo_file, t.logo_status, COUNT(s.challenge_id) solved,
            COALESCE(SUM(CASE WHEN s.challenge_id IS NULL THEN 0 ELSE {POINTS_SQL} END), 0) points
            FROM teams t LEFT JOIN submissions s ON s.team = t.name
            GROUP BY t.name ORDER BY points DESC, t.created_at ASC""")]


def first_bloods():
    with db() as con:
        rows = con.execute("""SELECT s.challenge_id, s.team FROM submissions s
            JOIN (SELECT challenge_id, MIN(id) mid FROM submissions GROUP BY challenge_id) f ON s.id=f.mid""")

        return {r["challenge_id"]: r["team"] for r in rows}


@app.context_processor
def common():
    state, start, end = ctf_state()

    return {
        "year": datetime.now().year,
        "orga_logged": orga_session_valid(),
        "csrf_token": csrf_token,
        "team": current_team(),
        "member_pseudo": member_pseudo,
        "team_owner": is_team_owner,
        "team_logo_url": team_logo_url,
        "team_logo_status": team_logo_status,
        "default_logo": DEFAULT_LOGO,
        "ctf_state": state,
        "ctf_start": start.isoformat() if start else "",
        "ctf_end": end.isoformat() if end else "",
    }


@app.route("/")
def index():
    team = current_team()

    solved = solved_by(team)

    visible = [c for c in CHALLENGES if not c.get("hidden")]

    fragments = [(c["id"], FRAGMENTS.get(c["id"]) if c["id"] in solved else None) for c in CHALLENGES if c["id"] in FRAGMENTS]

    return render_template(
        "index.html",
        challenges=visible,
        solved=solved,
        unlocked={c["id"]: is_unlocked(c, solved) for c in visible},
        bloods=first_bloods(),
        board=ranking(10),
        fragments=fragments,
    )


@app.route("/equipe", methods=["GET"])
def team_page():
    return render_template("team.html")


@app.route("/equipe/creer", methods=["POST"])
def team_create():
    name = request.form.get("team", "").strip()

    password = request.form.get("password", "")

    if not TEAM_RE.match(name):
        flash("Nom d'équipe invalide : 2 à 24 caractères (lettres, chiffres, espace, - _ . ').", "error")

        return redirect(url_for("team_page"))

    if len(password) < 6:
        flash("Mot de passe d'équipe : 6 caractères minimum.", "error")

        return redirect(url_for("team_page"))

    if request.form.get("rules") != "on":
        flash("Tu dois accepter les règles (sans IA) pour t'inscrire.", "error")

        return redirect(url_for("team_page"))

    if is_banned(name):
        flash("Ce nom d'équipe a été banni par l'orga.", "error")

        return redirect(url_for("team_page"))

    if any_throttled((f"create:{request.remote_addr}", 5, 600), ("create:*", 80, 600)):
        flash("Trop de créations d'équipes. Patiente quelques minutes.", "error")

        return redirect(url_for("team_page"))

    logo = read_logo_upload()

    if logo is False:
        flash("Logo refusé : envoie une image PNG, JPEG, GIF ou WebP de 256 Ko maximum.", "error")

        return redirect(url_for("team_page"))

    nonce = secrets.token_hex(16)
    requested_pseudo = request.form.get("pseudo", "").strip()
    if not valid_pseudo(requested_pseudo):
        requested_pseudo = ""

    # Création et premier membre dans une seule transaction. Si une ancienne
    # tentative a créé l'équipe sans son propriétaire, on répare cette équipe
    # après vérification de son mot de passe.
    try:
        with db() as con:
            existing = con.execute(
                "SELECT name, pw_hash, nonce FROM teams WHERE name=?",
                (name,)
            ).fetchone()

            if existing:
                if not check_password_hash(existing["pw_hash"], password):
                    flash("Ce nom d'équipe existe déjà. Rejoins-la avec son mot de passe.", "error")
                    return redirect(url_for("team_page"))

                owner = con.execute(
                    "SELECT id FROM team_members WHERE team=? AND role='owner' LIMIT 1",
                    (name,)
                ).fetchone()
                if owner:
                    flash("Cette équipe existe déjà. Rejoins-la avec son mot de passe.", "error")
                    return redirect(url_for("team_page"))

                nonce = existing["nonce"]
                flash("Ancienne création incomplète réparée : propriétaire ajouté.", "success")
            else:
                con.execute(
                    "INSERT INTO teams(name, pw_hash, nonce) VALUES (?,?,?)",
                    (name, generate_password_hash(password), nonce)
                )

            pseudo = requested_pseudo
            if not pseudo or con.execute(
                "SELECT 1 FROM team_members WHERE team=? AND pseudo=?",
                (name, pseudo)
            ).fetchone():
                pseudo = ""

            # Un pseudo résiduel peut subsister après une ancienne création
            # interrompue ; générer un pseudo libre au lieu de faire planter Flask.
            for _ in range(10):
                candidate = pseudo or ("Lutin-" + secrets.token_hex(3))
                try:
                    cur = con.execute(
                        "INSERT INTO team_members(team, pseudo, role) VALUES (?,?, 'owner')",
                        (name, candidate)
                    )
                    member_id = cur.lastrowid
                    pseudo = candidate
                    break
                except sqlite3.IntegrityError:
                    pseudo = ""
            else:
                raise RuntimeError("Impossible de générer un pseudo unique pour le propriétaire.")

    except sqlite3.IntegrityError:
        flash("Impossible de créer cette équipe : vérifie son nom et réessaie.", "error")
        return redirect(url_for("team_page"))

    session["team"] = name
    session["team_nonce"] = nonce
    session["member_id"] = member_id

    if logo:
        store_logo(name, logo)

        flash("Logo reçu et affiché immédiatement. Vérification VirusTotal en arrière-plan ; il sera retiré en cas de détection.", "success")

    flash(f"Équipe {name} enregistrée. Bienvenue dans l'Opération Aurore.", "success")

    return redirect(url_for("index"))


@app.route("/equipe/logo", methods=["POST"])
def team_logo_upload():
    name = current_team()

    if not name:
        flash("Connecte-toi à ton équipe avant d'envoyer un logo.", "error")

        return redirect(url_for("team_page"))

    if any_throttled((f"logo:{name.casefold()}", 3, 600), ("logo:*", 30, 600)):
        flash("Trop d'envois de logo. Patiente quelques minutes.", "error")

        return redirect(url_for("team_page"))

    logo = read_logo_upload()

    if not logo:
        flash("Logo refusé : envoie une image PNG, JPEG, GIF ou WebP de 256 Ko maximum.", "error")

        return redirect(url_for("team_page"))

    store_logo(name, logo)

    flash("Logo reçu et affiché immédiatement. Vérification VirusTotal en arrière-plan ; il sera retiré en cas de détection.", "success")

    return redirect(url_for("team_page"))


@app.route("/logo/<name>")
def team_logo_file(name):
    if not LOGO_NAME_RE.match(name):
        abort(404)

    with db() as con:
        row = con.execute("SELECT 1 FROM teams WHERE logo_file=? AND logo_status IN ('clean', 'pending')", (name,)).fetchone()

    if not row:
        abort(404)

    return send_from_directory(LOGO_DIR, name, mimetype="image/png", max_age=3600)


@app.route("/equipe/rejoindre", methods=["POST"])
def team_join():
    name = request.form.get("team", "").strip()

    password = request.form.get("password", "")

    if any_throttled((f"join:{request.remote_addr}", 10, 300), (f"join-team:{name.casefold()}", 20, 600)):
        flash("Trop de tentatives. Patiente quelques minutes.", "error")

        return redirect(url_for("team_page"))

    with db() as con:
        row = con.execute("SELECT name, pw_hash, nonce FROM teams WHERE name=?", (name,)).fetchone()

    if not row or not check_password_hash(row["pw_hash"], password):
        flash("Équipe ou mot de passe incorrect.", "error")

        return redirect(url_for("team_page"))

    pseudo = request.form.get("pseudo", "").strip() or ("Lutin-" + secrets.token_hex(2))
    if not valid_pseudo(pseudo):
        flash("Pseudo invalide : 2 à 20 caractères (lettres, chiffres, espace, point ou tiret).", "error")
        return redirect(url_for("team_page"))
    try:
        with db() as con:
            has_members = con.execute("SELECT 1 FROM team_members WHERE team=? LIMIT 1", (row["name"],)).fetchone()
            if con.execute("SELECT 1 FROM team_members WHERE team=? AND pseudo=?", (row["name"], pseudo)).fetchone():
                flash("Ce pseudo est déjà utilisé dans cette équipe.", "error")
                return redirect(url_for("team_page"))
            role = "owner" if not has_members else "member"
            cur = con.execute("INSERT INTO team_members(team, pseudo, role) VALUES (?,?,?)", (row["name"], pseudo, role))
            session["member_id"] = cur.lastrowid
    except sqlite3.IntegrityError:
        flash("Ce pseudo est déjà utilisé dans cette équipe.", "error")
        return redirect(url_for("team_page"))
    session["team"] = row["name"]
    session["team_nonce"] = row["nonce"]

    flash(f"Connecté à l'équipe {row['name']} sous le pseudo {pseudo}.", "success")

    return redirect(url_for("index"))


@app.route("/equipe/quitter", methods=["POST"])
def team_leave():
    member = current_member()
    if member:
        with db() as con:
            con.execute("DELETE FROM team_members WHERE id=? AND role!='owner'", (member["id"],))
            if member["role"] == "owner":
                next_owner = con.execute(
                    "SELECT id FROM team_members WHERE team=? ORDER BY created_at, id LIMIT 1",
                    (member["team"],),
                ).fetchone()
                if next_owner:
                    con.execute("UPDATE team_members SET role='owner' WHERE id=?", (next_owner["id"],))
                con.execute("DELETE FROM team_members WHERE id=?", (member["id"],))
    session.pop("team", None)
    session.pop("team_nonce", None)
    session.pop("member_id", None)
    return redirect(url_for("index"))


@app.route("/equipe/pseudo", methods=["POST"])
def team_pseudo_update():
    member = current_member()
    if not member:
        flash("Connecte-toi à ton équipe.", "error")
        return redirect(url_for("team_page"))
    pseudo = request.form.get("pseudo", "").strip()
    if not valid_pseudo(pseudo):
        flash("Pseudo invalide : 2 à 20 caractères (lettres, chiffres, espace, point ou tiret).", "error")
        return redirect(url_for("team_page"))
    try:
        with db() as con:
            con.execute("UPDATE team_members SET pseudo=? WHERE id=?", (pseudo, member["id"]))
    except sqlite3.IntegrityError:
        flash("Ce pseudo est déjà utilisé dans ton équipe.", "error")
        return redirect(url_for("team_page"))
    flash("Ton pseudo a été mis à jour.", "success")
    return redirect(url_for("team_page"))


@app.route("/equipe/config", methods=["GET", "POST"])
def team_config():
    team = current_team()
    if not team:
        return redirect(url_for("team_page"))
    if not is_team_owner():
        abort(403)
    if request.method == "POST":
        new_name = request.form.get("team", "").strip()
        if not TEAM_RE.match(new_name):
            flash("Nom d'équipe invalide : 2 à 24 caractères.", "error")
            return redirect(url_for("team_config"))
        try:
            with db() as con:
                con.execute("UPDATE teams SET name=? WHERE name=?", (new_name, team))
                for table in ("submissions", "downloads", "suspicions", "team_members"):
                    con.execute(f"UPDATE {table} SET team=? WHERE team=?", (new_name, team))
        except sqlite3.IntegrityError:
            flash("Ce nom d'équipe est déjà utilisé.", "error")
            return redirect(url_for("team_config"))
        session["team"] = new_name
        flash("Configuration du groupe enregistrée.", "success")
        return redirect(url_for("team_config"))
    with db() as con:
        members = [dict(r) for r in con.execute(
            "SELECT id, pseudo, role, created_at FROM team_members WHERE team=? ORDER BY role DESC, created_at",
            (team,),
        )]
    return render_template("team_config.html", members=members)


@app.route("/equipe/membre/retirer/<int:member_id>", methods=["POST"])
def team_member_remove(member_id):
    team = current_team()
    if not team or not is_team_owner():
        abort(403)
    if session.get("member_id") == member_id:
        flash("Le créateur ne peut pas se retirer lui-même.", "error")
        return redirect(url_for("team_config"))
    with db() as con:
        con.execute("DELETE FROM team_members WHERE id=? AND team=? AND role!='owner'", (member_id, team))
    flash("Membre retiré du groupe.", "success")
    return redirect(url_for("team_config"))


@app.route("/equipe/historique")
def team_history():
    team = current_team()
    if not team or not current_member():
        return redirect(url_for("team_page"))
    with db() as con:
        rows = con.execute(
            "SELECT challenge_id, submitted_by, submitted_at FROM submissions WHERE team=? ORDER BY submitted_at DESC, id DESC",
            (team,),
        ).fetchall()
    history = []
    for row in rows:
        item = BY_ID.get(row["challenge_id"])
        if item:
            history.append({
                "id": row["challenge_id"],
                "title": "Épreuve secrète" if item.get("hidden") else item["title"],
                "pseudo": row["submitted_by"] or "Membre historique",
                "at": to_local(row["submitted_at"]),
                "points": item["points"],
            })
    return render_template("team_history.html", history=history, team_name=team)


@app.route("/challenge/<slug>")
def challenge(slug):
    item = BY_SLUG.get(slug)

    if not item or item.get("hidden"):
        abort(404)

    team = current_team()

    solved = solved_by(team)

    return render_template(
        "challenge.html",
        canary=HONEYPOTS.get(item["id"]),
        c=item,
        solved=item["id"] in solved,
        unlocked=is_unlocked(item, solved),
        fragment=FRAGMENTS.get(item["id"]) if item["id"] in solved else None,
        collected=[FRAGMENTS.get(i) if i in solved else None for i in sorted(FRAGMENTS)],
        blood=first_bloods().get(item["id"]),
    )


@app.route("/submit/<int:challenge_id>", methods=["POST"])
def submit(challenge_id):
    item = BY_ID.get(challenge_id)

    if not item:
        abort(404)

    back = url_for("krampus") if item.get("hidden") else url_for("challenge", slug=item["slug"])

    state, _, _ = ctf_state()

    if state != "en_cours":
        flash("Les soumissions sont fermées." if state == "fini" else "Le CTF n'a pas encore commencé.", "error")

        return redirect(back)

    team = current_team()

    if not team or not current_member():
        flash("Crée ou rejoins une équipe avec un pseudo pour soumettre un flag.", "error")
        return redirect(url_for("team_page"))

    if not is_unlocked(item, solved_by(team)):
        flash("Ce coffre reste scellé tant que tous les fragments ne sont pas réunis.", "error")

        return redirect(back)

    if throttled(f"submit:{team.casefold()}", SUBMIT_LIMIT, 60):
        flash(f"Krampus a détecté du bruteforce : max {SUBMIT_LIMIT} essais par minute.", "error")

        return redirect(back)

    answer = request.form.get("flag", "").strip()[:200]

    if answer.casefold() in HONEYPOT_LOOKUP:
        flag_suspect(team, "pot de miel", f"a soumis le faux flag IA de l'épreuve {HONEYPOT_LOOKUP[answer.casefold()]} sur l'épreuve {challenge_id} : {answer}")

        flash("Flag incorrect. Le système reste verrouillé.", "error")

        return redirect(back)

    expected = FLAGS.get(challenge_id)

    if not expected:
        flash("Flag non configuré côté serveur : préviens l'orga.", "error")

        return redirect(back)

    if secrets.compare_digest(answer.casefold().encode(), expected.casefold().encode()):
        with db() as con:
            cur = con.execute("INSERT OR IGNORE INTO submissions(team, challenge_id, submitted_by) VALUES (?,?,?)", (team, challenge_id, member_pseudo() or "Membre"))

        if cur.rowcount:
            check_speed(team, item)

        if cur.rowcount and first_bloods().get(challenge_id, "").casefold() == team.casefold():
            flash("FIRST BLOOD 🩸 Ton équipe est la première à casser cette épreuve.", "blood")

        flash("Flag accepté. Transmission déchiffrée.", "success")

        if challenge_id in FRAGMENTS:
            flash(f"Fragment de clé récupéré : {FRAGMENTS[challenge_id]}", "fragment")

    elif answer.casefold() in DECOYS.get(challenge_id, []):
        flash("Leurre de Krampus. Ce flag est révoqué depuis longtemps… cherche encore.", "decoy")

    else:
        flash("Flag incorrect. Le système reste verrouillé.", "error")

    return redirect(back)


@app.route("/files/<path:filename>")
def download(filename):
    item = next((c for c in CHALLENGES if c["file"] == filename), None)

    if not item:
        abort(404)

    state, _, _ = ctf_state()

    if state == "avant":
        abort(403)

    team = current_team()

    if team:
        with db() as con:
            con.execute("INSERT OR IGNORE INTO downloads(team, challenge_id) VALUES (?,?)", (team, item["id"]))

    return send_from_directory(FILES_DIR, filename, as_attachment=True)


def check_speed(team, item):
    limit = FAST_SOLVE.get(item["difficulty"])

    if not limit:
        return

    with db() as con:
        row = con.execute("""SELECT (julianday(s.submitted_at) - julianday(d.at)) * 86400 AS secs
            FROM submissions s LEFT JOIN downloads d ON d.team=s.team AND d.challenge_id=s.challenge_id
            WHERE s.team=? AND s.challenge_id=?""", (team, item["id"])).fetchone()

    if row["secs"] is None:
        flag_suspect(team, "sans téléchargement", f"épreuve {item['id']} validée sans avoir téléchargé le fichier depuis cette équipe")

    elif row["secs"] < limit:
        flag_suspect(team, "trop rapide", f"épreuve {item['id']} ({item['difficulty']}) résolue en {int(row['secs'])} s après le téléchargement (seuil {limit} s)")


@app.route("/classement")
def scoreboard():
    return render_template("scoreboard.html", board=ranking(), challenges=[c for c in CHALLENGES if not c.get("hidden")], bloods=first_bloods())


@app.route("/api/feed")
def feed():
    since = request.args.get("since", 0, type=int)

    with db() as con:
        rows = con.execute("SELECT id, team, challenge_id, submitted_at FROM submissions WHERE id>? ORDER BY id DESC LIMIT 20", (since,)).fetchall()

    bloods = first_bloods()

    events = [
        {
            "id": r["id"],
            "team": r["team"],
            "title": "???" if BY_ID[r["challenge_id"]].get("hidden") else BY_ID[r["challenge_id"]]["title"],
            "blood": bloods.get(r["challenge_id"], "").casefold() == r["team"].casefold(),
            "at": r["submitted_at"],
        }
        for r in rows
        if r["challenge_id"] in BY_ID
    ]

    return jsonify({"events": events[::-1], "ranking": ranking(10)})


@app.route("/robots.txt")
def robots():
    body = "User-agent: *\nDisallow: /orga\nDisallow: /krampus\n"

    return app.response_class(body, mimetype="text/plain")


@app.route("/krampus")
def krampus():
    team = current_team()

    flag = FLAGS.get(7, "")

    hidden = base64.b64encode(flag[::-1].encode()).decode() if flag else ""

    return render_template("krampus.html", hidden=hidden, solved=7 in solved_by(team), lore=BY_ID[7]["lore"])


def to_local(value):
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc).astimezone(local_tz()).strftime("%d/%m %H:%M:%S")


@app.route("/orga", methods=["GET", "POST"])
def orga_login():
    if orga_session_valid():
        return redirect(url_for("orga_dashboard"))

    if request.method == "POST":
        if len(orga_password()) < ORGA_MIN_PASSWORD:
            flash(f"Connexion orga désactivée : ORGA_PASSWORD doit faire au moins {ORGA_MIN_PASSWORD} caractères.", "error")

            return render_template("orga_login.html"), 403

        if throttled(f"orga:{request.remote_addr}", ORGA_LIMIT, ORGA_WINDOW):
            flash("Trop de tentatives. Réessaie dans 10 minutes.", "error")

            return render_template("orga_login.html"), 429

        user = os.environ.get("ORGA_USERNAME", "orga-ctf")

        password = os.environ.get("ORGA_PASSWORD", "")

        ok_user = secrets.compare_digest(request.form.get("username", "").encode(), user.encode())

        ok_pw = secrets.compare_digest(request.form.get("password", "").encode(), password.encode())

        if password and password != "CHANGE-ME-BEFORE-DEPLOY" and ok_user and ok_pw:
            session.clear()

            session["orga"] = orga_fingerprint()

            return redirect(url_for("orga_dashboard"))

        flash("Identifiants incorrects (ou ORGA_PASSWORD non configuré).", "error")

    return render_template("orga_login.html")


@app.route("/orga/dashboard")
@orga_required
def orga_dashboard():
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]

        teams = con.execute("SELECT COUNT(*) FROM teams").fetchone()[0]

        rows = con.execute("SELECT team, challenge_id, submitted_at FROM submissions ORDER BY id").fetchall()

        sus = con.execute("SELECT team, kind, detail, at FROM suspicions ORDER BY id DESC").fetchall()

        bans = con.execute("SELECT name, at FROM banned ORDER BY at DESC").fetchall()

    finders = {}

    solved_map = {}

    for r in rows:
        finders.setdefault(r["challenge_id"], []).append({"team": r["team"], "at": to_local(r["submitted_at"]), "first": not finders.get(r["challenge_id"])})

        solved_map.setdefault(r["team"].casefold(), set()).add(r["challenge_id"])

    missing = [c["id"] for c in CHALLENGES if c["id"] not in FLAGS]

    return render_template(
        "orga.html",
        challenges=CHALLENGES,
        flags=FLAGS,
        fragments=FRAGMENTS,
        board=all_teams(),
        total=total,
        teams=teams,
        finders=finders,
        solved_map=solved_map,
        solutions=SOLUTIONS,
        hints=HINTS,
        suspicions=[dict(r, at=to_local(r["at"])) for r in sus],
        suspects={r["team"].casefold() for r in sus},
        bans=[dict(r, at=to_local(r["at"])) for r in bans],
        honeypots=HONEYPOTS,
        missing=missing,
        fast_solve=FAST_SOLVE,
    )


@app.route("/orga/equipe/expulser", methods=["POST"])
@orga_required
def orga_kick_team():
    name = request.form.get("team", "")

    ban = request.form.get("ban") == "1"

    remove_team(name)

    if ban:
        with db() as con:
            con.execute("INSERT OR IGNORE INTO banned(name) VALUES (?)", (name,))

    flash(f"Équipe {name} {'bannie' if ban else 'expulsée'} : points supprimés, membres déconnectés.", "success")

    return redirect(url_for("orga_dashboard"))


@app.route("/orga/equipe/debannir", methods=["POST"])
@orga_required
def orga_unban_team():
    name = request.form.get("team", "")

    with db() as con:
        con.execute("DELETE FROM banned WHERE name=?", (name,))

    flash(f"{name} peut de nouveau s'inscrire.", "success")

    return redirect(url_for("orga_dashboard"))


@app.route("/orga/sauvegarde")
@orga_required
def orga_backup():
    path = os.path.join(DATA_DIR, "sauvegarde.sqlite3")

    with db() as src, sqlite3.connect(path) as dst:
        src.backup(dst)

    stamp = datetime.now().strftime("%Y%m%d-%H%M")

    return send_file(path, as_attachment=True, download_name=f"ctf-sauvegarde-{stamp}.sqlite3")


@app.route("/orga/logout", methods=["POST"])
def orga_logout():
    session.pop("orga", None)

    return redirect(url_for("index"))


error_log = logging.FileHandler(os.path.join(DATA_DIR, "errors.log"), encoding="utf-8")

error_log.setLevel(logging.ERROR)

error_log.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))

app.logger.addHandler(error_log)


@app.errorhandler(500)
def server_error(_):
    return render_template("error.html", code=500, msg="Krampus a fait planter le serveur. L'orga trouvera le détail dans instance/errors.log."), 500


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, msg="Ce fichier a été effacé par Krampus."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, msg=getattr(e, "description", "Requête invalide.")), 400


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, msg="Accès refusé. Le CTF n'a peut-être pas encore commencé."), 403


resume_pending_scans()


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)
