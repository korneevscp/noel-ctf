import base64
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from functools import wraps

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.environ.get("DATA_DIR") or os.path.join(BASE, "instance")

FILES_DIR = os.path.join(BASE, "challenge_files")

os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "ctf.sqlite3")

SUBMIT_LIMIT = int(os.environ.get("SUBMIT_LIMIT_PER_MIN", "10"))

ORGA_LIMIT = 5

ORGA_WINDOW = 600

TEAM_RE = re.compile(r"^[\w\- .'éèêàùçâîôûëïüÉÈÀÇ]{2,24}$")

CHALLENGES = [
    {
        "id": 1,
        "slug": "la-lettre-du-pere-noel",
        "title": "La lettre du Père Noël",
        "category": "Métadonnées",
        "difficulty": "Facile",
        "points": 100,
        "story": "Avant la coupure, le lutin n°7 a glissé une lettre dans le traîneau. L'image est banale. Le fichier, lui, en dit plus que ce qu'on voit.",
        "hint": "Ton visionneuse d'image n'affiche pas tout. Les PNG peuvent transporter des champs texte : regarde du côté de exiftool.",
        "file": "lettre.png",
        "tools": "exiftool, strings",
        "lore": "LOG lutin#7 — 23:14 — « Krampus est entré par le réseau des jouets connectés. Je cache les morceaux de la clé du coffre dans nos fichiers. Il ne lit jamais les métadonnées. »",
    },
    {
        "id": 2,
        "slug": "le-message-des-lutins",
        "title": "Le message des lutins",
        "category": "Encodage",
        "difficulty": "Facile",
        "points": 150,
        "story": "Une note des lutins, emballée comme un cadeau : plusieurs couches de papier, aucune serrure. Il faut juste déballer dans le bon ordre.",
        "hint": "Trois couches. Identifie l'alphabet de chaque couche (A-Z2-7 ? A-Za-z0-9+/ ?). CyberChef et sa recette « Magic » sont tes amis.",
        "file": "message.txt",
        "tools": "CyberChef, base64, base32",
        "lore": "LOG lutin#3 — 23:19 — « On a emballé le message trois fois. Krampus déteste ouvrir les cadeaux, il préfère les voler. »",
    },
    {
        "id": 3,
        "slug": "la-boule-de-neige",
        "title": "La boule de neige",
        "category": "Stéganographie image",
        "difficulty": "Moyen",
        "points": 250,
        "story": "Cette boule à neige trônait sur le bureau du Père Noël. Un lutin jure qu'en la secouant assez fort, chaque flocon murmure un bit.",
        "hint": "Bits de poids faible (LSB) du canal bleu, pixel par pixel, ligne par ligne, 8 bits par octet, jusqu'à l'octet nul. zsteg ou 10 lignes de Pillow.",
        "file": "boule.png",
        "tools": "zsteg, Python + Pillow, stegsolve",
        "lore": "LOG lutin#12 — 23:31 — « Il a coupé les caméras de l'atelier. Plus que les boules à neige pour communiquer. »",
    },
    {
        "id": 4,
        "slug": "la-melodie-du-traineau",
        "title": "La mélodie du traîneau",
        "category": "Stéganographie audio",
        "difficulty": "Moyen",
        "points": 300,
        "story": "Un enregistrement capté sur la fréquence du traîneau. Après le carillon, ce n'est plus de la musique : c'est un alphabet très ancien.",
        "hint": "Ouvre le WAV dans Audacity ou Sonic Visualiser (vue spectrogramme). Court = point, long = trait. Mets les mots en minuscules, séparés par des _, dans NOEL{...}.",
        "file": "melodie.wav",
        "tools": "Audacity, Sonic Visualiser, décodeur Morse",
        "lore": "LOG lutin#1 — 23:42 — « Rodolphe a émis le signal en Morse avant que Krampus ne coupe la radio. Il reste un dernier fragment, dans les archives. »",
    },
    {
        "id": 5,
        "slug": "les-archives-du-pole",
        "title": "Les archives du Pôle",
        "category": "Forensic",
        "difficulty": "Difficile",
        "points": 400,
        "story": "Un export de maintenance récupéré sur le serveur de l'atelier. L'extension prétend que c'est du texte. Les octets disent autre chose. Méfie-toi : Krampus y a semé des leurres.",
        "hint": "Ne crois jamais une extension : file, binwalk, unzip. Ensuite strings sur ce qui ressemble à du binaire, et xxd -r -p pour l'hexadécimal.",
        "file": "archives.txt",
        "tools": "file, unzip, binwalk, strings, xxd",
        "lore": "LOG lutin#7 — 23:58 — « Tous les fragments sont dehors. Celui qui les réunit ouvre le coffre. Bonne chance. Fin de transmission. »",
    },
    {
        "id": 6,
        "slug": "le-coffre-de-l-atelier",
        "title": "Le coffre de l'atelier",
        "category": "Crypto / Final",
        "difficulty": "Final",
        "points": 500,
        "story": "Le coffre des cadeaux, chiffré par Krampus en AES-256. Les lutins ont reconstitué la clé en 5 fragments, cachés dans les épreuves précédentes. Réunis-les, ouvre le coffre, sauve Noël.",
        "hint": "Passphrase = les 5 fragments de ton carnet, dans l'ordre, séparés par des tirets. openssl enc -d -aes-256-cbc -pbkdf2 -in coffre.enc -pass pass:'...'",
        "file": "coffre.enc",
        "tools": "openssl",
        "requires": [1, 2, 3, 4, 5],
        "lore": "TRANSMISSION — 00:00 — « Le coffre est ouvert. Krampus est déconnecté. Les traîneaux décollent. Joyeux Noël, opérateur. »",
    },
    {
        "id": 7,
        "slug": "krampus",
        "title": "La tanière de Krampus",
        "category": "Secret",
        "difficulty": "Caché",
        "points": 50,
        "hidden": True,
        "story": "Tu n'étais pas censé trouver cette page.",
        "hint": "",
        "file": None,
        "tools": "",
        "lore": "Krampus — « Tu lis le code source des autres. On se ressemble plus que tu ne crois. »",
    },
]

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

SOLUTIONS = {7 if k == "egg" else int(k): v for k, v in SECRETS.get("solutions", {}).items()}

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


init_db()


def throttled(scope, limit, window):
    now = time.time()

    with db() as con:
        con.execute("DELETE FROM attempts WHERE at < ?", (now - 3600,))

        count = con.execute("SELECT COUNT(*) FROM attempts WHERE scope=? AND at>?", (scope, now - window)).fetchone()[0]

        if count >= limit:
            return True

        con.execute("INSERT INTO attempts(scope, at) VALUES (?,?)", (scope, now))

    return False


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)

    return session["csrf"]


@app.before_request
def check_csrf():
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


def orga_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("orga"):
            return redirect(url_for("orga_login"))

        return fn(*args, **kwargs)

    return wrapped


def current_team():
    name = session.get("team")

    if not name:
        return None

    with db() as con:
        row = con.execute("SELECT name FROM teams WHERE name=?", (name,)).fetchone()

    if not row:
        session.pop("team", None)

        return None

    return row["name"]


def solved_by(team):
    if not team:
        return set()

    with db() as con:
        return {r["challenge_id"] for r in con.execute("SELECT challenge_id FROM submissions WHERE team=?", (team,))}


def is_unlocked(challenge, solved):
    return all(r in solved for r in challenge.get("requires", []))


def ranking(limit=None):
    sql = f"""SELECT team, COUNT(*) solved, SUM({POINTS_SQL}) points, MAX(submitted_at) last
        FROM submissions GROUP BY team ORDER BY points DESC, last ASC"""

    if limit:
        sql += f" LIMIT {int(limit)}"

    with db() as con:
        return [dict(r) for r in con.execute(sql)]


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
        "orga_logged": bool(session.get("orga")),
        "csrf_token": csrf_token,
        "team": current_team(),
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

    try:
        with db() as con:
            con.execute("INSERT INTO teams(name, pw_hash) VALUES (?,?)", (name, generate_password_hash(password)))

    except sqlite3.IntegrityError:
        flash("Ce nom d'équipe existe déjà. Rejoins-la avec son mot de passe.", "error")

        return redirect(url_for("team_page"))

    session["team"] = name

    flash(f"Équipe {name} enregistrée. Bienvenue dans l'Opération Aurore.", "success")

    return redirect(url_for("index"))


@app.route("/equipe/rejoindre", methods=["POST"])
def team_join():
    name = request.form.get("team", "").strip()

    password = request.form.get("password", "")

    if throttled(f"join:{request.remote_addr}", 10, 300):
        flash("Trop de tentatives. Patiente quelques minutes.", "error")

        return redirect(url_for("team_page"))

    with db() as con:
        row = con.execute("SELECT name, pw_hash FROM teams WHERE name=?", (name,)).fetchone()

    if not row or not check_password_hash(row["pw_hash"], password):
        flash("Équipe ou mot de passe incorrect.", "error")

        return redirect(url_for("team_page"))

    session["team"] = row["name"]

    flash(f"Connecté à l'équipe {row['name']}.", "success")

    return redirect(url_for("index"))


@app.route("/equipe/quitter", methods=["POST"])
def team_leave():
    session.pop("team", None)

    return redirect(url_for("index"))


@app.route("/challenge/<slug>")
def challenge(slug):
    item = BY_SLUG.get(slug)

    if not item or item.get("hidden"):
        abort(404)

    team = current_team()

    solved = solved_by(team)

    return render_template(
        "challenge.html",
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

    if not team:
        flash("Crée ou rejoins une équipe avant de soumettre.", "error")

        return redirect(url_for("team_page"))

    if not is_unlocked(item, solved_by(team)):
        flash("Ce coffre reste scellé tant que les 5 fragments ne sont pas réunis.", "error")

        return redirect(back)

    if throttled(f"submit:{team.casefold()}", SUBMIT_LIMIT, 60):
        flash(f"Krampus a détecté du bruteforce : max {SUBMIT_LIMIT} essais par minute.", "error")

        return redirect(back)

    answer = request.form.get("flag", "").strip()[:200]

    expected = FLAGS.get(challenge_id)

    if not expected:
        flash("Flag non configuré côté serveur : préviens l'orga.", "error")

        return redirect(back)

    if secrets.compare_digest(answer.casefold().encode(), expected.casefold().encode()):
        with db() as con:
            cur = con.execute("INSERT OR IGNORE INTO submissions(team, challenge_id) VALUES (?,?)", (team, challenge_id))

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

    return send_from_directory(FILES_DIR, filename, as_attachment=True)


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


@app.route("/orga", methods=["GET", "POST"])
def orga_login():
    if session.get("orga"):
        return redirect(url_for("orga_dashboard"))

    if request.method == "POST":
        if throttled(f"orga:{request.remote_addr}", ORGA_LIMIT, ORGA_WINDOW):
            flash("Trop de tentatives. Réessaie dans 10 minutes.", "error")

            return render_template("orga_login.html"), 429

        user = os.environ.get("ORGA_USERNAME", "orga-ctf")

        password = os.environ.get("ORGA_PASSWORD", "")

        ok_user = secrets.compare_digest(request.form.get("username", "").encode(), user.encode())

        ok_pw = secrets.compare_digest(request.form.get("password", "").encode(), password.encode())

        if password and password != "CHANGE-ME-BEFORE-DEPLOY" and ok_user and ok_pw:
            session.clear()

            session["orga"] = True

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

    tz = local_tz()

    finders = {}

    solved_map = {}

    for r in rows:
        when = datetime.fromisoformat(r["submitted_at"]).replace(tzinfo=timezone.utc).astimezone(tz)

        finders.setdefault(r["challenge_id"], []).append({"team": r["team"], "at": when.strftime("%d/%m %H:%M:%S"), "first": not finders.get(r["challenge_id"])})

        solved_map.setdefault(r["team"].casefold(), set()).add(r["challenge_id"])

    missing = [c["id"] for c in CHALLENGES if c["id"] not in FLAGS]

    return render_template(
        "orga.html",
        challenges=CHALLENGES,
        flags=FLAGS,
        fragments=FRAGMENTS,
        board=ranking(),
        total=total,
        teams=teams,
        finders=finders,
        solved_map=solved_map,
        solutions=SOLUTIONS,
        missing=missing,
    )


@app.route("/orga/equipe/supprimer", methods=["POST"])
@orga_required
def orga_delete_team():
    name = request.form.get("team", "")

    with db() as con:
        con.execute("DELETE FROM submissions WHERE team=?", (name,))

        con.execute("DELETE FROM teams WHERE name=?", (name,))

    flash(f"Équipe {name} supprimée.", "success")

    return redirect(url_for("orga_dashboard"))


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


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)
