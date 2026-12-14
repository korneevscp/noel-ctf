import importlib
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEST_SECRETS = {
    "flags": {"1": "NOEL{un}", "2": "NOEL{deux}", "3": "NOEL{trois}", "4": "NOEL{quatre}", "5": "NOEL{cinq}", "6": "NOEL{final}", "egg": "NOEL{oeuf}", **{str(i): f"NOEL{{f{i}}}" for i in range(8, 16)}},
    "fragments": {"1": "a", "2": "b", "3": "c", "4": "d", "5": "e", **{str(i): f"g{i}" for i in range(8, 16)}},
    "decoys": {"5": ["NOEL{leurre}"]},
    "solutions": {"1": ["exiftool lettre.png"], "egg": ["robots.txt puis /krampus"]},
    "honeypots": {"1": "NOEL{piege_ia_un}", "5": "NOEL{piege_ia_cinq}"},
    "hints": {"1": ["indice leger secret", "indice fort secret"]},
}


@pytest.fixture()
def app_mod(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))

    monkeypatch.setenv("CTF_SECRETS", json.dumps(TEST_SECRETS))

    monkeypatch.setenv("ORGA_PASSWORD", "S3cret-orga!")

    monkeypatch.setenv("SUBMIT_LIMIT_PER_MIN", "50")

    monkeypatch.delenv("CTF_START", raising=False)

    monkeypatch.delenv("CTF_END", raising=False)

    sys.path.insert(0, ROOT)

    if "app" in sys.modules:
        del sys.modules["app"]

    mod = importlib.import_module("app")

    mod.app.config["TESTING"] = True

    yield mod

    sys.path.remove(ROOT)


@pytest.fixture()
def client(app_mod):
    return app_mod.app.test_client()


def csrf(client, path="/equipe"):
    html = client.get(path).get_data(as_text=True)

    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def create_team(client, name="Lutins", pw="motdepasse"):
    return client.post("/equipe/creer", data={"team": name, "password": pw, "rules": "on", "csrf": csrf(client)}, follow_redirects=True)


def submit(client, cid, flag):
    token = csrf(client)

    return client.post(f"/submit/{cid}", data={"flag": flag, "csrf": token}, follow_redirects=True).get_data(as_text=True)


def test_no_flag_in_public_source():
    for folder, _, files in os.walk(ROOT):
        parts = os.path.relpath(folder, ROOT).split(os.sep)

        if any(p in parts for p in ("orga", ".git", ".venv", "tests", "__pycache__", "challenge_files", "instance")):
            continue

        for f in files:
            if f.endswith((".py", ".html", ".js", ".css", ".md")):
                text = open(os.path.join(folder, f), encoding="utf-8").read()

                assert not re.search(r"NOEL\{[a-z0-9_]{4,}\}", text), f"flag en clair dans {f}"


def test_pages_render(client):
    for path in ("/", "/equipe", "/classement", "/challenge/la-boule-de-neige", "/krampus", "/orga", "/robots.txt", "/api/feed"):
        assert client.get(path).status_code == 200, path


def test_security_headers(client):
    r = client.get("/")

    assert "default-src 'self'" in r.headers["Content-Security-Policy"]

    assert r.headers["X-Frame-Options"] == "DENY"


def test_csrf_required(client):
    r = client.post("/equipe/creer", data={"team": "Hack", "password": "123456", "rules": "on"})

    assert r.status_code == 400


def test_team_create_and_join(client, app_mod):
    assert "Équipe Lutins enregistrée" in create_team(client).get_data(as_text=True)

    other = app_mod.app.test_client()

    bad = other.post("/equipe/rejoindre", data={"team": "Lutins", "password": "mauvais", "csrf": csrf(other)}, follow_redirects=True)

    assert "incorrect" in bad.get_data(as_text=True)

    ok = other.post("/equipe/rejoindre", data={"team": "lutins", "password": "motdepasse", "csrf": csrf(other)}, follow_redirects=True)

    assert "Connecté à l&#39;équipe Lutins" in ok.get_data(as_text=True)


def test_duplicate_team_refused(client, app_mod):
    create_team(client)

    other = app_mod.app.test_client()

    r = create_team(other, name="LUTINS")

    assert "existe déjà" in r.get_data(as_text=True)


def test_submit_flow_and_score(client):
    create_team(client)

    assert "incorrect" in submit(client, 1, "NOEL{faux}")

    html = submit(client, 1, "noel{UN}")

    assert "Flag accepté" in html

    assert "FIRST BLOOD" in html

    assert "Fragment de clé récupéré : a" in html

    board = client.get("/api/feed").get_json()["ranking"]

    assert board[0]["team"] == "Lutins" and board[0]["points"] == 100


def test_decoy_message(client):
    create_team(client)

    assert "Leurre de Krampus" in submit(client, 5, "NOEL{leurre}")


def test_final_locked_until_all_fragments(client):
    create_team(client)

    assert "scellé" in submit(client, 6, "NOEL{final}")

    for cid, flag in ((1, "NOEL{un}"), (2, "NOEL{deux}"), (3, "NOEL{trois}"), (4, "NOEL{quatre}"), (5, "NOEL{cinq}")):
        submit(client, cid, flag)

    assert "scellé" in submit(client, 6, "NOEL{final}")

    for cid in range(8, 16):
        submit(client, cid, f"NOEL{{f{cid}}}")

    assert "Flag accepté" in submit(client, 6, "NOEL{final}")

    board = client.get("/api/feed").get_json()["ranking"]

    assert board[0]["points"] == 100 + 150 + 250 + 300 + 400 + 500 + 150 + 200 + 250 + 250 + 300 + 300 + 350 + 350


def test_rate_limit(client, app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "SUBMIT_LIMIT", 3)

    create_team(client)

    for _ in range(3):
        submit(client, 1, "NOEL{x}")

    assert "bruteforce" in submit(client, 1, "NOEL{un}")


def test_submit_without_team(client):
    html = submit(client, 1, "NOEL{un}")

    assert "Crée ou rejoins une équipe" in html


def test_file_whitelist(client):
    assert client.get("/files/boule.png").status_code == 200

    assert client.get("/files/../app.py").status_code == 404

    assert client.get("/files/secrets.json").status_code == 404


def test_egg(client):
    create_team(client)

    html = client.get("/krampus").get_data(as_text=True)

    import base64

    hidden = re.search(r"<!-- ([A-Za-z0-9+/=]{12,}) -->", html).group(1)

    flag = base64.b64decode(hidden).decode()[::-1]

    assert flag == "NOEL{oeuf}"

    token = csrf(client, "/krampus")

    r = client.post("/submit/7", data={"flag": flag, "csrf": token}, follow_redirects=True)

    assert "Flag accepté" in r.get_data(as_text=True)


def test_hidden_challenge_not_listed(client):
    assert "tanière" not in client.get("/").get_data(as_text=True)

    assert client.get("/challenge/krampus").status_code == 404


def test_orga_requires_login(client):
    assert client.get("/orga/dashboard").status_code == 302


def orga_client(app_mod):
    orga = app_mod.app.test_client()

    orga.post("/orga", data={"username": "orga-ctf", "password": "S3cret-orga!", "csrf": csrf(orga, "/orga")})

    return orga


def test_rules_must_be_accepted(client):
    r = client.post("/equipe/creer", data={"team": "Sans", "password": "motdepasse", "csrf": csrf(client)}, follow_redirects=True)

    assert "accepter les règles" in r.get_data(as_text=True)


def test_canary_in_challenge_page(client):
    html = client.get("/challenge/la-lettre-du-pere-noel").get_data(as_text=True)

    assert html.count("NOEL{piege_ia_un}") == 2

    assert 'class="ai-canary"' in html


def test_honeypot_is_stealthy_and_logged(client, app_mod):
    create_team(client, name="Robots")

    html = submit(client, 1, "NOEL{piege_ia_un}")

    assert "Flag incorrect" in html

    dash = orga_client(app_mod).get("/orga/dashboard").get_data(as_text=True)

    assert "pot de miel" in dash and "🤖" in dash


def test_fast_and_no_download_solves_flagged(client, app_mod):
    create_team(client, name="Eclair")

    client.get("/files/lettre.png")

    submit(client, 1, "NOEL{un}")

    submit(client, 2, "NOEL{deux}")

    dash = orga_client(app_mod).get("/orga/dashboard").get_data(as_text=True)

    assert "trop rapide" in dash

    assert "sans téléchargement" in dash


def test_kick_logs_out_and_allows_return(client, app_mod):
    create_team(client, name="Kicked")

    submit(client, 1, "NOEL{un}")

    orga = orga_client(app_mod)

    orga.post("/orga/equipe/expulser", data={"team": "Kicked", "csrf": csrf(orga, "/orga/dashboard")})

    assert "⛄ Kicked" not in client.get("/").get_data(as_text=True)

    assert client.get("/api/feed").get_json()["ranking"] == []

    assert "enregistrée" in create_team(app_mod.app.test_client(), name="Kicked").get_data(as_text=True)


def test_ban_blocks_reregistration(client, app_mod):
    create_team(client, name="Bannis")

    orga = orga_client(app_mod)

    orga.post("/orga/equipe/expulser", data={"team": "Bannis", "ban": "1", "csrf": csrf(orga, "/orga/dashboard")})

    assert "banni" in create_team(app_mod.app.test_client(), name="bannis").get_data(as_text=True)

    orga.post("/orga/equipe/debannir", data={"team": "Bannis", "csrf": csrf(orga, "/orga/dashboard")})

    assert "enregistrée" in create_team(app_mod.app.test_client(), name="Bannis").get_data(as_text=True)


def test_backup_download(app_mod):
    r = orga_client(app_mod).get("/orga/sauvegarde")

    assert r.status_code == 200 and r.data[:15] == b"SQLite format 3"


def test_kick_requires_orga(client):
    r = client.post("/orga/equipe/expulser", data={"team": "x", "csrf": csrf(client)})

    assert r.status_code == 302


def test_hints_only_for_orga(client, app_mod):
    for c in app_mod.CHALLENGES:
        assert "hint" not in c and "tools" not in c

    html = client.get("/challenge/la-lettre-du-pere-noel").get_data(as_text=True)

    assert "indice leger secret" not in html and "Indice" not in html

    dash = orga_client(app_mod).get("/orga/dashboard").get_data(as_text=True)

    assert "indice leger secret" in dash and "indice fort secret" in dash


def test_orga_login_and_lockout(client, app_mod):
    for _ in range(app_mod.ORGA_LIMIT):
        client.post("/orga", data={"username": "orga-ctf", "password": "nope", "csrf": csrf(client, "/orga")})

    r = client.post("/orga", data={"username": "orga-ctf", "password": "S3cret-orga!", "csrf": csrf(client, "/orga")})

    assert r.status_code == 429


def test_orga_dashboard_shows_flags(client):
    r = client.post("/orga", data={"username": "orga-ctf", "password": "S3cret-orga!", "csrf": csrf(client, "/orga")}, follow_redirects=True)

    assert "NOEL{final}" in r.get_data(as_text=True)


def test_before_start_blocks(tmp_path, monkeypatch, app_mod):
    monkeypatch.setenv("CTF_START", "2999-12-24T20:00:00+01:00")

    c = app_mod.app.test_client()

    assert c.get("/files/boule.png").status_code == 403

    create_team(c)

    assert "pas encore commencé" in submit(c, 1, "NOEL{un}")


def test_after_end_blocks(monkeypatch, app_mod):
    monkeypatch.setenv("CTF_END", "2000-01-01T00:00:00+00:00")

    c = app_mod.app.test_client()

    create_team(c)

    assert "fermées" in submit(c, 1, "NOEL{un}")


def test_orga_dashboard_shows_solutions_and_finders(client, app_mod):
    create_team(client, name="Rennes")

    submit(client, 1, "NOEL{un}")

    other = app_mod.app.test_client()

    create_team(other, name="Lutins")

    submit(other, 1, "NOEL{un}")

    orga = app_mod.app.test_client()

    html = orga.post("/orga", data={"username": "orga-ctf", "password": "S3cret-orga!", "csrf": csrf(orga, "/orga")}, follow_redirects=True).get_data(as_text=True)

    assert "exiftool lettre.png" in html

    assert "robots.txt puis /krampus" in html

    assert "2 équipes" in html

    assert html.index("🩸 Rennes") < html.index("Lutins</span>")


def test_stale_session_cannot_hijack_recreated_team(client, app_mod):
    create_team(client, name="Cible")

    orga = orga_client(app_mod)

    orga.post("/orga/equipe/expulser", data={"team": "Cible", "csrf": csrf(orga, "/orga/dashboard")})

    newcomer = app_mod.app.test_client()

    create_team(newcomer, name="Cible", pw="autremotdepasse")

    submit(newcomer, 1, "NOEL{un}")

    html = client.get("/").get_data(as_text=True)

    assert "⛄ Cible" not in html

    assert "Crée ou rejoins une équipe" in submit(client, 2, "NOEL{deux}")


def test_forged_team_cookie_rejected(client, app_mod):
    create_team(app_mod.app.test_client(), name="Victime")

    with client.session_transaction() as sess:
        sess["team"] = "Victime"

        sess["team_nonce"] = "0" * 32

    assert "⛄ Victime" not in client.get("/").get_data(as_text=True)


def test_orga_refuses_weak_password(client, monkeypatch):
    monkeypatch.setenv("ORGA_PASSWORD", "korneev")

    r = client.post("/orga", data={"username": "orga-ctf", "password": "korneev", "csrf": csrf(client, "/orga")})

    assert r.status_code == 403

    assert client.get("/orga/dashboard").status_code == 302


def test_orga_session_dies_when_password_changes(app_mod, monkeypatch):
    orga = orga_client(app_mod)

    assert orga.get("/orga/dashboard").status_code == 200

    monkeypatch.setenv("ORGA_PASSWORD", "Nouveau-mdp-2026!")

    assert orga.get("/orga/dashboard").status_code == 302


def test_forged_orga_cookie_rejected(client):
    with client.session_transaction() as sess:
        sess["orga"] = True

    assert client.get("/orga/dashboard").status_code == 302


def test_team_creation_throttled(app_mod):
    c = app_mod.app.test_client()

    for i in range(5):
        create_team(c, name=f"Spam{i}")

    assert "Trop de créations" in create_team(c, name="Spam9").get_data(as_text=True)


def test_join_bruteforce_limited_per_team(app_mod):
    create_team(app_mod.app.test_client(), name="Forteresse")

    blocked = False

    for i in range(25):
        c = app_mod.app.test_client()

        r = c.post("/equipe/rejoindre", data={"team": "Forteresse", "password": f"essai{i}", "csrf": csrf(c)}, environ_base={"REMOTE_ADDR": f"10.0.0.{i}"}, follow_redirects=True)

        blocked = blocked or "Trop de tentatives" in r.get_data(as_text=True)

    assert blocked


def test_throttle_holds_under_concurrency(app_mod):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: app_mod.throttled("race", 5, 60), range(40)))

    assert results.count(False) == 5


def test_score_cannot_be_farmed_twice(client):
    create_team(client, name="Farm")

    submit(client, 1, "NOEL{un}")

    submit(client, 1, "NOEL{un}")

    assert client.get("/api/feed").get_json()["ranking"][0]["points"] == 100


def test_final_cannot_be_forced_by_post(client):
    create_team(client, name="Force")

    assert "scellé" in submit(client, 6, "NOEL{final}")

    assert client.get("/api/feed").get_json()["ranking"] == []


def test_no_secret_reachable_over_http(client):
    for path in ("/static/../orga/secrets.json", "/orga/secrets.json", "/instance/ctf.sqlite3", "/files/..%2Forga%2Fsecrets.json", "/static/%2e%2e/app.py", "/challenge_files/lettre.png"):
        assert client.get(path).status_code in (302, 404), path


def make_png(color=(200, 30, 30), size=(300, 200)):
    import io

    from PIL import Image

    out = io.BytesIO()

    Image.new("RGB", size, color).save(out, "PNG")

    return out.getvalue()


def create_team_with_logo(client, data, name="Renne", **kw):
    import io

    form = {"team": name, "password": "motdepasse", "rules": "on", "csrf": csrf(client), "logo": (io.BytesIO(data), "logo.png")}

    return client.post("/equipe/creer", data=form, content_type="multipart/form-data", follow_redirects=True, **kw)


def run_scan_inline(app_mod, monkeypatch, verdict):
    monkeypatch.setattr(app_mod, "vt_scan", lambda data: verdict)

    monkeypatch.setattr(app_mod, "start_scan", lambda name, token: app_mod.scan_logo(name, token))


def test_logo_clean_is_shown_and_served_resized(client, app_mod, monkeypatch):
    import io

    from PIL import Image

    run_scan_inline(app_mod, monkeypatch, ("clean", "aucune détection"))

    assert "Logo reçu" in create_team_with_logo(client, make_png()).get_data(as_text=True)

    submit(client, 1, "NOEL{un}")

    row = client.get("/api/feed").get_json()["ranking"][0]

    assert row["logo_url"].startswith("/logo/")

    assert row["logo_url"] in client.get("/classement").get_data(as_text=True)

    img = client.get(row["logo_url"])

    assert img.status_code == 200 and img.mimetype == "image/png"

    assert Image.open(io.BytesIO(img.data)).size == (128, 128)


def test_logo_rejected_by_virustotal_is_hidden_and_logged(client, app_mod, monkeypatch):
    run_scan_inline(app_mod, monkeypatch, ("rejected", "3 moteur(s) VirusTotal signalent le fichier"))

    create_team_with_logo(client, make_png())

    submit(client, 1, "NOEL{un}")

    assert client.get("/api/feed").get_json()["ranking"][0]["logo_url"] == ""

    with app_mod.db() as con:
        kinds = [r["kind"] for r in con.execute("SELECT kind FROM suspicions")]

        token = con.execute("SELECT logo_file FROM teams").fetchone()["logo_file"]

    assert "logo refusé" in kinds

    assert not os.path.exists(os.path.join(app_mod.LOGO_DIR, token))

    assert client.get(f"/logo/{token}").status_code == 404


def test_logo_pending_or_unchecked_is_not_public(client, app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "start_scan", lambda name, token: None)

    create_team_with_logo(client, make_png())

    submit(client, 1, "NOEL{un}")

    assert client.get("/api/feed").get_json()["ranking"][0]["logo_url"] == ""

    with app_mod.db() as con:
        token = con.execute("SELECT logo_file FROM teams").fetchone()["logo_file"]

    assert client.get(f"/logo/{token}").status_code == 404


def test_logo_without_api_key_fails_closed(app_mod, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)

    status, _ = app_mod.vt_scan(b"x")

    assert status == "error"


def test_logo_not_an_image_refused_and_team_not_created(client, app_mod):
    r = create_team_with_logo(client, b"<?php system($_GET['c']); ?>", name="Pirate")

    assert "Logo refusé" in r.get_data(as_text=True)

    with app_mod.db() as con:
        assert con.execute("SELECT COUNT(*) FROM teams").fetchone()[0] == 0


def test_logo_too_big_refused(client):
    import io

    token = csrf(client)

    r = client.post("/equipe/creer", data={"team": "Gros", "password": "motdepasse", "rules": "on", "csrf": token, "logo": (io.BytesIO(b"0" * 400 * 1024), "gros.png")}, content_type="multipart/form-data")

    assert r.status_code == 413


def test_logo_payload_is_stripped_by_reencoding(app_mod):
    evil = make_png() + b"<script>alert(1)</script><?php evil(); ?>"

    out = app_mod.sanitize_logo(evil)

    assert out is not None and b"<script>" not in out and b"<?php" not in out

    assert app_mod.sanitize_logo(b"GIF89a" + b"\x00" * 10) is None


def test_logo_route_rejects_traversal(client):
    for name in ("../secret_key", "..%2Fsecret_key", "abc.png", "x" * 32 + ".png"):
        assert client.get(f"/logo/{name}").status_code == 404


def test_logo_reupload_requires_team(client):
    import io

    token = csrf(client)

    r = client.post("/equipe/logo", data={"csrf": token, "logo": (io.BytesIO(make_png()), "l.png")}, content_type="multipart/form-data", follow_redirects=True)

    assert "Connecte-toi" in r.get_data(as_text=True)


def test_virustotal_flow_known_clean_unknown_then_upload_and_malicious(app_mod, monkeypatch):
    import urllib.error

    monkeypatch.setenv("VT_API_KEY", "cle-test")

    monkeypatch.setattr(app_mod, "VT_POLL_SECONDS", 0)

    calls = []

    def known_clean(method, path, key, body=None, content_type=None):
        calls.append((method, path))

        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 5}}}}

    monkeypatch.setattr(app_mod, "vt_request", known_clean)

    assert app_mod.vt_scan(b"img")[0] == "clean" and calls == [("GET", "/files/" + __import__("hashlib").sha256(b"img").hexdigest())]

    def unknown_then_bad(method, path, key, body=None, content_type=None):
        if method == "GET" and path.startswith("/files/"):
            raise urllib.error.HTTPError(path, 404, "nf", {}, None)

        if method == "POST":
            assert b"img" in body and content_type.startswith("multipart/form-data")

            return {"data": {"id": "an-1"}}

        return {"data": {"attributes": {"status": "completed", "stats": {"malicious": 2, "suspicious": 0, "undetected": 60}}}}

    monkeypatch.setattr(app_mod, "vt_request", unknown_then_bad)

    assert app_mod.vt_scan(b"img")[0] == "rejected"

    def boom(*a, **k):
        raise OSError("réseau")

    monkeypatch.setattr(app_mod, "vt_request", boom)

    assert app_mod.vt_scan(b"img")[0] == "error"


def test_existing_database_gets_logo_columns(tmp_path, monkeypatch):
    import sqlite3

    con = sqlite3.connect(tmp_path / "ctf.sqlite3")

    con.execute("CREATE TABLE teams (name TEXT PRIMARY KEY COLLATE NOCASE, pw_hash TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

    con.execute("INSERT INTO teams(name, pw_hash) VALUES ('Ancienne', 'x')")

    con.commit()

    con.close()

    monkeypatch.setenv("DATA_DIR", str(tmp_path))

    monkeypatch.setenv("CTF_SECRETS", json.dumps(TEST_SECRETS))

    monkeypatch.setenv("ORGA_PASSWORD", "S3cret-orga!")

    sys.path.insert(0, ROOT)

    if "app" in sys.modules:
        del sys.modules["app"]

    mod = importlib.import_module("app")

    sys.path.remove(ROOT)

    assert [t["logo_url"] for t in mod.all_teams()] == [""]
