import importlib
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEST_SECRETS = {
    "flags": {"1": "NOEL{un}", "2": "NOEL{deux}", "3": "NOEL{trois}", "4": "NOEL{quatre}", "5": "NOEL{cinq}", "6": "NOEL{final}", "egg": "NOEL{oeuf}"},
    "fragments": {"1": "a", "2": "b", "3": "c", "4": "d", "5": "e"},
    "decoys": {"5": ["NOEL{leurre}"]},
    "solutions": {"1": ["exiftool lettre.png"], "egg": ["robots.txt puis /krampus"]},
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
    return client.post("/equipe/creer", data={"team": name, "password": pw, "csrf": csrf(client)}, follow_redirects=True)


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
    r = client.post("/equipe/creer", data={"team": "Hack", "password": "123456"})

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

    assert "Flag accepté" in submit(client, 6, "NOEL{final}")

    board = client.get("/api/feed").get_json()["ranking"]

    assert board[0]["points"] == 100 + 150 + 250 + 300 + 400 + 500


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
