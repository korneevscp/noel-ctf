# ❄ Opération Aurore — Noël CTF

Le groupe **KRAMPUS** a pris le contrôle du réseau du Pôle Nord et chiffré le coffre des cadeaux.
Les lutins ont caché 5 fragments de la clé dans des fichiers. Les joueurs les retrouvent, reconstituent la passphrase et ouvrent le coffre.

| # | Épreuve | Catégorie | Points |
|---|---|---|---|
| 01 | La lettre du Père Noël | Métadonnées | 100 |
| 02 | Le message des lutins | Encodage (3 couches) | 150 |
| 03 | La boule de neige | Stégano image (LSB) | 250 |
| 04 | La mélodie du traîneau | Stégano audio (Morse) | 300 |
| 05 | Les archives du Pôle | Forensic (avec leurres) | 400 |
| 06 | Le coffre de l'atelier | Crypto (AES-256, débloqué avec les 5 fragments) | 500 |
| ?? | Easter egg caché | — | 50 |

Fonctionnalités : intro terminal animée, neige et aurore, carnet de fragments, coffre final scellé, leurres avec message dédié, first blood 🩸, radio live (toasts des résolutions), compte à rebours, sons WebAudio (bouton ♪), équipes protégées par mot de passe, CSRF, anti-bruteforce, CSP stricte, dashboard orga.

## ⚠ Avant de push sur GitHub

Les flags **ne sont pas dans le code**. Ils vivent dans `orga/secrets.json`, et tout le dossier `orga/` est dans `.gitignore`.

```bash
git status --ignored | grep orga   # doit apparaître dans "Ignored files"
```

Les fichiers de `challenge_files/` sont publics (c'est normal : ce sont les pièces à analyser).

## Côté orga : générer les épreuves

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-orga.txt
nano orga/secrets.json              # change flags / fragments / leurres
python orga/build_challenges.py     # régénère challenge_files/ + orga/SOLUTIONS.md
python orga/verify_challenges.py    # résout chaque épreuve automatiquement
pytest -q                           # tests de l'app
```

Le générateur écrit aussi la méthode de résolution de chaque épreuve dans `orga/secrets.json` (clé `solutions`). Le dashboard `/orga` l'affiche, avec pour chaque flag les équipes qui l'ont trouvé et à quelle heure (fuseau `CTF_TZ`, Europe/Paris par défaut).

Le flag de l'épreuve 04 ne doit contenir que des lettres/chiffres et `_` (encodé en Morse).

## Windows : double-clic

| Fichier | Effet |
|---|---|
| `run.bat` | Crée le venv, installe les dépendances, lance le CTF sur http://localhost:8000 et ouvre le navigateur |
| `run_lan.bat` | Mode réseau local : affiche l'adresse `http://192.168.x.x:8000` à donner aux joueurs sur le même Wi-Fi |
| `run_public.bat` | Mode Internet : lance le CTF + un tunnel SSH localhost.run, affiche l'URL `https://….lhr.life` à donner aux joueurs |

Le mot de passe orga est demandé au lancement. Pour ne plus le taper, mets-le seul sur une ligne dans `orga\orga_password.txt` (ignoré par Git).
`run_public.bat` n'installe rien : il utilise le client `ssh` intégré à Windows 10/11. En gratuit, l'URL change si le tunnel se reconnecte : garde un œil sur la fenêtre et redonne le nouveau lien si besoin.

## Lancer en local (Linux)

```bash
export ORGA_PASSWORD='un-vrai-mot-de-passe'
gunicorn -w 2 --threads 4 -b 127.0.0.1:8000 app:app
```

Joueurs : http://127.0.0.1:8000 · Orga : http://127.0.0.1:8000/orga

## Variables d'environnement

| Variable | Rôle |
|---|---|
| `ORGA_USERNAME` / `ORGA_PASSWORD` | Compte orga (obligatoire, sinon `/orga` refuse tout) |
| `CTF_SECRETS` | Contenu JSON de `secrets.json` sur une ligne (pratique sur un hébergeur) |
| `CTF_SECRETS_FILE` | Ou chemin vers `secrets.json` |
| `FLASK_SECRET_KEY` | Optionnel : sinon généré et stocké dans `DATA_DIR/secret_key` |
| `DATA_DIR` | Dossier de la base SQLite (doit être persistant) |
| `COOKIE_SECURE` | `1` dès que le site est en HTTPS |
| `TRUST_PROXY` | `1` uniquement derrière un tunnel / reverse proxy (sinon un joueur pourrait falsifier son IP pour contourner l'anti-bruteforce) |
| `CTF_START` / `CTF_END` | Optionnel, ISO 8601 (`2026-12-20T20:00:00+01:00`) : compte à rebours, fichiers bloqués avant, soumissions fermées après |

JSON sur une ligne pour `CTF_SECRETS` :

```bash
python3 -c "import json;print(json.dumps(json.load(open('orga/secrets.json'))))"
```

## Déploiement

### Option A — Soirée CTF depuis ton PC (le plus simple)

Gratuit, sans compte, rien à installer : tunnel SSH via localhost.run, HTTPS automatique. Le site vit tant que ton PC tourne.

- Windows : double-clic sur `run_public.bat` (ou `run_lan.bat` si tout le monde est sur le même réseau).
- Linux :
  ```bash
  export ORGA_PASSWORD='un-vrai-mot-de-passe'
  ./deploy/soiree_locale.sh
  ```

Le script affiche une URL `https://xxxx.lhr.life` à donner aux joueurs.

### Option B — PythonAnywhere (gratuit, base persistante)

1. Push le repo sur GitHub (sans `orga/`).
2. Console Bash PythonAnywhere :
   ```bash
   git clone https://github.com/TON-COMPTE/noel_ctf.git
   cd noel_ctf && pip install --user -r requirements.txt
   ```
3. Onglet **Files** : upload ton `secrets.json` dans `/home/TON_PSEUDO/secrets.json`.
4. Onglet **Web** → *Add a new web app* → *Manual configuration* → Python 3.x.
5. Ouvre le fichier WSGI proposé et remplace son contenu par `deploy/pythonanywhere_wsgi.py` (adapte pseudo + mot de passe orga).
6. **Static files** : URL `/static/` → `/home/TON_PSEUDO/noel_ctf/static`.
7. Active *Force HTTPS*, clique **Reload**.

### Option C — Docker (VPS, Render, Railway, Fly…)

```bash
docker build -t noel-ctf .
docker run -d -p 8000:8000 -v ctfdata:/data \
  -e ORGA_PASSWORD='...' -e COOKIE_SECURE=1 \
  -e CTF_SECRETS="$(python3 -c "import json;print(json.dumps(json.load(open('orga/secrets.json'))))")" \
  noel-ctf
```

Sur **Render gratuit**, le disque est éphémère : le classement est effacé à chaque mise en veille (15 min sans trafic) ou redéploiement. OK pour une démo, pas pour une vraie soirée. Prends un plan avec disque persistant monté sur `DATA_DIR`, ou les options A/B.

## Notes sécurité

- Équipes protégées par mot de passe (plus de vol d'équipe en tapant son nom).
- CSRF sur tous les formulaires, CSP sans inline, cookies `HttpOnly` + `SameSite=Lax`.
- 10 soumissions/minute/équipe, 5 tentatives orga / 10 min / IP, 10 tentatives de connexion équipe / 5 min / IP.
- Les fichiers ne sont servis que via `/files/<nom>` (liste blanche).
- La CI GitHub (`.github/workflows/tests.yml`) vérifie notamment qu'aucun flag n'apparaît en clair dans le code public.
