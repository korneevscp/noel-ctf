# ❄ Opération Aurore — Noël CTF

https://korneevscp.pythonanywhere.com/

Le groupe **KRAMPUS** a pris le contrôle du réseau du Pôle Nord et chiffré le coffre des cadeaux.
Les lutins ont caché 5 fragments de la clé dans des fichiers. Les joueurs les retrouvent, reconstituent la passphrase et ouvrent le coffre.

## Épreuves

15 épreuves + 1 easter egg caché, **3 900 points** au total.

### Piste principale (fragments de clé)

| # | Épreuve | Catégorie | Difficulté | Points |
|---|---|---|---|---|
| 01 | La lettre du Père Noël | Métadonnées | Facile | 100 |
| 02 | Le message des lutins | Encodage (3 couches) | Facile | 150 |
| 03 | La boule de neige | Stégano image (LSB) | Moyen | 250 |
| 04 | La mélodie du traîneau | Stégano audio (Morse) | Moyen | 300 |
| 05 | Les archives du Pôle | Forensic (avec leurres) | Difficile | 400 |
| 06 | Le coffre de l'atelier | Crypto (AES-256) | Final | 500 |

Les épreuves 01 à 05 livrent chacune un **fragment** de la passphrase.

### Pistes stégano (déblocage du coffre)

| # | Épreuve | Catégorie | Difficulté | Points |
|---|---|---|---|---|
| 08 | Le sac du Père Noël | Stégano (fichier) | Facile | 150 |
| 09 | L'alpha du traîneau | Stégano (image) | Facile | 200 |
| 10 | Les deux oreilles du renne | Stégano (audio) | Moyen | 250 |
| 11 | Le sceau invisible | Stégano (contraste) | Moyen | 250 |
| 12 | Les espaces de Krampus | Stégano (texte) | Moyen | 300 |
| 13 | Le silence entre les lettres | Stégano (Unicode) | Moyen | 300 |
| 14 | Le plan de bits vert | Stégano (plan de bits) | Difficile | 350 |
| 15 | Le clignotement du Pôle | Stégano (animation) | Difficile | 350 |

### Caché

| # | Épreuve | Catégorie | Difficulté | Points |
|---|---|---|---|---|
| 07 | La tanière de Krampus | Secret (easter egg, absent de la liste) | Caché | 50 |

### Déblocage du coffre

Le coffre (06) reste **scellé** tant que l'équipe n'a pas validé les épreuves **01 à 05 et 08 à 15**. Les 5 fragments seuls ne suffisent donc pas : il faut aussi résoudre les 8 pistes stégano. Un POST direct sur `/submit/6` est refusé tant que le coffre n'est pas débloqué.

## Fonctionnalités

Configuration du groupe réservée à son créateur, pseudonymes individuels des membres et historique partagé des flags avec le pseudo du joueur qui les a validés.

Logo d'équipe uploadé à la création, vérifié par VirusTotal (affiché au classement, dans le top 10 et dans l'en-tête), intro terminal animée, neige et aurore, carnet de fragments, coffre final scellé, leurres avec message dédié, first blood 🩸, radio live (toasts des résolutions), compte à rebours, sons WebAudio (bouton ♪), équipes protégées par mot de passe, CSRF, anti-bruteforce, CSP stricte, dashboard orga, contre-mesures anti-IA.

## Structure du repo

| Chemin | Rôle |
|---|---|
| `app.py` | Application Flask (routes, sessions, anti-bruteforce, dashboard orga) |
| `challenges.py` | Définition des 15 épreuves (titre, points, fichier, prérequis) |
| `challenge_files/` | Pièces à analyser, **publiques** (servies via `/files/<nom>`) |
| `templates/`, `static/` | Interface joueurs et orga |
| `tests/test_app.py` | 51 tests automatisés |
| `deploy/` | WSGI PythonAnywhere + script soirée locale (tunnel) |
| `docs/` | Page GitHub Pages qui redirige vers le serveur |
| `secrets.example.json` | Modèle de `secrets.json` (flags, fragments, leurres, pots de miel, indices) |
| `.env.example` | Modèle des variables d'environnement |
| `orga/` | **Privé, ignoré par Git** : `secrets.json`, générateur et vérificateur d'épreuves, solutions |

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
cp secrets.example.json orga/secrets.json
nano orga/secrets.json              # change flags / fragments / leurres
python orga/build_challenges.py     # régénère challenge_files/ + orga/SOLUTIONS.md
python orga/verify_challenges.py    # résout chaque épreuve automatiquement
pytest -q                           # tests de l'app
```

`secrets.example.json` contient une entrée par épreuve (1 à 15 + `egg`) dans `flags`, `honeypots` et `hints`. Une épreuve sans flag dans `secrets.json` ne peut pas être validée.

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

Pour un test rapide sans gunicorn : `python app.py` (écoute sur `127.0.0.1:5000`, modifiable avec `HOST` et `PORT`).

## Variables d'environnement

| Variable | Rôle |
|---|---|
| `ORGA_USERNAME` / `ORGA_PASSWORD` | Compte orga. **12 caractères minimum**, sinon `/orga` refuse toute connexion |
| `CTF_SECRETS` | Contenu JSON de `secrets.json` sur une ligne (pratique sur un hébergeur) |
| `CTF_SECRETS_FILE` | Ou chemin vers `secrets.json` |
| `FLASK_SECRET_KEY` | Optionnel : sinon généré et stocké dans `DATA_DIR/secret_key` |
| `DATA_DIR` | Dossier de la base SQLite (doit être persistant). Défaut : `instance/` |
| `COOKIE_SECURE` | `1` dès que le site est en HTTPS |
| `TRUST_PROXY` | `1` uniquement derrière un tunnel / reverse proxy (sinon un joueur pourrait falsifier son IP pour contourner l'anti-bruteforce) |
| `CTF_START` / `CTF_END` | Optionnel, ISO 8601 (`2026-12-20T20:00:00+01:00`) : compte à rebours, fichiers bloqués avant, soumissions fermées après |
| `CTF_TZ` | Fuseau d'affichage des heures dans le dashboard orga (défaut `Europe/Paris`) |
| `SUBMIT_LIMIT_PER_MIN` | Soumissions de flag max par minute et par équipe (défaut `10`) |
| `VT_API_KEY` | Clé API VirusTotal (gratuite). **Sans elle, les logos restent en erreur et ne s'affichent jamais** (la vérification échoue en mode sécurisé) |
| `HOST` / `PORT` | Uniquement pour `python app.py`. Avec Docker, `PORT` règle le port de gunicorn (défaut `8000`) |

Ordre de recherche des secrets : `CTF_SECRETS`, puis `CTF_SECRETS_FILE`, puis `DATA_DIR/secrets.json`, puis `orga/secrets.json`.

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
   git clone https://github.com/TON-COMPTE/noel-ctf.git
   cd noel-ctf && pip install --user -r requirements.txt
   ```
3. Onglet **Files** : upload ton `secrets.json` dans `/home/TON_PSEUDO/secrets.json`.
4. Onglet **Web** → *Add a new web app* → *Manual configuration* → Python 3.x.
5. Ouvre le fichier WSGI proposé et remplace son contenu par `deploy/pythonanywhere_wsgi.py`. Adapte le pseudo, le mot de passe orga, et vérifie que `PROJECT` pointe vers le dossier cloné (`/home/TON_PSEUDO/noel-ctf`, avec un tiret : le fichier fourni contient encore `noel_ctf`).
6. **Static files** : URL `/static/` → `/home/TON_PSEUDO/noel-ctf/static`.
7. Active *Force HTTPS*, clique **Reload**.

### Option C — Docker (VPS, Render, Railway, Fly…)

```bash
docker build -t noel-ctf .
docker run -d -p 8000:8000 -v ctfdata:/data \
  -e ORGA_PASSWORD='...' -e COOKIE_SECURE=1 \
  -e CTF_SECRETS="$(python3 -c "import json;print(json.dumps(json.load(open('orga/secrets.json'))))")" \
  noel-ctf
```

L'image définit déjà `DATA_DIR=/data` et `TRUST_PROXY=1`, et tourne avec un utilisateur non-root.

Sur **Render gratuit**, le disque est éphémère : le classement est effacé à chaque mise en veille (15 min sans trafic) ou redéploiement. OK pour une démo, pas pour une vraie soirée. Prends un plan avec disque persistant monté sur `DATA_DIR`, ou les options A/B.

## Lien GitHub (`ton-pseudo.github.io/noel-ctf`)

GitHub Pages ne peut héberger que des pages statiques : impossible d'y garder une base de données ou d'expulser une équipe. Le CTF tourne donc sur PythonAnywhere (option B, base permanente), et GitHub Pages sert de **lien d'entrée** qui redirige vers le serveur.

`docs/index.html` redirige déjà vers https://korneevscp.pythonanywhere.com/. Pour un autre serveur, change l'URL dans ce fichier (balise `meta refresh` et lien), puis :

1. Commit et push.
2. Sur GitHub : **Settings → Pages → Source : Deploy from a branch → `main` / `/docs` → Save**.
3. Au bout d'une minute environ, `https://ton-pseudo-github.github.io/noel-ctf/` redirige vers le CTF.

## Base de données permanente

- La base SQLite vit dans `instance/ctf.sqlite3` (ou dans `DATA_DIR`). Elle n'est jamais effacée par un redémarrage sur ton PC ou sur PythonAnywhere.
- Une mise à jour (`git pull`) ne la touche pas : `instance/` est ignoré par Git.
- Le bouton **⬇ Sauvegarde de la base** du dashboard orga télécharge une copie à chaud. Pour restaurer : remplace `instance/ctf.sqlite3` par la copie.

## Indices (orga uniquement)

Les joueurs ne voient **aucun indice** sur le site. Les indices sont dans `orga/secrets.json` (clé `hints`, privée) et s'affichent seulement dans `/orga`, par paliers : **Léger** puis **Fort**, puis la solution complète. Les orgas les donnent à l'oral aux équipes bloquées. Tu peux ajouter autant de paliers que tu veux par épreuve.

## Temps normal (orga uniquement)

Chaque épreuve du dashboard `/orga` affiche son **temps normal de résolution** (⏱ dans l'en-tête, et dans le détail avec le seuil d'alerte « trop rapide »). Les valeurs sont dans le champ `normal_min` de `challenges.py` (`[min, max]` en minutes) : ajuste-les après ta soirée de test.

## Logos d'équipe

À la création (ou plus tard depuis la page `/equipe`), une équipe peut envoyer un logo : PNG, JPEG, GIF ou WebP, **256 Ko maximum**.

1. Le fichier est vérifié par Pillow (vrai format d'image, taille raisonnable), puis **ré-encodé en PNG 128×128** : tout contenu ajouté ou caché dans le fichier d'origine disparaît.
2. Le fichier d'origine est vérifié par **VirusTotal** en arrière-plan : recherche par hash, puis envoi et attente du résultat si le fichier est inconnu. Le logo n'est affiché que si aucun moteur ne le signale (`malicious` + `suspicious` = 0).
3. Tant que le logo n'est pas validé (en cours, refusé, erreur), le ⛄ par défaut est affiché. Un logo refusé est supprimé et une alerte « logo refusé » apparaît côté orga.

À savoir :

- Le plan gratuit de VirusTotal est limité (4 requêtes/minute, 500/jour) et **les fichiers envoyés deviennent consultables par la communauté VirusTotal**. Préviens les joueurs que leur logo lui sera transmis.
- Le serveur doit pouvoir joindre `www.virustotal.com`. Sur PythonAnywhere gratuit, l'accès sortant est limité à une liste de sites : vérifie que VirusTotal y est avant la soirée.
- Si le serveur redémarre pendant une vérification, elle reprend au redémarrage.
- Les logos sont stockés dans `DATA_DIR/logos/` (ignoré par Git) et supprimés quand une équipe est expulsée ou banni.

## Modération (dashboard `/orga`)

- **Expulser** : supprime l'équipe et ses points, déconnecte ses membres. Elle peut se réinscrire.
- **Bannir** : pareil, et le nom est interdit à la réinscription. **Débannir** est disponible dans la liste des bannis.
- Toutes les équipes inscrites apparaissent, même à 0 point.

## Contre-mesures anti-IA

| Mesure | Ce que ça fait | Fiabilité |
|---|---|---|
| Règles + case à cocher | Inscription impossible sans accepter « pas d'IA » | Dissuasif |
| Pièges invisibles | Chaque page d'épreuve contient un texte invisible à l'écran, adressé aux IA, qui donne un **faux flag**. Il est embarqué quand le joueur copie-colle la page dans une IA, ou quand une IA lit la page. | Très fiable |
| Pots de miel | Soumettre un faux flag affiche un banal « Flag incorrect » au joueur, mais crée une alerte 🤖 côté orga | Quasi-certain |
| Résolution trop rapide | Alerte si l'épreuve est validée trop vite après le téléchargement du fichier (45 s / 2 min / 3 min / 1 min selon la difficulté : Facile / Moyen / Difficile / Final) | Indice |
| Validation sans téléchargement | Alerte si l'équipe valide une épreuve sans jamais avoir téléchargé le fichier (flag récupéré ailleurs) | Indice |

Les faux flags sont dans `orga/secrets.json` (clé `honeypots`), générés automatiquement s'ils manquent. Aucune mesure n'empêche à 100 % un joueur qui donne lui-même les fichiers à une IA sans copier la page : la surveillance sert à repérer, et l'orga tranche.

## Tests et CI

```bash
pip install -r requirements.txt pytest
pytest -q
```

Les 51 tests couvrent le flux de soumission, le déblocage du coffre, l'anti-bruteforce, les sessions (équipe et orga), la modération, les alertes anti-IA, les fenêtres `CTF_START` / `CTF_END` et l'absence de fuite de secret par HTTP, l'upload et la vérification des logos.

La CI GitHub (`.github/workflows/tests.yml`) lance `pytest` à chaque push et pull request sous Python 3.12. L'un des tests vérifie qu'aucun flag n'apparaît en clair dans le code public.

## Notes sécurité

Audit anti-triche (51 tests automatisés, `pytest -q`) :

- Dépendances : versions minimales corrigées, aucune CVE connue (`pip-audit -r requirements.txt`).
- Session d'équipe liée à un jeton secret : un membre expulsé ne peut pas récupérer une équipe recréée sous le même nom, et un cookie forgé est rejeté.
- Session orga liée au mot de passe : changer `ORGA_PASSWORD` déconnecte toutes les sessions orga.
- Compteurs anti-bruteforce atomiques (pas de contournement par requêtes parallèles), limites par IP **et** par équipe ciblée.
- En mode tunnel (`TRUST_PROXY=1`), l'IP vue par l'app vient d'un en-tête que le client peut falsifier : la limite par IP de `/orga` devient contournable. C'est pour ça que le mot de passe orga de 12+ caractères est obligatoire : il reste incassable par force brute.

- Équipes protégées par mot de passe (plus de vol d'équipe en tapant son nom).
- CSRF sur tous les formulaires, CSP sans inline, cookies `HttpOnly` + `SameSite=Lax`.
- 10 soumissions/minute/équipe (réglable avec `SUBMIT_LIMIT_PER_MIN`), 5 tentatives orga / 10 min / IP, 10 tentatives de connexion équipe / 5 min / IP.
- Les fichiers ne sont servis que via `/files/<nom>` (liste blanche).
- Les flags sont comparés sans tenir compte de la casse, avec une comparaison à temps constant.
- Corps de requête limité à 64 Ko.
