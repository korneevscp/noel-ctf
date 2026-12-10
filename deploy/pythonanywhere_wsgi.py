import os
import sys

PROJECT = "/home/TON_PSEUDO/noel_ctf"

os.environ.setdefault("ORGA_USERNAME", "orga-ctf")

os.environ.setdefault("ORGA_PASSWORD", "REMPLACE-MOI-PAR-UN-VRAI-MDP")

os.environ.setdefault("COOKIE_SECURE", "1")

os.environ.setdefault("TRUST_PROXY", "1")

os.environ.setdefault("CTF_SECRETS_FILE", "/home/TON_PSEUDO/secrets.json")

if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

from app import app as application
