# honeypot/config.py: loads config.yaml ONCE; every module imports CFG from here
from pathlib import Path
import yaml

# Project root = parent of the "honeypot" package folder.
# Using the file's location means it works no matter where you launch the program from.
ROOT = Path(__file__).resolve().parent.parent

with open(ROOT / "config.yaml") as f:
    CFG = yaml.safe_load(f)            # safe_load: never plain yaml.load

DB = str(ROOT / CFG["database"]["path"])   # absolute path to the SQLite file
