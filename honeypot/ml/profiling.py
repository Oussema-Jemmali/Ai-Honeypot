"""Profilage des attaquants (BF9), apprentissage non supervisé.
1) chaque session reçoit un type de comportement (règles),
2) TF-IDF transforme les commandes en vecteurs, K-means regroupe les sessions,
3) un groupe porte le nom de son type majoritaire ; la pureté mesure la qualité.
k est choisi avec le score de silhouette.
"""
# honeypot/ml/profiling.py: group attacker sessions into behavioural profiles.
# 1) every session gets a behaviour type (rules)  2) TF-IDF + K-means group similar sessions
# 3) a group is named after the majority type of its sessions.
import sqlite3
import warnings
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.cluster import KMeans
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import silhouette_score

from honeypot.config import DB

TYPES = {
    "dropper": "Dropper (tente de télécharger du malware)",
    "crawler": "Crawler web (requêtes HTTP sur le faux routeur)",
    "explorateur": "Explorateur (reconnaissance manuelle du système)",
    "brute": "Brute-force (essais massifs d'identifiants)",
    "testeur": "Testeur d'identifiants (quelques essais de connexion)",
    "scanner": "Scanner / sonde (connexion sans interaction)",
}
SHORT = {"dropper": "Dropper", "crawler": "Crawler", "explorateur": "Explorateur",
         "brute": "Brute-force", "testeur": "Testeur", "scanner": "Scanner"}
BURST_MIN = 5          # brute-force signature: >= 5 short login sessions ...
BURST_SECONDS = 30     # ... from the same IP within 30 seconds
WEIGHT = 1.5           # weight of behaviour indicators next to the TF-IDF words


def load_sessions(path=DB):
    """A session = every event sharing the same (ip, source port, service)."""
    with closing(sqlite3.connect(path, timeout=10)) as conn:
        rows = conn.execute(
            "SELECT src_ip, src_port, service, event, data, ts FROM events ORDER BY id").fetchall()
    sessions = {}
    for ip, port, svc, event, data, ts in rows:
        s = sessions.setdefault((ip, port, svc), {"events": [], "start": None})
        s["events"].append((event, data or ""))
        if s["start"] is None:
            try:
                s["start"] = datetime.fromisoformat(ts)
            except (TypeError, ValueError):
                s["start"] = datetime.min
    return sessions


def commands_of(events):
    return [d for e, d in events if e == "command"]


def count_logins(events):
    return sum(1 for e, _ in events if e == "login")


def is_dropper_session(commands):
    """A dropper downloads a file AND sets it up (chmod / run it),
    or spends most of its session on downloads."""
    text = [c.lower() for c in commands]
    if not text:
        return False
    downloads = sum(1 for c in text if any(w in c for w in ("wget", "curl", "tftp")))
    setup = any(w in c for c in text for w in ("chmod", "./", "sh ", "bash "))
    return (downloads >= 1 and setup) or downloads / len(text) > 0.5


def find_bursts(sessions):
    """Sessions that belong to an automated login burst (hydra-like)."""
    groups = defaultdict(list)
    for key, s in sessions.items():
        ev = s["events"]
        if count_logins(ev) >= 1 and not commands_of(ev):
            groups[(key[0], key[2])].append((s["start"], key))
    bursts = set()
    for lst in groups.values():
        for t, key in lst:
            near = sum(1 for t2, _ in lst if abs((t2 - t).total_seconds()) <= BURST_SECONDS)
            if near >= BURST_MIN:
                bursts.add(key)
    return bursts


def session_type(service, events, burst=False):
    """Behaviour type of ONE session (first matching rule wins)."""
    cmds, logins = commands_of(events), count_logins(events)
    if service == "http":
        return "crawler"
    if is_dropper_session(cmds):
        return "dropper"
    if len(cmds) >= 2:
        return "explorateur"
    if logins >= 3 or burst:
        return "brute"
    if logins >= 1:
        return "testeur"
    return "scanner"


def session_text(service, events):
    """Turn one session into a text the vectorizer can read."""
    tokens = [f"svc_{service}"]
    for event, data in events:
        if event == "login":
            tokens.append("login_attempt")
        elif event == "command":
            tokens.append(data)
        elif event == "request":
            tokens.append("http_request " + data)
        elif event == "error":
            tokens.append("session_error")
    return " ".join(tokens)


def numeric_features(service, events, burst):
    cmds = commands_of(events)
    return [min(count_logins(events), 6) / 6, min(len(cmds), 10) / 10,
            1.0 if is_dropper_session(cmds) else 0.0,
            1.0 if service == "http" else 0.0,
            1.0 if burst else 0.0]


def choose_k(X, n, n_types):
    """Pick k with the silhouette score (needs 2 <= k < n)."""
    lo, hi = max(2, n_types), min(8, n - 1)
    best_k, best = min(n, lo), -1.0
    for k in range(lo, hi + 1):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            lab = KMeans(n_clusters=k, n_init=10, random_state=42).fit_predict(X)
        if len(set(lab)) < 2:
            continue
        score = silhouette_score(X, lab)
        if score > best:
            best, best_k = score, k
    return best_k


def build_profiles(path=DB, k=None):
    sessions = load_sessions(path)
    keys = list(sessions)
    n = len(keys)
    if n < 2:
        return []
    bursts = find_bursts(sessions)
    labels = [session_type(key[2], sessions[key]["events"], key in bursts) for key in keys]

    texts = [session_text(key[2], sessions[key]["events"]) for key in keys]
    vec = TfidfVectorizer(token_pattern=r"[A-Za-z0-9_./:-]+", sublinear_tf=True)
    tfidf = vec.fit_transform(texts)
    num = np.array([numeric_features(key[2], sessions[key]["events"], key in bursts)
                    for key in keys]) * WEIGHT
    X = hstack([tfidf, csr_matrix(num)]).tocsr()

    if k is None:
        k = choose_k(X, n, len(set(labels)))
    k = max(1, min(k, n))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        model = KMeans(n_clusters=k, n_init=10, random_state=42).fit(X)

    terms = vec.get_feature_names_out()
    nt = len(terms)
    groups = {}
    for cid in range(k):
        idx = [i for i, lab in enumerate(model.labels_) if lab == cid]
        if not idx:
            continue
        top = Counter(labels[i] for i in idx).most_common(1)[0][0]   # majority type
        g = groups.setdefault(top, {"idx": [], "center": np.zeros(nt)})
        g["idx"] += idx
        g["center"] += model.cluster_centers_[cid][:nt]

    profiles = []
    for top, g in groups.items():
        idx = g["idx"]
        members = [keys[i] for i in idx]
        evs = [sessions[m]["events"] for m in members]
        center = g["center"]
        mix = Counter(labels[i] for i in idx).most_common()
        profiles.append({
            "name": TYPES[top],
            "size": len(members),
            "avg_logins": round(sum(count_logins(e) for e in evs) / len(members), 1),
            "avg_cmds": round(sum(len(commands_of(e)) for e in evs) / len(members), 1),
            "top_terms": [terms[j] for j in center.argsort()[::-1][:6] if center[j] > 0],
            "ips": sorted({m[0] for m in members}),
            "mix": ", ".join(f"{SHORT[t]} {c}" for t, c in mix),
            "purity": round(100 * mix[0][1] / len(members)),
        })
    profiles.sort(key=lambda p: -p["size"])
    for i, p in enumerate(profiles, 1):
        p["id"] = i
    return profiles


if __name__ == "__main__":
    for p in build_profiles():
        print(f"Profil {p['id']}: {p['name']}  ({p['size']} sessions, pureté {p['purity']} %)")
        print(f"   connexions moy.={p['avg_logins']}  commandes moy.={p['avg_cmds']}")
        print(f"   répartition: {p['mix']}")
        print(f"   termes: {', '.join(p['top_terms'])}")
        print(f"   IP: {', '.join(p['ips'])}")
