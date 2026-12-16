# honeypot/ml/profiling.py: group attacker sessions into behavioural profiles.
import sqlite3
import warnings
from collections import defaultdict
from contextlib import closing

from sklearn.cluster import KMeans
from sklearn.feature_extraction.text import TfidfVectorizer

from honeypot.config import DB

DOWNLOAD_WORDS = ("wget", "curl", "tftp", "chmod", "nc ")


def load_sessions(path=DB):
    """A session = every event sharing the same (ip, source port, service)."""
    with closing(sqlite3.connect(path, timeout=10)) as conn:
        rows = conn.execute(
            "SELECT src_ip, src_port, service, event, data FROM events ORDER BY id").fetchall()
    sessions = defaultdict(list)
    for ip, port, svc, event, data in rows:
        sessions[(ip, port, svc)].append((event, data or ""))
    return sessions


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


def name_profile(avg_logins, avg_cmds, download_share, service="", http_share=0.0):
    """Human-readable label from the average behaviour of a cluster."""
    if download_share >= 0.3:
        return "Dropper (tente de télécharger du malware)"
    if http_share >= 0.5:
        return "Crawler web (requêtes HTTP sur le faux routeur)"
    if avg_cmds >= 1.5:
        return "Explorateur (reconnaissance manuelle du système)"
    if avg_logins >= 3:
        return "Brute-force (essais massifs d'identifiants)"
    if avg_logins >= 0.5:
        return "Testeur d'identifiants (quelques essais de connexion)"
    return "Scanner / sonde (connexion sans interaction)"


def build_profiles(path=DB, k=4):
    sessions = load_sessions(path)
    keys = list(sessions)
    if len(keys) < 2:
        return []

    texts = [session_text(key[2], sessions[key]) for key in keys]
    vec = TfidfVectorizer(token_pattern=r"[A-Za-z0-9_./:-]+", sublinear_tf=True)
    matrix = vec.fit_transform(texts)

    k = min(k, len(keys))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")      # sklearn warns when data has few distinct points
        model = KMeans(n_clusters=k, n_init=10, random_state=42).fit(matrix)

    terms = vec.get_feature_names_out()
    profiles = []
    for cid in range(k):
        members = [keys[i] for i, lab in enumerate(model.labels_) if lab == cid]
        if not members:
            continue
        logins = [sum(1 for e, _ in sessions[m] if e == "login") for m in members]
        cmds = [[d for e, d in sessions[m] if e == "command"] for m in members]
        downloads = sum(1 for c in cmds if any(w in " ".join(c) for w in DOWNLOAD_WORDS))
        avg_logins = sum(logins) / len(members)
        avg_cmds = sum(len(c) for c in cmds) / len(members)
        center = model.cluster_centers_[cid]
        top_terms = [terms[j] for j in center.argsort()[::-1][:6] if center[j] > 0]
        profiles.append({
            "id": cid + 1,
            "name": name_profile(avg_logins, avg_cmds, downloads / len(members), "", sum(1 for m in members if m[2] == 'http') / len(members)),
            "size": len(members),
            "avg_logins": round(avg_logins, 1),
            "avg_cmds": round(avg_cmds, 1),
            "top_terms": top_terms,
            "ips": sorted({m[0] for m in members}),
        })
    return sorted(profiles, key=lambda p: -p["size"])


if __name__ == "__main__":
    for p in build_profiles():
        print(f"Profil {p['id']}: {p['name']}  ({p['size']} sessions)")
        print(f"   connexions moy.={p['avg_logins']}  commandes moy.={p['avg_cmds']}")
        print(f"   termes: {', '.join(p['top_terms'])}")
        print(f"   IP: {', '.join(p['ips'])}")
