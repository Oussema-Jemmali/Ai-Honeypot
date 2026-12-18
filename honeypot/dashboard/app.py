"""Tableau de bord Flask (BF8, BF11), en LECTURE SEULE sur SQLite.
Pages : vue d'ensemble, sessions, détail de session, profils, export CSV.
Sécurité : requêtes SQL paramétrées, texte des attaquants échappé par Jinja,
export CSV neutralisé, aucune ressource externe (le honeypot est isolé).
"""
# honeypot/dashboard/app.py: read-only dashboard over the SQLite events table.
import csv
import io
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from flask import Flask, Response, render_template, request

from honeypot.config import CFG, DB
from honeypot.ml.profiling import build_profiles

DB_PATH = os.environ.get("HONEYPOT_DB", DB)
SERVICES = ["ssh", "telnet", "http"]
COLORS = {"ssh": "#38bdf8", "telnet": "#a78bfa", "http": "#34d399"}
PERIODS = {"1": "1 heure", "24": "24 heures", "168": "7 jours", "": "Tout"}
app = Flask(__name__)

EV_LOGIN = "event = 'login'"
EV_CMD = "event = 'command'"
EV_LOGIN_SEP = "event = 'login' AND instr(data, ':') > 0"


def query(sql, args=()):
    """SELECT only, always parameterised (no SQL injection possible)."""
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(sql, args)]


def filters():
    """Read ?period=&service=&ip= and build a safe WHERE clause."""
    period = request.args.get("period", "24")
    service = request.args.get("service", "")
    ip = request.args.get("ip", "").strip()
    where, args = [], []
    if period in ("1", "24", "168"):
        cutoff = datetime.now(timezone.utc) - timedelta(hours=int(period))
        where.append("ts >= ?")
        args.append(cutoff.isoformat())
    if service in SERVICES:
        where.append("service = ?")
        args.append(service)
    if ip:
        where.append("src_ip = ?")
        args.append(ip)
    return where, args, {"period": period, "service": service, "ip": ip}


def sql_where(where, extra=None):
    conds = where + ([extra] if extra else [])
    return (" WHERE " + " AND ".join(conds)) if conds else ""


def with_pct(rows):
    biggest = max((r["c"] for r in rows), default=1) or 1
    for r in rows:
        r["pct"] = round(100 * r["c"] / biggest)
    return rows


@app.route("/")
def index():
    where, args, f = filters()

    def W(extra=None):
        return sql_where(where, extra)

    def one(sql):
        return query(sql, args)[0]["n"]

    kpi = {
        "events": one(f"SELECT COUNT(*) AS n FROM events{W()}"),
        "sessions": one("SELECT COUNT(DISTINCT src_ip||':'||src_port||':'||service) AS n "
                        f"FROM events{W()}"),
        "ips": one(f"SELECT COUNT(DISTINCT src_ip) AS n FROM events{W()}"),
        "logins": one(f"SELECT COUNT(*) AS n FROM events{W(EV_LOGIN)}"),
        "commands": one(f"SELECT COUNT(*) AS n FROM events{W(EV_CMD)}"),
    }

    by_service = query("SELECT service, COUNT(*) AS c FROM events"
                       f"{W()} GROUP BY service ORDER BY c DESC", args)
    total = sum(r["c"] for r in by_service) or 1
    offset = 25
    for r in by_service:
        r["pct"] = round(100 * r["c"] / total, 1)
        r["offset"] = offset
        r["color"] = COLORS.get(r["service"], "#94a3b8")
        offset -= r["pct"]

    hours = query("SELECT substr(ts, 1, 13) AS h, COUNT(*) AS c FROM events"
                  f"{W()} GROUP BY h ORDER BY h DESC LIMIT 24", args)[::-1]
    peak = max((h["c"] for h in hours), default=1) or 1
    for h in hours:
        h["pct"] = max(4, round(100 * h["c"] / peak))
        h["label"] = h["h"][11:13] + "h"

    passwords = query("SELECT substr(data, instr(data, ':') + 1) AS label, COUNT(*) AS c "
                      f"FROM events{W(EV_LOGIN)} GROUP BY label ORDER BY c DESC LIMIT 8", args)
    users = query("SELECT substr(data, 1, instr(data, ':') - 1) AS label, COUNT(*) AS c "
                  f"FROM events{W(EV_LOGIN_SEP)} GROUP BY label ORDER BY c DESC LIMIT 8", args)
    top_ips = query("SELECT src_ip AS label, COUNT(*) AS c FROM events"
                    f"{W()} GROUP BY label ORDER BY c DESC LIMIT 8", args)
    commands = query("SELECT data AS label, COUNT(*) AS c FROM events"
                     f"{W(EV_CMD)} GROUP BY label ORDER BY c DESC LIMIT 8", args)
    recent = query("SELECT substr(ts, 12, 8) AS t, src_ip, service, event, data "
                   f"FROM events{W()} ORDER BY id DESC LIMIT 20", args)

    return render_template(
        "index.html", page="index", f=f, periods=PERIODS, services=SERVICES, kpi=kpi,
        by_service=by_service, hours=hours, passwords=with_pct(passwords),
        users=with_pct(users), top_ips=with_pct(top_ips), commands=with_pct(commands),
        recent=recent)


@app.route("/sessions")
def sessions():
    where, args, f = filters()
    rows = query(
        "SELECT src_ip, src_port, service, MIN(ts) AS start, COUNT(*) AS n, "
        "SUM(event = 'login') AS logins, SUM(event = 'command') AS cmds "
        f"FROM events{sql_where(where)} GROUP BY src_ip, src_port, service "
        "ORDER BY MIN(id) DESC LIMIT 100", args)
    for r in rows:
        r["start"] = r["start"][:19].replace("T", " ")
    return render_template("sessions.html", page="sessions", f=f, periods=PERIODS,
                           services=SERVICES, rows=rows)


@app.route("/session")
def session_detail():
    ip = request.args.get("ip", "")
    service = request.args.get("service", "")
    try:
        port = int(request.args.get("port", "0"))
    except ValueError:
        port = 0
    rows = query("SELECT substr(ts, 12, 8) AS t, event, data FROM events "
                 "WHERE src_ip = ? AND src_port = ? AND service = ? ORDER BY id", (ip, port, service))
    return render_template("session.html", page="sessions", ip=ip, port=port,
                           service=service, rows=rows)


@app.route("/profiles")
def profiles():
    return render_template("profiles.html", page="profiles", profiles=build_profiles(DB_PATH))


@app.route("/export.csv")
def export_csv():
    where, args, _ = filters()
    rows = query("SELECT ts, src_ip, src_port, service, event, data FROM events"
                 f"{sql_where(where)} ORDER BY id DESC", args)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["ts", "src_ip", "src_port", "service", "event", "data"])
    for r in rows:
        w.writerow([("'" + str(v)) if str(v).startswith(("=", "+", "-", "@")) else v
                    for v in r.values()])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=honeypot_events.csv"})


if __name__ == "__main__":
    dash = CFG["dashboard"]
    app.run(host=dash["host"], port=dash["port"], debug=False)
