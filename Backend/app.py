# -*- coding: utf-8 -*-
# Backend API til Fremmøde Protokol — Flask + PostgreSQL

import os
import secrets
import bcrypt
import jwt as pyjwt
import psycopg2
from contextlib import contextmanager
from datetime import time, datetime, timedelta
from zoneinfo import ZoneInfo
from functools import wraps
import csv
import io
import hashlib
from flask import Flask, request, jsonify, Response
from flask_mail import Mail, Message
from dotenv import load_dotenv

load_dotenv()
CET = ZoneInfo("Europe/Copenhagen")
app = Flask(__name__)

app.config.update(
    MAIL_SERVER         = os.getenv("MAIL_SERVER"),
    MAIL_PORT           = int(os.getenv("MAIL_PORT", 465)),
    MAIL_USE_SSL        = os.getenv("MAIL_USE_SSL", "true").lower() == "true",
    MAIL_USE_TLS        = False,
    MAIL_USERNAME       = os.getenv("MAIL_USERNAME"),
    MAIL_PASSWORD       = os.getenv("MAIL_PASSWORD"),
    MAIL_DEFAULT_SENDER = (os.getenv("MAIL_FROM_NAME", "Fremmøde Protokol"), os.getenv("MAIL_FROM")),
)
mail = Mail(app)


def hash_uid(uid: str) -> str:
    """SHA-256 hash af RFID-UID — one-way, kan ikke reverse-engineeres."""
    return hashlib.sha256(uid.upper().encode()).hexdigest()


# ── Hjælpefunktioner ──────────────────────
# Bruges af næsten alle endpoints nedenfor.

@contextmanager
def db():
    """Åbn databaseforbindelse og luk den automatisk bagefter."""
    conn = psycopg2.connect(
        host=os.getenv("DB_HOST", "db"), dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"), password=os.getenv("DB_PASSWORD"),
        port=os.getenv("DB_PORT", 5432),
    )
    cur = conn.cursor()
    try:
        yield conn, cur
    finally:
        cur.close()
        conn.close()


def fmt_time(t):
    """Formater time-objekt som HH:MM, ellers None."""
    return t.strftime("%H:%M") if isinstance(t, time) else None


def is_admin():
    """Fuld admin-adgang (admin-rolle)."""
    return request.teacher.get("role") == "admin"


def can_manage():
    """Brugerstyring — admin og studieadmin."""
    return request.teacher.get("role") in ("admin", "studieadmin")


def today_cet():
    return datetime.now(CET).date()


def now_cet():
    return datetime.now(CET).strftime("%H:%M")


def owns_class(cur, class_id, teacher_id):
    """Returnerer True hvis læreren ejer klassen."""
    cur.execute("SELECT 1 FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
    return cur.fetchone() is not None


# Bruges på alle browser-endpoints — returnerer 401 hvis token mangler eller er udløbet.
def jwt_required(f):
    """Decorator der kræver gyldigt JWT-token i Authorization-headeren."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Ikke autoriseret"}), 401
        try:
            request.teacher = pyjwt.decode(
                auth.split(" ", 1)[1], os.getenv("JWT_SECRET"), algorithms=["HS256"]
            )
        except pyjwt.ExpiredSignatureError:
            return jsonify({"error": "Session udløbet – log ind igen"}), 401
        except pyjwt.InvalidTokenError:
            return jsonify({"error": "Ugyldig token"}), 401
        return f(*args, **kwargs)
    return decorated


# Bruges på /api/scan og /api/log — kun ESP32 med korrekt nøgle må kalde disse.
def device_key_required(f):
    """Decorator der kræver gyldigt X-Device-Key header fra ESP32-enheder."""
    @wraps(f)
    def decorated(*args, **kwargs):
        expected = os.getenv("DEVICE_API_KEY", "")
        if not expected:
            return jsonify({"error": "Server-konfigurationsfejl"}), 500
        provided = request.headers.get("X-Device-Key", "")
        if not secrets.compare_digest(expected, provided):
            return jsonify({"error": "Ugyldig enhedsnøgle"}), 401
        return f(*args, **kwargs)
    return decorated


# ── Login ─────────────────────────────────
# Kaldes når brugeren trykker "Log ind" i browseren.
# Returnerer et JWT-token (gyldigt 8 timer) som frontend gemmer og sender med alle efterfølgende kald.

@app.route("/api/login", methods=["POST"])
def login():
    """Log ind med e-mail, forkortelse eller fornavn (ikke case-sensitiv)."""
    data       = request.get_json()
    identifier = (data.get("email") or "").strip().lower()
    password   = (data.get("password") or "")
    if not identifier or not password:
        return jsonify({"error": "Udfyld brugernavn og adgangskode"}), 400

    with db() as (_, cur):
        cur.execute(
            """
            SELECT t.id, t.name, t.role, ta.password_hash
            FROM teachers t
            JOIN teacher_accounts ta ON ta.teacher_id = t.id
            WHERE LOWER(t.email) = %s
               OR LOWER(SPLIT_PART(t.email, '@', 1)) = %s
            LIMIT 1
            """,
            (identifier, identifier),
        )
        row = cur.fetchone()

    if not row or not bcrypt.checkpw(password.encode(), row[3].encode()):
        return jsonify({"error": "Ugyldige loginoplysninger"}), 401

    teacher_id, name, role, _ = row
    token = pyjwt.encode(
        {"sub": teacher_id, "name": name, "role": role,
         "exp": datetime.now(CET) + timedelta(hours=8)},
        os.getenv("JWT_SECRET"), algorithm="HS256",
    )
    return jsonify({"token": token, "name": name, "role": role})


# ── Glemt / nulstil adgangskode ───────────
# To-trins flow: 1) brugeren beder om reset-mail → 2) klikker link og sætter ny kode.
# Token er single-use og udløber efter 1 time.

@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    """Generér reset-token og send det via e-mail. Token udløber efter 1 time."""
    email = (request.get_json().get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Mangler e-mail"}), 400

    with db() as (conn, cur):
        cur.execute("SELECT id, name FROM teachers WHERE LOWER(email) = %s", (email,))
        teacher = cur.fetchone()
        if not teacher:
            return jsonify({"error": "E-mailen er ikke tilknyttet en bruger"}), 404

        teacher_id, name = teacher
        token      = secrets.token_urlsafe(32)
        expires_at = datetime.now(CET) + timedelta(hours=1)

        cur.execute("DELETE FROM password_resets WHERE teacher_id = %s", (teacher_id,))
        cur.execute(
            "INSERT INTO password_resets (teacher_id, token, expires_at) VALUES (%s, %s, %s)",
            (teacher_id, token, expires_at),
        )
        conn.commit()

    base = os.getenv("RESET_BASE_URL", "https://localhost").rstrip("/")
    try:
        mail.send(Message(
            subject="Nulstil din adgangskode — Fremmøde Protokol",
            recipients=[email],
            html=f"""
            <div style="font-family:sans-serif;max-width:480px;margin:auto">
              <h2 style="color:#14B8C4">Fremmøde Protokol</h2>
              <p>Hej {name},</p>
              <p>Vi har modtaget en anmodning om at nulstille din adgangskode.</p>
              <p style="margin:24px 0">
                <a href="{base}/reset?token={token}"
                   style="background:#14B8C4;color:#031926;padding:12px 24px;
                          border-radius:8px;text-decoration:none;font-weight:700">
                  Nulstil adgangskode
                </a>
              </p>
              <p style="color:#888;font-size:13px">
                Linket udløber om 1 time. Hvis du ikke anmodede om dette, kan du ignorere mailen.
              </p>
            </div>"""
        ))
    except Exception as e:
        return jsonify({"error": f"Email kunne ikke sendes: {e}"}), 500

    return jsonify({"ok": True})


@app.route("/api/reset-password", methods=["POST"])
def reset_password():
    """Valider reset-token og gem ny adgangskode. Token er single-use."""
    data     = request.get_json()
    token    = (data.get("token") or "").strip()
    password = (data.get("password") or "")
    if not token or len(password) < 8:
        return jsonify({"error": "Ugyldigt token eller for kort adgangskode (mindst 8 tegn)"}), 400

    with db() as (conn, cur):
        cur.execute(
            "SELECT teacher_id FROM password_resets WHERE token = %s AND used = FALSE AND expires_at > NOW()",
            (token,),
        )
        row = cur.fetchone()
        if not row:
            return jsonify({"error": "Linket er ugyldigt eller udløbet"}), 400

        new_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()
        cur.execute("UPDATE teacher_accounts SET password_hash = %s WHERE teacher_id = %s", (new_hash, row[0]))
        cur.execute("UPDATE password_resets SET used = TRUE WHERE token = %s", (token,))
        conn.commit()

    return jsonify({"ok": True})


# ── Overblik ──────────────────────────────
# Kaldes når dashboard-siden indlæses. Returnerer dagens tal:
# antal fremmødte, fraværende og klasser — filtreret efter rolle (lærer/admin).

@app.route("/api/overview")
@jwt_required
def overview():
    teacher_id = request.teacher["sub"]
    today      = today_cet()

    with db() as (_, cur):
        if can_manage():
            cur.execute("SELECT COUNT(*) FROM classes")
            num_classes = cur.fetchone()[0]
            cur.execute(
                "SELECT COUNT(DISTINCT student_id) FROM attendance WHERE date = %s AND status = 'fremmødt'",
                (today,),
            )
        else:
            cur.execute("SELECT COUNT(*) FROM classes WHERE teacher_id = %s", (teacher_id,))
            num_classes = cur.fetchone()[0]
            cur.execute(
                """
                SELECT COUNT(DISTINCT a.student_id)
                FROM attendance a JOIN classes c ON c.id = a.class_id
                WHERE c.teacher_id = %s AND a.date = %s AND a.status = 'fremmødt'
                """,
                (teacher_id, today),
            )
        present = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM students")
        total = cur.fetchone()[0]

    return jsonify({"klasser": num_classes, "fremmødt": present, "fraværende": max(0, total - present)})


# ── Klasser ───────────────────────────────
# Kaldes når læreren åbner overblik-siden og vælger klasse.
# Admin får alle klasser, lærer kun sine egne.

@app.route("/api/classes")
@jwt_required
def classes():
    teacher_id = request.teacher["sub"]

    with db() as (_, cur):
        cur.execute("SELECT COUNT(*) FROM students")
        total_students = cur.fetchone()[0]

        if can_manage():
            cur.execute(
                "SELECT c.id, c.name, t.name FROM classes c JOIN teachers t ON t.id = c.teacher_id ORDER BY c.id"
            )
            rows = cur.fetchall()
            return jsonify([{"id": r[0], "name": r[1], "teacher": r[2], "elever": total_students} for r in rows])
        else:
            cur.execute("SELECT id, name FROM classes WHERE teacher_id = %s ORDER BY id", (teacher_id,))
            rows = cur.fetchall()
            return jsonify([{"id": r[0], "name": r[1], "elever": total_students} for r in rows])


# ── Elever med dagens fremmøde ────────────
# Kaldes når læreren klikker på en klasse. Viser alle elever og deres
# fremmødestatus for i dag — "fremmødt" sættes automatisk ved RFID-scan.

@app.route("/api/classes/<int:class_id>/students")
@jwt_required
def class_students(class_id):
    teacher_id = request.teacher["sub"]

    with db() as (_, cur):
        if not can_manage() and not owns_class(cur, class_id, teacher_id):
            return jsonify({"error": "Adgang nægtet"}), 403

        cur.execute(
            """
            SELECT s.id, s.name, COALESCE(a.status, 'fraværende'), a.scanned_at
            FROM students s
            LEFT JOIN attendance a ON a.student_id = s.id AND a.class_id = %s AND a.date = %s
            ORDER BY s.name
            """,
            (class_id, today_cet()),
        )
        rows = cur.fetchall()

    return jsonify([{"id": r[0], "name": r[1], "status": r[2], "tidspunkt": fmt_time(r[3])} for r in rows])


# ── Export CSV ────────────────────────────
# Kaldes når læreren klikker "Download CSV" i rapporter-fanen.
# Genererer en pivot-tabel: elever × datoer, med fremmødestatus per celle.
# BOM-prefix sikrer at Excel åbner filen med korrekt dansk tegnsæt.

@app.route("/api/classes/<int:class_id>/export")
@jwt_required
def export_csv(class_id):
    """Download fremmøde for klassen som CSV — seneste 30 dage."""
    teacher_id = request.teacher["sub"]
    days       = request.args.get("days", 30, type=int)

    with db() as (_, cur):
        if not can_manage() and not owns_class(cur, class_id, teacher_id):
            return jsonify({"error": "Adgang nægtet"}), 403

        cur.execute("SELECT name FROM classes WHERE id = %s", (class_id,))
        class_row = cur.fetchone()
        class_name = class_row[0] if class_row else f"klasse_{class_id}"

        # Hent alle session-dage i perioden
        cur.execute(
            """
            SELECT DISTINCT date FROM attendance
            WHERE class_id = %s AND date >= CURRENT_DATE - INTERVAL '1 day' * %s
            ORDER BY date
            """,
            (class_id, days),
        )
        dates = [r[0] for r in cur.fetchall()]

        # Hent alle elever med deres fremmøde per dag
        cur.execute(
            """
            SELECT s.name, a.date, a.status, a.scanned_at
            FROM students s
            LEFT JOIN attendance a ON a.student_id = s.id
                AND a.class_id = %s
                AND a.date >= CURRENT_DATE - INTERVAL '1 day' * %s
            ORDER BY s.name, a.date
            """,
            (class_id, days),
        )
        rows = cur.fetchall()

    # Byg opslagstabel: {student_name: {date: (status, time)}}
    DA_DAYS = ['Mandag','Tirsdag','Onsdag','Torsdag','Fredag','Lørdag','Søndag']
    data: dict = {}
    for name, d, status, scanned_at in rows:
        if name not in data:
            data[name] = {}
        if d:
            data[name][d] = (status, fmt_time(scanned_at))

    # Skriv CSV til hukommelse
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")

    # Overskriftsrække: Elev + én kolonne per dag
    header = ["Elev"] + [f"{DA_DAYS[d.weekday()]} {d.strftime('%d/%m/%Y')}" for d in dates]
    writer.writerow(header)

    for student_name in sorted(data.keys()):
        row = [student_name]
        for d in dates:
            status, t = data[student_name].get(d, ("Fraværende", ""))
            cell = "Fremmødt" if status == "fremmødt" else "Fraværende"
            if t:
                cell += f" ({t})"
            row.append(cell)
        writer.writerow(row)

    filename = f"{class_name}_fremmøde_{today_cet()}.csv"
    return Response(
        "﻿" + output.getvalue(),  # BOM så Excel åbner med korrekt encoding
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
    )


# ── Registrér fremmøde (manuelt) ──────────
# Kaldes når læreren manuelt klikker på en elevs navn på overblik-siden
# for at skifte status (fremmødt ↔ fraværende) uden RFID-scanning.

@app.route("/api/attendance", methods=["POST"])
@jwt_required
def mark_attendance():
    """scanned_at opdateres kun ved statusskift — ikke ved gentagne kald."""
    teacher_id = request.teacher["sub"]
    data       = request.get_json()
    student_id = data.get("student_id")
    class_id   = data.get("class_id")
    status     = data.get("status", "fremmødt")
    if not class_id:
        return jsonify({"error": "Mangler class_id"}), 400

    with db() as (conn, cur):
        if not can_manage() and not owns_class(cur, class_id, teacher_id):
            return jsonify({"error": "Adgang nægtet"}), 403

        # Når fremmødet fjernes sættes scanned_at til NULL — ellers opdateres kun ved statusskift
        scanned = None if status == "fraværende" else now_cet()
        cur.execute(
            """
            INSERT INTO attendance (student_id, class_id, date, status, scanned_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (student_id, class_id, date) DO UPDATE SET
                status     = EXCLUDED.status,
                scanned_at = CASE
                    WHEN EXCLUDED.status = 'fraværende'                        THEN NULL
                    WHEN attendance.status IS DISTINCT FROM EXCLUDED.status    THEN EXCLUDED.scanned_at
                    ELSE attendance.scanned_at
                END
            """,
            (student_id, class_id, today_cet(), status, scanned),
        )
        conn.commit()

    return jsonify({"ok": True})


# ── RFID-scanning (ESP32) ─────────────────
# Flowdiagram → "POST /api/scan" → "Kortregistrering aktiv?" → "Kender vi UID-hash?" → "Upsert attendance (UNIQUE per dag)" → "Return: ok=true, name"

@app.route("/api/scan", methods=["POST"])
@device_key_required
def scan():
    """
    RFID-scanning fra ESP32.
    Returnerer altid JSON, også ved fejl, så ESP32 ikke kun får HTML 500.
    """
    try:
        data = request.get_json(silent=True) or {}
        uid = (data.get("uid") or "").strip().upper()
        class_id = data.get("class_id")
        unit_id = (data.get("unit_id") or "").strip()

        if not uid or not class_id:
            return jsonify({
                "ok": False,
                "registered": False,
                "error": "Mangler uid eller class_id"
            }), 400

        try:
            class_id = int(class_id)
        except Exception:
            return jsonify({
                "ok": False,
                "registered": False,
                "error": "class_id skal være et tal"
            }), 400

        uid_hash = hash_uid(uid)

        # Hvis et registreringsvindue er aktivt, tilknyttes kortet til den ventende elev
        if (_card_reg.get("student_id") and
                _card_reg.get("expires_at") and
                datetime.now(CET) <= _card_reg["expires_at"] and
                _card_reg.get("uid") is None):
            with db() as (conn, cur):
                # Tjek om kortet allerede tilhører en anden elev
                cur.execute(
                    "SELECT name FROM students WHERE rfid_uid = %s AND id != %s",
                    (uid_hash, _card_reg["student_id"]),
                )
                owner = cur.fetchone()
                if owner:
                    _card_reg["conflict"] = owner[0]
                    return jsonify({"ok": True, "registered": False,
                                    "conflict": True}), 200
                # Gem SHA-256 hash — selve UID'en gemmes aldrig i databasen
                cur.execute(
                    "UPDATE students SET rfid_uid = %s WHERE id = %s",
                    (uid_hash, _card_reg["student_id"]),
                )
                cur.execute("SELECT name FROM students WHERE id = %s", (_card_reg["student_id"],))
                student_row = cur.fetchone()
                conn.commit()
            # Log kortregistreringen — ikke kritisk, scan fejler ikke hvis logging fejler
            try:
                import json as _json
                with db() as (lconn, lcur):
                    lcur.execute(
                        "INSERT INTO device_logs (unit_id, level, event, details) VALUES (%s,'REG','CARD_REGISTERED',%s)",
                        (unit_id or None, _json.dumps({"student": student_row[0] if student_row else "", "uid": uid}))
                    )
                    lconn.commit()
            except Exception:
                pass
            _card_reg["uid"] = uid_hash
            return jsonify({"ok": True, "registered": True,
                            "mode": "card_registration",
                            "name": student_row[0] if student_row else ""}), 200

        with db() as (conn, cur):
            cur.execute("SELECT id FROM classes WHERE id = %s", (class_id,))
            if not cur.fetchone():
                return jsonify({
                    "ok": False,
                    "registered": False,
                    "error": f"Ukendt class_id: {class_id}"
                }), 404

            # Slå UID-hash op — finder kun eleven hvis kortet er registreret
            cur.execute("SELECT id, name FROM students WHERE rfid_uid = %s", (uid_hash,))
            student = cur.fetchone()
            if not student:
                # Ukendt kort — log og returner fejl til ESP32
                try:
                    import json as _json
                    cur.execute(
                        "INSERT INTO device_logs (unit_id, level, event, details) VALUES (%s,'WARN','UNKNOWN_CARD',%s)",
                        (unit_id or None, _json.dumps({"class_id": class_id}))
                    )
                    conn.commit()
                except Exception:
                    pass
                return jsonify({
                    "ok": False,
                    "registered": False,
                    "error": "Ukendt kort"
                }), 404

            student_id, student_name = student

            # Upsert fremmøde — re-scan samme dag overskriver ikke tidspunktet
            cur.execute(
                """
                INSERT INTO attendance (student_id, class_id, date, status, scanned_at, unit_id)
                VALUES (%s, %s, %s, 'fremmødt', %s, %s)
                ON CONFLICT (student_id, class_id, date) DO UPDATE SET
                    status = 'fremmødt',
                    scanned_at = COALESCE(attendance.scanned_at, EXCLUDED.scanned_at),
                    unit_id    = COALESCE(attendance.unit_id,    EXCLUDED.unit_id)
                """,
                (student_id, class_id, today_cet(), now_cet(), unit_id or None)
            )
            conn.commit()
            # Log godkendt scan — ikke kritisk, scan fejler ikke hvis logging fejler
            try:
                import json as _json
                with db() as (lconn, lcur):
                    lcur.execute(
                        "INSERT INTO device_logs (unit_id, level, event, details) VALUES (%s,'OK','SCAN_OK',%s)",
                        (unit_id or None, _json.dumps({"student": student_name, "class_id": class_id}))
                    )
                    lconn.commit()
            except Exception:
                pass

        return jsonify({
            "ok": True,
            "registered": True,
            "name": student_name
        }), 200

    except Exception as e:
        print(f"[API/scan] FEJL: {type(e).__name__}: {e}")
        return jsonify({
            "ok": False,
            "registered": False,
            "error": "Serverfejl"
        }), 500


# ── Statistik — lærer ─────────────────────
# Kaldes når læreren åbner rapporter-fanen.
# Returnerer fremmødehistorik per dag og per elev for lærerens egne klasser.

@app.route("/api/stats")
@jwt_required
def stats():
    teacher_id = request.teacher["sub"]
    days       = request.args.get("days", 30, type=int)
    class_id   = request.args.get("class_id", None, type=int)

    with db() as (_, cur):
        cur.execute("SELECT id, name FROM classes WHERE teacher_id = %s ORDER BY id", (teacher_id,))
        teacher_classes = [{"id": r[0], "name": r[1]} for r in cur.fetchall()]
        if not teacher_classes:
            return jsonify({"classes": [], "selected_class": None, "history": [],
                            "students": [], "total_students": 0, "total_days": 0,
                            "session_days": 0, "avg_pct": 0})

        sel = next((c for c in teacher_classes if c["id"] == class_id), teacher_classes[0])
        cid = sel["id"]

        cur.execute("SELECT COUNT(*) FROM students")
        total = cur.fetchone()[0]

        cur.execute(
            """
            SELECT a.date, COUNT(CASE WHEN a.status = 'fremmødt' THEN 1 END)
            FROM attendance a
            WHERE a.class_id = %s AND a.date >= CURRENT_DATE - INTERVAL '1 day' * %s
            GROUP BY a.date ORDER BY a.date DESC
            """, (cid, days),
        )
        day_rows     = cur.fetchall()
        session_days = len(day_rows)

        cur.execute("SELECT COUNT(DISTINCT date) FROM attendance WHERE class_id = %s", (cid,))
        total_days = cur.fetchone()[0]

        cur.execute(
            """
            SELECT s.id, s.name, COUNT(CASE WHEN a.status = 'fremmødt' THEN 1 END)
            FROM students s
            LEFT JOIN attendance a ON a.student_id = s.id AND a.class_id = %s
                  AND a.date >= CURRENT_DATE - INTERVAL '1 day' * %s
            GROUP BY s.id, s.name ORDER BY 3 ASC, s.name ASC
            """, (cid, days),
        )
        stu_rows = cur.fetchall()

    history = [{"dato": r[0].isoformat(), "fremmødt": r[1], "fraværende": total - r[1],
                "total": total, "pct": round(r[1] / total * 100, 1) if total else 0}
               for r in day_rows]
    avg_pct  = round(sum(h["pct"] for h in history) / len(history), 1) if history else 0
    students = [{"id": r[0], "name": r[1], "present": r[2],
                 "absent": max(0, session_days - r[2]), "total_sessions": session_days,
                 "pct": round(r[2] / session_days * 100, 1) if session_days else 0}
                for r in stu_rows]

    return jsonify({"classes": teacher_classes, "selected_class": sel, "history": history,
                    "students": students, "total_students": total,
                    "total_days": total_days, "session_days": session_days, "avg_pct": avg_pct})


# ── Statistik — admin ─────────────────────
# Kaldes når admin åbner rapporter-fanen.
# Returnerer summary per fag + en elevmatrix der viser fremmøde på tværs af alle fag.
# Bruger CROSS JOIN så alle elev/fag-kombinationer er med, også uden fremmødedata.

@app.route("/api/admin/stats")
@jwt_required
def admin_stats():
    """Komplet oversigt for admin: per-fag summary + elevmatrix på tværs af alle fag."""
    if not can_manage():
        return jsonify({"error": "Kun for administratorer"}), 403

    days = request.args.get("days", 30, type=int)

    with db() as (_, cur):
        cur.execute(
            "SELECT c.id, c.name, t.name FROM classes c JOIN teachers t ON t.id = c.teacher_id ORDER BY c.id"
        )
        subjects = [{"id": r[0], "name": r[1], "teacher": r[2]} for r in cur.fetchall()]

        cur.execute("SELECT COUNT(*) FROM students")
        total_students = cur.fetchone()[0]

        # Antal undervisningsdage og fremmødte per fag — ét samlet kald i stedet for N
        cur.execute(
            """
            SELECT class_id,
                   COUNT(DISTINCT date) AS session_days,
                   COUNT(CASE WHEN status = 'fremmødt' THEN 1 END) AS present
            FROM attendance
            WHERE date >= CURRENT_DATE - INTERVAL '1 day' * %s
            GROUP BY class_id
            """, (days,),
        )
        agg = {r[0]: {"sessions": r[1], "present": r[2]} for r in cur.fetchall()}

        # Elevmatrix: CROSS JOIN sikrer alle kombinationer selv uden fremmødedata
        cur.execute(
            """
            SELECT s.id, s.name, c.id,
                   COUNT(CASE WHEN a.status = 'fremmødt' THEN 1 END)
            FROM students s
            CROSS JOIN classes c
            LEFT JOIN attendance a ON a.student_id = s.id AND a.class_id = c.id
                  AND a.date >= CURRENT_DATE - INTERVAL '1 day' * %s
            GROUP BY s.id, s.name, c.id
            ORDER BY s.name, c.id
            """, (days,),
        )
        matrix_rows = cur.fetchall()

    subject_stats = []
    for s in subjects:
        a        = agg.get(s["id"], {"sessions": 0, "present": 0})
        possible = a["sessions"] * total_students
        subject_stats.append({**s, "session_days": a["sessions"], "present_total": a["present"],
                               "pct": round(a["present"] / possible * 100, 1) if possible else 0})

    # Pivot til {elev_id: {fag_id(str): {present, sessions, pct}}}
    pivot = {}
    for sid, sname, cid, present in matrix_rows:
        if sid not in pivot:
            pivot[sid] = {"id": sid, "name": sname, "subjects": {}}
        sess = agg.get(cid, {}).get("sessions", 0)
        pivot[sid]["subjects"][str(cid)] = {
            "present": present, "sessions": sess,
            "pct": round(present / sess * 100, 1) if sess else 0,
        }

    students = []
    for s in pivot.values():
        tp = sum(v["present"]  for v in s["subjects"].values())
        ts = sum(v["sessions"] for v in s["subjects"].values())
        s["total_present"] = tp
        s["total_sessions"] = ts
        s["total_pct"] = round(tp / ts * 100, 1) if ts else 0
        students.append(s)

    return jsonify({"subjects": subject_stats, "students": students,
                    "total_students": total_students, "days": days})


# ── Lærere (admin) ────────────────────────
# GET: liste over alle lærere — vises i brugere-fanen.
# POST: invitér ny lærer via e-mail. Læreren oprettes IKKE i databasen endnu —
#       det sker først når de klikker aktiveringslinket (se /api/activate).
# DELETE: slet lærer inkl. alle tilknyttede klasser og fremmødedata.

@app.route("/api/admin/teachers", methods=["GET"])
@jwt_required
def admin_list_teachers():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (_, cur):
        cur.execute("SELECT id, name, email, role FROM teachers ORDER BY id")
        rows = cur.fetchall()
    return jsonify([{"id": r[0], "name": r[1], "email": r[2], "role": r[3]} for r in rows])


@app.route("/api/admin/teachers", methods=["POST"])
@jwt_required
def admin_invite_teacher():
    """
    Send invitationsmail til ny lærer.
    Læreren oprettes IKKE i databasen endnu — det sker ved aktivering.
    Hvis mailen ikke kan sendes, oprettes invitationen ikke.
    """
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    data  = request.get_json()
    name  = (data.get("name")  or "").strip()
    email = (data.get("email") or "").strip().lower()
    role  = data.get("role", "teacher")
    if not name or not email:
        return jsonify({"error": "Navn og e-mail er påkrævet"}), 400

    with db() as (conn, cur):
        # Tjek at e-mailen ikke allerede er i brug
        cur.execute("SELECT 1 FROM teachers WHERE LOWER(email) = %s", (email,))
        if cur.fetchone():
            return jsonify({"error": "E-mailen er allerede registreret"}), 409

        # Slet evt. ubrugt eksisterende invitation til samme e-mail
        cur.execute("DELETE FROM teacher_invitations WHERE email = %s AND used = FALSE", (email,))

        token      = secrets.token_urlsafe(32)
        expires_at = datetime.now(CET) + timedelta(hours=48)
        cur.execute(
            "INSERT INTO teacher_invitations (name, email, role, token, expires_at) VALUES (%s, %s, %s, %s, %s)",
            (name, email, role, token, expires_at),
        )
        conn.commit()

    base = os.getenv("RESET_BASE_URL", "https://localhost").rstrip("/")
    try:
        mail.send(Message(
            subject="Du er inviteret til Fremmøde Protokol",
            recipients=[email],
            html=f"""
            <div style="font-family:sans-serif;max-width:480px;margin:auto">
              <h2 style="color:#14B8C4">Fremmøde Protokol</h2>
              <p>Hej {name},</p>
              <p>Du er inviteret som lærer på <strong>UCN Fremmøde Protokol</strong>.</p>
              <p>Klik på knappen nedenfor for at aktivere din konto og vælge en adgangskode.</p>
              <p style="margin:24px 0">
                <a href="{base}/activate?token={token}"
                   style="background:#14B8C4;color:#031926;padding:12px 24px;
                          border-radius:8px;text-decoration:none;font-weight:700">
                  Aktivér min konto
                </a>
              </p>
              <p style="color:#888;font-size:13px">Linket er gyldigt i 48 timer.</p>
            </div>"""
        ))
    except Exception as e:
        # Mail fejlede — slet invitationen så der ikke hænger et ubrugeligt token
        with db() as (conn, cur):
            cur.execute("DELETE FROM teacher_invitations WHERE token = %s", (token,))
            conn.commit()
        return jsonify({"error": f"Email kunne ikke sendes: {e}"}), 500

    return jsonify({"name": name, "email": email})


@app.route("/api/admin/teachers/<int:tid>", methods=["DELETE"])
@jwt_required
def admin_delete_teacher(tid):
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (conn, cur):
        cur.execute("SELECT name FROM teachers WHERE id = %s", (tid,))
        row = cur.fetchone()
        if not row: return jsonify({"error": "Ikke fundet"}), 404
        # Ryd op i klasser og fremmøde tilknyttet læreren
        cur.execute("SELECT id FROM classes WHERE teacher_id = %s", (tid,))
        class_ids = [r[0] for r in cur.fetchall()]
        for cid in class_ids:
            cur.execute("DELETE FROM attendance WHERE class_id = %s", (cid,))
        cur.execute("DELETE FROM classes WHERE teacher_id = %s", (tid,))
        cur.execute("DELETE FROM teacher_invitations WHERE email = (SELECT email FROM teachers WHERE id = %s)", (tid,))
        cur.execute("DELETE FROM password_resets WHERE teacher_id = %s", (tid,))
        cur.execute("DELETE FROM teacher_accounts WHERE teacher_id = %s", (tid,))
        cur.execute("DELETE FROM teachers WHERE id = %s", (tid,))
        conn.commit()
    return jsonify({"ok": True})


# ── Aktivering ────────────────────────────
# Kaldes når en ny lærer klikker aktiveringslinket i sin invitationsmail.
# GET: returner navn/email fra invitation (til pre-udfyldning i formularen).
# POST: opret lærer i databasen og gem bcrypt-hashet adgangskode. Token markeres brugt.

@app.route("/api/activate", methods=["GET"])
def activate_info():
    """Returner invitationens navn/email ud fra token — til pre-udfyldning i formularen."""
    token = request.args.get("token", "")
    with db() as (_, cur):
        cur.execute(
            "SELECT name, email FROM teacher_invitations WHERE token = %s AND used = FALSE AND expires_at > NOW()",
            (token,),
        )
        row = cur.fetchone()
    if not row:
        return jsonify({"error": "Linket er ugyldigt eller udløbet"}), 400
    return jsonify({"name": row[0], "email": row[1]})


@app.route("/api/activate", methods=["POST"])
def activate():
    """Opret lærer i databasen og gem adgangskode. Kræver gyldigt invitationstoken."""
    data     = request.get_json()
    token    = (data.get("token")    or "").strip()
    password = (data.get("password") or "")
    if not token or len(password) < 8:
        return jsonify({"error": "Ugyldigt token eller for kort adgangskode (mindst 8 tegn)"}), 400

    with db() as (conn, cur):
        cur.execute(
            "SELECT name, email, role FROM teacher_invitations WHERE token = %s AND used = FALSE AND expires_at > NOW()",
            (token,),
        )
        inv = cur.fetchone()
        if not inv:
            return jsonify({"error": "Linket er ugyldigt eller udløbet"}), 400

        name, email, role = inv

        cur.execute("SELECT id FROM teachers WHERE LOWER(email) = %s", (email.lower(),))
        if cur.fetchone():
            return jsonify({"error": "Kontoen er allerede aktiveret"}), 409

        cur.execute(
            "INSERT INTO teachers (name, email, role) VALUES (%s, %s, %s) RETURNING id",
            (name, email, role),
        )
        teacher_id = cur.fetchone()[0]
        pw_hash    = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()
        cur.execute(
            "INSERT INTO teacher_accounts (teacher_id, password_hash) VALUES (%s, %s)",
            (teacher_id, pw_hash),
        )
        cur.execute("UPDATE teacher_invitations SET used = TRUE WHERE token = %s", (token,))
        conn.commit()

    return jsonify({"ok": True, "name": name})


# ── Elever (admin) ────────────────────────
# GET: liste over alle elever — vises i brugere-fanen med kortstatusindikator.
# POST: opret ny elev (navn kun — RFID-kort tilknyttes separat via kortregistrering).
# DELETE /:id: slet elev inkl. al fremmødedata.
# DELETE /:id/card: fjern RFID-tilknytning (rfid_uid = NULL) uden at slette eleven.

@app.route("/api/admin/students", methods=["GET"])
@jwt_required
def admin_list_students():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (_, cur):
        cur.execute(
            "SELECT id, name, rfid_uid IS NOT NULL AS has_card FROM students ORDER BY name"
        )
        rows = cur.fetchall()
    return jsonify([{"id": r[0], "name": r[1], "has_card": r[2]} for r in rows])


@app.route("/api/admin/students", methods=["POST"])
@jwt_required
def admin_create_student():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    name = (request.get_json().get("name") or "").strip()
    if not name: return jsonify({"error": "Navn er påkrævet"}), 400
    with db() as (conn, cur):
        cur.execute("INSERT INTO students (name) VALUES (%s) RETURNING id", (name,))
        new_id = cur.fetchone()[0]
        conn.commit()
    return jsonify({"id": new_id, "name": name}), 201


@app.route("/api/admin/students/<int:sid>", methods=["DELETE"])
@jwt_required
def admin_delete_student(sid):
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (conn, cur):
        cur.execute("SELECT id FROM students WHERE id = %s", (sid,))
        if not cur.fetchone(): return jsonify({"error": "Ikke fundet"}), 404
        cur.execute("DELETE FROM attendance WHERE student_id = %s", (sid,))
        cur.execute("DELETE FROM students WHERE id = %s", (sid,))
        conn.commit()
    return jsonify({"ok": True})


@app.route("/api/admin/students/<int:sid>/card", methods=["DELETE"])
@jwt_required
def admin_remove_card(sid):
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (conn, cur):
        cur.execute("UPDATE students SET rfid_uid = NULL WHERE id = %s RETURNING id", (sid,))
        row = cur.fetchone()
        if not row: return jsonify({"error": "Ikke fundet"}), 404
        conn.commit()
    return jsonify({"ok": True})


# ── Klasser (admin) ───────────────────────
# POST: opret ny klasse med tilknyttet lærer.
# DELETE: slet klasse (fremmødedata slettes automatisk via CASCADE).

@app.route("/api/admin/classes", methods=["POST"])
@jwt_required
def admin_create_class():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    data       = request.get_json()
    name       = (data.get("name") or "").strip()
    teacher_id = data.get("teacher_id")
    if not name or not teacher_id: return jsonify({"error": "Navn og lærer er påkrævet"}), 400
    with db() as (conn, cur):
        cur.execute(
            "INSERT INTO classes (name, teacher_id) VALUES (%s, %s) RETURNING id",
            (name, teacher_id),
        )
        new_id = cur.fetchone()[0]
        conn.commit()
    return jsonify({"id": new_id, "name": name}), 201


@app.route("/api/admin/classes/<int:cid>", methods=["DELETE"])
@jwt_required
def admin_delete_class(cid):
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    with db() as (conn, cur):
        cur.execute("DELETE FROM classes WHERE id = %s RETURNING name", (cid,))
        row = cur.fetchone()
        if not row: return jsonify({"error": "Ikke fundet"}), 404
        conn.commit()
    return jsonify({"ok": True})


# ── RFID-kortregistrering ─────────────────
# Flowdiagram → "Kortregistrering aktiv?" → "Gem SHA-256 hash i students" → "Log: CARD_REGISTERED"
# Kaldes når admin vil knytte et fysisk RFID-kort til en elev.
# Flow: admin klikker "Registrér kort" → start åbner 90s vindue (in-memory) →
#       ESP32 scanner næste kort → /api/scan registrerer det → status polles af frontend.
#
# In-memory tilstand — ét aktivt vindue ad gangen (deles på tværs af alle requests):

# Simpel in-memory tilstand — ét aktivt registreringsvindue ad gangen
_card_reg: dict = {
    "student_id": None,
    "expires_at": None,
    "uid":        None,
    "conflict":   None,   # navn på elev der allerede ejer kortet
}


@app.route("/api/admin/register-card/start", methods=["POST"])
@jwt_required
def reg_card_start():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    student_id = request.get_json().get("student_id")
    if not student_id: return jsonify({"error": "Mangler student_id"}), 400
    _card_reg["student_id"] = student_id
    _card_reg["expires_at"] = datetime.now(CET) + timedelta(seconds=90)
    _card_reg["uid"]        = None
    _card_reg["conflict"]   = None
    return jsonify({"ok": True})


@app.route("/api/admin/register-card/status")
@jwt_required
def reg_card_status():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    if _card_reg["student_id"] is None:
        return jsonify({"status": "idle"})
    if _card_reg["conflict"]:
        owner = _card_reg["conflict"]
        _card_reg["conflict"] = None   # nulstil efter aflæsning
        return jsonify({"status": "conflict", "owner": owner})
    if _card_reg["uid"]:
        return jsonify({"status": "done"})
    remaining = (_card_reg["expires_at"] - datetime.now(CET)).total_seconds()
    if remaining <= 0:
        _card_reg["student_id"] = None
        return jsonify({"status": "expired"})
    return jsonify({"status": "waiting", "remaining": int(remaining)})


@app.route("/api/admin/register-card/cancel", methods=["POST"])
@jwt_required
def reg_card_cancel():
    if not can_manage(): return jsonify({"error": "Kun admin"}), 403
    _card_reg["student_id"] = None
    _card_reg["uid"]        = None
    _card_reg["conflict"]   = None
    return jsonify({"ok": True})


@app.route("/api/admin/register-card/scan", methods=["POST"])
@device_key_required
def reg_card_scan():
    """Kortscanning fra logunit under registreringsvindue."""
    uid = (request.get_json().get("uid") or "").strip().upper()
    if not uid: return jsonify({"error": "Mangler uid"}), 400

    if (not _card_reg["student_id"] or
            datetime.now(CET) > _card_reg["expires_at"]):
        return jsonify({"status": "no_window"}), 200

    uid_hash = hash_uid(uid)
    with db() as (conn, cur):
        # Tjek om kortet allerede tilhører en anden elev
        cur.execute(
            "SELECT name FROM students WHERE rfid_uid = %s AND id != %s",
            (uid_hash, _card_reg["student_id"]),
        )
        owner = cur.fetchone()
        if owner:
            _card_reg["conflict"] = owner[0]
            return jsonify({"status": "conflict", "owner": owner[0]}), 200
        cur.execute(
            "UPDATE students SET rfid_uid = %s WHERE id = %s",
            (uid_hash, _card_reg["student_id"]),
        )
        conn.commit()

    _card_reg["uid"] = uid_hash
    return jsonify({"status": "registered"})



# ── Logbog ───────────────────────────────
# Flowdiagram → database-kolonnen: "device_logs" — modtager alle log-events fra ESP32 og gemmer dem
# POST /api/log: modtager log-entries fra ESP32 (BOOT, SCAN_OK, SCAN_FAIL osv.)
#   — kræver X-Device-Key, gemmer i device_logs tabellen.
# GET  /api/admin/logs: hentes af frontend hvert 5. sekund (auto-refresh) og ved manuel opdatering.
# GET  /api/admin/logs/export: download alle logs som JSON-fil via browser.

@app.route("/api/log", methods=["POST"])
@device_key_required
def receive_log():
    """Modtag log-entry fra ESP32-logunit."""
    data    = request.get_json(silent=True) or {}
    unit_id = (data.get("unit")  or "").strip()
    level   = (data.get("level") or "INFO").strip().upper()[:10]
    event   = (data.get("event") or "").strip()[:50]
    details = {k: v for k, v in data.items()
               if k not in ("unit", "level", "event")} or None

    if not event:
        return jsonify({"error": "Mangler event"}), 400

    with db() as (conn, cur):
        cur.execute(
            "INSERT INTO device_logs (unit_id, level, event, details) VALUES (%s,%s,%s,%s)",
            (unit_id or None, level, event,
             __import__("json").dumps(details) if details else None),
        )
        conn.commit()
    return jsonify({"ok": True})


@app.route("/api/admin/logs")
@jwt_required
def get_logs():
    """Hent seneste log-entries — standard 200, maks 1000."""
    if not is_admin():
        return jsonify({"error": "Kun admin"}), 403
    limit   = min(request.args.get("limit", 200, type=int), 1000)
    unit_id = request.args.get("unit_id")
    level   = request.args.get("level")

    with db() as (_, cur):
        filters = []
        params  = []
        if unit_id: filters.append("unit_id = %s"); params.append(unit_id)
        if level:   filters.append("level = %s");   params.append(level.upper())
        where = ("WHERE " + " AND ".join(filters)) if filters else ""
        cur.execute(
            f"SELECT id, ts, unit_id, level, event, details "
            f"FROM device_logs {where} ORDER BY ts DESC LIMIT %s",
            params + [limit],
        )
        rows = cur.fetchall()

    return jsonify([{
        "id":      r[0],
        "ts":      r[1].isoformat(),
        "unit_id": r[2],
        "level":   r[3],
        "event":   r[4],
        "details": r[5],
    } for r in rows])


@app.route("/api/admin/logs/export")
@jwt_required
def export_logs():
    """Download alle logs som JSON-fil."""
    if not is_admin():
        return jsonify({"error": "Kun admin"}), 403
    with db() as (_, cur):
        cur.execute(
            "SELECT id, ts, unit_id, level, event, details "
            "FROM device_logs ORDER BY ts DESC LIMIT 5000"
        )
        rows = cur.fetchall()

    import json as _json
    data = _json.dumps([{
        "id":      r[0],
        "ts":      r[1].isoformat(),
        "unit_id": r[2],
        "level":   r[3],
        "event":   r[4],
        "details": r[5],
    } for r in rows], ensure_ascii=False, indent=2)

    return Response(
        data,
        mimetype="application/json",
        headers={"Content-Disposition":
                 f"attachment; filename=logunit_logs_{today_cet()}.json"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
