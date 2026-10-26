"""SQLite persistence for detections, incidents and the audit trail.

Why SQLite instead of the old JSON file: the JSON history was rewritten in full
on every detection with no locking, so concurrent requests could lose records
and IDs were computed as max(id)+1. SQLite (WAL mode) gives atomic writes,
unique IDs and indexed, paginated queries without loading the whole history.

The legacy JSON history is imported once (it is never modified or deleted).
"""

import json
import logging
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("mlids.storage")

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
INCIDENT_STATUSES = ["new", "investigating", "resolved"]
ALLOWED_TRANSITIONS = {
    "new": {"investigating", "resolved"},
    "investigating": {"resolved"},
    "resolved": {"investigating"},  # re-open
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at      TEXT NOT NULL,
    source          TEXT NOT NULL,
    source_ref      TEXT,
    prediction      TEXT NOT NULL,
    attack_type     TEXT,
    confidence      REAL,
    attack_score    REAL,
    severity        TEXT NOT NULL,
    severity_reason TEXT,
    model_version   TEXT,
    ground_truth    TEXT,
    top_classes     TEXT,
    features        TEXT,
    explanation     TEXT,
    idempotency_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_det_created ON detections(created_at);
CREATE INDEX IF NOT EXISTS ix_det_prediction ON detections(prediction);
CREATE INDEX IF NOT EXISTS ix_det_attack ON detections(attack_type);
CREATE INDEX IF NOT EXISTS ix_det_severity ON detections(severity);

CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id  INTEGER NOT NULL UNIQUE REFERENCES detections(id) ON DELETE CASCADE,
    title         TEXT NOT NULL,
    attack_type   TEXT,
    severity      TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'new',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    resolved_at   TEXT
);
CREATE INDEX IF NOT EXISTS ix_inc_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id  INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    created_at   TEXT NOT NULL,
    analyst      TEXT NOT NULL,
    action       TEXT NOT NULL,
    from_status  TEXT,
    to_status    TEXT,
    note         TEXT
);
CREATE INDEX IF NOT EXISTS ix_evt_incident ON incident_events(incident_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT,
    details     TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_created ON audit_log(created_at);

CREATE TABLE IF NOT EXISTS app_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

DETECTION_COLUMNS = (
    "id, created_at, source, source_ref, prediction, attack_type, confidence, attack_score, "
    "severity, severity_reason, model_version, ground_truth, top_classes"
)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StorageError(RuntimeError):
    pass


class NotFound(StorageError):
    pass


class InvalidTransition(StorageError):
    pass


class Storage:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        with self.connect() as db:
            db.executescript(SCHEMA)

    # ------------------------------------------------------------- connection
    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=15, isolation_level=None,
                                   check_same_thread=True)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    @contextmanager
    def connect(self):
        yield self._conn()

    @contextmanager
    def transaction(self):
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def ping(self):
        with self.connect() as db:
            db.execute("SELECT 1").fetchone()
        return True

    # ------------------------------------------------------------- detections
    def find_by_idempotency_key(self, key):
        if not key:
            return None
        with self.connect() as db:
            row = db.execute("SELECT id FROM detections WHERE idempotency_key = ?", (key,)).fetchone()
        return self.get_detection(row["id"]) if row else None

    def add_detections(self, records, incident_min_severity, actor="system"):
        """Insert detections (and incidents where required) in ONE transaction.

        Returns the list of new detection ids.
        """
        min_rank = SEVERITY_ORDER.index(incident_min_severity)
        ids = []
        now = utc_now()
        with self.transaction() as db:
            for rec in records:
                cur = db.execute(
                    """INSERT INTO detections (created_at, source, source_ref, prediction, attack_type,
                       confidence, attack_score, severity, severity_reason, model_version, ground_truth,
                       top_classes, features, idempotency_key)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (rec.get("created_at") or now, rec["source"], rec.get("source_ref"),
                     rec["prediction"], rec.get("attack_type"), rec.get("confidence"),
                     rec.get("attack_score"), rec["severity"], rec.get("severity_reason"),
                     rec.get("model_version"), rec.get("ground_truth"),
                     json.dumps(rec.get("top_classes")) if rec.get("top_classes") else None,
                     json.dumps(rec.get("features")) if rec.get("features") is not None else None,
                     rec.get("idempotency_key")),
                )
                det_id = cur.lastrowid
                ids.append(det_id)
                if rec["prediction"] == "ATTACK" and \
                        SEVERITY_ORDER.index(rec["severity"]) >= min_rank:
                    title = f"{rec.get('attack_type') or 'Attack'} detected"
                    cur = db.execute(
                        """INSERT INTO incidents (detection_id, title, attack_type, severity, status,
                           created_at, updated_at) VALUES (?,?,?,?, 'new', ?, ?)""",
                        (det_id, title, rec.get("attack_type"), rec["severity"], now, now),
                    )
                    db.execute(
                        """INSERT INTO incident_events (incident_id, created_at, analyst, action,
                           to_status, note) VALUES (?,?,?,?,?,?)""",
                        (cur.lastrowid, now, actor, "created", "new",
                         f"Opened automatically from detection #{det_id}"),
                    )
        return ids

    def _detection_row(self, row, with_features=False):
        d = dict(row)
        d["top_classes"] = json.loads(d["top_classes"]) if d.get("top_classes") else []
        if with_features:
            d["features"] = json.loads(d["features"]) if d.get("features") else None
            d["explanation"] = json.loads(d["explanation"]) if d.get("explanation") else None
        return d

    def get_detection(self, det_id, with_features=False):
        cols = DETECTION_COLUMNS + (", features, explanation" if with_features else "")
        with self.connect() as db:
            row = db.execute(f"SELECT {cols} FROM detections WHERE id = ?", (det_id,)).fetchone()
            if row is None:
                raise NotFound(f"Detection {det_id} not found")
            det = self._detection_row(row, with_features)
            inc = db.execute("SELECT id, status, severity FROM incidents WHERE detection_id = ?",
                             (det_id,)).fetchone()
        det["incident"] = dict(inc) if inc else None
        return det

    def save_explanation(self, det_id, explanation):
        with self.transaction() as db:
            db.execute("UPDATE detections SET explanation = ? WHERE id = ?",
                       (json.dumps(explanation), det_id))

    @staticmethod
    def _detection_filters(f):
        where, args = [], []
        if f.get("q"):
            q = f"%{f['q'].strip()}%"
            where.append("(attack_type LIKE ? OR source LIKE ? OR source_ref LIKE ? "
                         "OR CAST(id AS TEXT) = ? OR ground_truth LIKE ?)")
            args += [q, q, q, f["q"].strip().lstrip("#"), q]
        if f.get("prediction"):
            where.append("prediction = ?")
            args.append(f["prediction"].upper())
        if f.get("attack_type"):
            where.append("attack_type = ?")
            args.append(f["attack_type"])
        if f.get("severity"):
            where.append("severity = ?")
            args.append(f["severity"].lower())
        if f.get("source"):
            where.append("source = ?")
            args.append(f["source"])
        if f.get("date_from"):
            where.append("created_at >= ?")
            args.append(f["date_from"])
        if f.get("date_to"):
            where.append("created_at <= ?")
            args.append(f["date_to"])
        return (" WHERE " + " AND ".join(where)) if where else "", args

    SORTS = {
        "time": "d.created_at", "confidence": "d.confidence", "id": "d.id",
        "severity": ("CASE d.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                     "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"),
        "attack_type": "d.attack_type",
    }

    def list_detections(self, filters, page=1, page_size=25, sort="time", order="desc"):
        where, args = self._detection_filters(filters)
        sort_sql = self.SORTS.get(sort, "d.created_at")
        order_sql = "ASC" if str(order).lower() == "asc" else "DESC"
        offset = (page - 1) * page_size
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM detections {where}", args).fetchone()[0]
            rows = db.execute(
                f"""SELECT {', '.join('d.' + c.strip() for c in DETECTION_COLUMNS.split(','))},
                        i.id AS incident_id, i.status AS incident_status
                    FROM (SELECT * FROM detections {where}) d
                    LEFT JOIN incidents i ON i.detection_id = d.id
                    ORDER BY {sort_sql} {order_sql}, d.id {order_sql}
                    LIMIT ? OFFSET ?""",
                args + [page_size, offset],
            ).fetchall()
        return {"items": [self._detection_row(r) for r in rows], "total": total,
                "page": page, "page_size": page_size,
                "pages": max(1, -(-total // page_size))}

    def iter_detections_for_export(self, filters, limit):
        where, args = self._detection_filters(filters)
        with self.connect() as db:
            rows = db.execute(
                f"SELECT {DETECTION_COLUMNS} FROM detections {where} ORDER BY created_at DESC, id DESC "
                f"LIMIT ?", args + [limit]).fetchall()
        return [self._detection_row(r) for r in rows]

    def distinct_values(self):
        with self.connect() as db:
            attack_types = [r[0] for r in db.execute(
                "SELECT DISTINCT attack_type FROM detections WHERE attack_type IS NOT NULL "
                "ORDER BY attack_type")]
            sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM detections ORDER BY source")]
        return {"attack_types": attack_types, "sources": sources}

    # -------------------------------------------------------------- summaries
    def summary(self, filters=None, bucket="auto", recent=8):
        filters = filters or {}
        where, args = self._detection_filters(filters)
        with self.connect() as db:
            row = db.execute(
                f"""SELECT COUNT(*) total,
                       SUM(prediction='ATTACK') attacks,
                       SUM(prediction='BENIGN') benign,
                       MIN(created_at) first_at, MAX(created_at) last_at
                    FROM detections {where}""", args).fetchone()
            total = row["total"] or 0
            by_attack = {r[0]: r[1] for r in db.execute(
                f"SELECT attack_type, COUNT(*) FROM detections {where}"
                f"{' AND' if where else ' WHERE'} prediction='ATTACK' GROUP BY attack_type "
                f"ORDER BY COUNT(*) DESC", args)}
            by_severity = {r[0]: r[1] for r in db.execute(
                f"SELECT severity, COUNT(*) FROM detections {where} GROUP BY severity", args)}
            by_source = {r[0]: r[1] for r in db.execute(
                f"SELECT source, COUNT(*) FROM detections {where} GROUP BY source", args)}

            # trend buckets: hour if the data spans <= 3 days, otherwise day
            span_days = 0
            if row["first_at"] and row["last_at"]:
                try:
                    a = _parse_ts(row["first_at"])
                    b = _parse_ts(row["last_at"])
                    span_days = (b - a).total_seconds() / 86400
                except ValueError:
                    span_days = 0
            if bucket == "auto":
                bucket = "hour" if span_days <= 3 else "day"
            width = 13 if bucket == "hour" else 10
            trend = [dict(r) for r in db.execute(
                f"""SELECT substr(created_at, 1, {width}) AS bucket,
                        SUM(prediction='ATTACK') AS attacks,
                        SUM(prediction='BENIGN') AS benign
                    FROM detections {where} GROUP BY bucket ORDER BY bucket DESC LIMIT 60""",
                args)][::-1]

            truth = db.execute(
                f"""SELECT COUNT(*) n,
                       SUM((ground_truth='BENIGN' AND prediction='BENIGN') OR
                           (ground_truth!='BENIGN' AND prediction='ATTACK')) correct_binary,
                       SUM(ground_truth = COALESCE(attack_type, 'BENIGN')) correct_class
                    FROM detections {where}{' AND' if where else ' WHERE'} ground_truth IS NOT NULL""",
                args).fetchone()
            recent_rows = db.execute(
                f"""SELECT {DETECTION_COLUMNS} FROM detections {where}
                    ORDER BY created_at DESC, id DESC LIMIT ?""", args + [recent]).fetchall()
            incidents = {r[0]: r[1] for r in db.execute(
                "SELECT status, COUNT(*) FROM incidents GROUP BY status")}
        return {
            "total": total,
            "attacks": row["attacks"] or 0,
            "benign": row["benign"] or 0,
            "first_at": row["first_at"],
            "last_at": row["last_at"],
            "attack_distribution": by_attack,
            "severity_distribution": by_severity,
            "source_distribution": by_source,
            "trend": {"bucket": bucket, "points": trend},
            "replay_accuracy": {
                "labelled_detections": truth["n"] or 0,
                "binary_correct": truth["correct_binary"] or 0,
                "class_correct": truth["correct_class"] or 0,
            },
            "incidents": {
                "new": incidents.get("new", 0),
                "investigating": incidents.get("investigating", 0),
                "resolved": incidents.get("resolved", 0),
                "open": incidents.get("new", 0) + incidents.get("investigating", 0),
            },
            "recent": [self._detection_row(r) for r in recent_rows],
        }

    # -------------------------------------------------------------- incidents
    def list_incidents(self, filters, page=1, page_size=25):
        where, args = [], []
        if filters.get("status") == "open":
            where.append("i.status IN ('new', 'investigating')")
        elif filters.get("status"):
            where.append("i.status = ?")
            args.append(filters["status"])
        if filters.get("severity"):
            where.append("i.severity = ?")
            args.append(filters["severity"])
        if filters.get("q"):
            q = f"%{filters['q'].strip()}%"
            where.append("(i.title LIKE ? OR i.attack_type LIKE ? OR CAST(i.id AS TEXT) = ?)")
            args += [q, q, filters["q"].strip().lstrip("#").replace("INC-", "").lstrip("0")]
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        offset = (page - 1) * page_size
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM incidents i {clause}", args).fetchone()[0]
            rows = db.execute(
                f"""SELECT i.*, d.confidence, d.source, d.model_version
                    FROM incidents i JOIN detections d ON d.id = i.detection_id {clause}
                    ORDER BY CASE i.status WHEN 'new' THEN 0 WHEN 'investigating' THEN 1 ELSE 2 END,
                             CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                  WHEN 'medium' THEN 2 ELSE 3 END,
                             i.created_at DESC
                    LIMIT ? OFFSET ?""", args + [page_size, offset]).fetchall()
        return {"items": [dict(r) for r in rows], "total": total, "page": page,
                "page_size": page_size, "pages": max(1, -(-total // page_size))}

    def get_incident(self, inc_id):
        with self.connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if row is None:
                raise NotFound(f"Incident {inc_id} not found")
            events = [dict(r) for r in db.execute(
                "SELECT * FROM incident_events WHERE incident_id = ? ORDER BY id", (inc_id,))]
        inc = dict(row)
        inc["events"] = events
        inc["detection"] = self.get_detection(inc["detection_id"])
        return inc

    def change_incident_status(self, inc_id, new_status, analyst, note=None):
        if new_status not in INCIDENT_STATUSES:
            raise InvalidTransition(f"Unknown status '{new_status}'")
        now = utc_now()
        with self.transaction() as db:
            row = db.execute("SELECT status FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if row is None:
                raise NotFound(f"Incident {inc_id} not found")
            old = row["status"]
            if new_status not in ALLOWED_TRANSITIONS[old]:
                raise InvalidTransition(f"Cannot change status from '{old}' to '{new_status}'")
            db.execute(
                "UPDATE incidents SET status = ?, updated_at = ?, resolved_at = ? WHERE id = ?",
                (new_status, now, now if new_status == "resolved" else None, inc_id))
            db.execute(
                """INSERT INTO incident_events (incident_id, created_at, analyst, action,
                   from_status, to_status, note) VALUES (?,?,?,?,?,?,?)""",
                (inc_id, now, analyst, "status_change", old, new_status, note))
            db.execute(
                "INSERT INTO audit_log (created_at, actor, action, target, details) VALUES (?,?,?,?,?)",
                (now, analyst, "incident_status_change", f"incident:{inc_id}",
                 json.dumps({"from": old, "to": new_status})))
        return self.get_incident(inc_id)

    def add_incident_note(self, inc_id, analyst, note):
        now = utc_now()
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM incidents WHERE id = ?", (inc_id,)).fetchone() is None:
                raise NotFound(f"Incident {inc_id} not found")
            db.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now, inc_id))
            db.execute(
                """INSERT INTO incident_events (incident_id, created_at, analyst, action, note)
                   VALUES (?,?,?,?,?)""", (inc_id, now, analyst, "note", note))
        return self.get_incident(inc_id)

    # ------------------------------------------------------------------ audit
    def audit(self, actor, action, target=None, details=None):
        with self.transaction() as db:
            db.execute(
                "INSERT INTO audit_log (created_at, actor, action, target, details) VALUES (?,?,?,?,?)",
                (utc_now(), actor, action, target, json.dumps(details) if details else None))

    def list_audit(self, page=1, page_size=50, date_from=None, date_to=None):
        where, args = [], []
        if date_from:
            where.append("created_at >= ?")
            args.append(date_from)
        if date_to:
            where.append("created_at <= ?")
            args.append(date_to)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM audit_log {clause}", args).fetchone()[0]
            rows = db.execute(f"SELECT * FROM audit_log {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                              args + [page_size, (page - 1) * page_size]).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d["details"]) if d["details"] else None
            items.append(d)
        return {"items": items, "total": total, "page": page, "page_size": page_size,
                "pages": max(1, -(-total // page_size))}

    def clear_detections(self, actor):
        with self.transaction() as db:
            n = db.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
            db.execute("DELETE FROM incident_events")
            db.execute("DELETE FROM incidents")
            db.execute("DELETE FROM detections")
            db.execute(
                "INSERT INTO audit_log (created_at, actor, action, target, details) VALUES (?,?,?,?,?)",
                (utc_now(), actor, "history_cleared", "detections", json.dumps({"deleted": n})))
        return n

    # -------------------------------------------------------------- migration
    def get_meta(self, key):
        with self.connect() as db:
            row = db.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def import_legacy_json(self, path, severity_map=None):
        """One-time, non-destructive import of data/processed/detection_history.json."""
        path = Path(path)
        if self.get_meta("legacy_json_imported") or not path.exists():
            return 0
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log.error("legacy history unreadable", extra={"event": "legacy_import_failed",
                                                          "error": str(exc)})
            return 0
        if not isinstance(data, list):
            return 0
        severity_map = severity_map or {"LOW": "low", "MEDIUM": "medium", "HIGH": "high",
                                        "CRITICAL": "critical"}
        n = 0
        with self.transaction() as db:
            for item in data:
                if not isinstance(item, dict):
                    continue
                prediction = str(item.get("prediction", "")).upper()
                if prediction not in ("ATTACK", "BENIGN"):
                    continue
                ts = str(item.get("timestamp", ""))
                try:
                    # legacy timestamps were local wall-clock time; store as UTC like new records
                    created = (datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").astimezone()
                               .astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                except ValueError:
                    created = utc_now()
                attack = item.get("attack_type")
                attack = None if attack in (None, "None", "") else str(attack)
                sev = "info" if prediction == "BENIGN" else severity_map.get(
                    str(item.get("risk", "")).upper(), "medium")
                db.execute(
                    """INSERT INTO detections (created_at, source, source_ref, prediction, attack_type,
                       confidence, severity, severity_reason, model_version)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (created, "legacy_import",
                     f"legacy#{item.get('id')} X_test row {item.get('sample_index')}",
                     prediction, attack, _safe_float(item.get("confidence")), sev,
                     "Imported from pre-upgrade history (risk derived from confidence only)",
                     "legacy-two-stage-rf"))
                n += 1
            db.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)",
                       ("legacy_json_imported", json.dumps({"at": utc_now(), "records": n,
                                                            "file": path.name})))
            db.execute(
                "INSERT INTO audit_log (created_at, actor, action, target, details) VALUES (?,?,?,?,?)",
                (utc_now(), "system", "legacy_history_imported", path.name, json.dumps({"records": n})))
        log.info("legacy history imported", extra={"event": "legacy_import", "records": n})
        return n


def _safe_float(value):
    try:
        f = float(value)
        return f if f == f else None
    except (TypeError, ValueError):
        return None


def _parse_ts(value):
    value = value.rstrip("Z")
    return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")

