"""Один процесс шлюза. Маршрут и последнее пожелание абонента меняются атомарно."""

import hashlib
import json
import logging
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager

import requests
from urllib3.exceptions import HTTPError

log = logging.getLogger("gateway")


class Routes:
    def __init__(self, directory, keys):
        self.path = directory / "routes.sqlite3"
        self.keys = keys
        with self.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS routes (
                phone TEXT PRIMARY KEY, domain TEXT NOT NULL,
                stamp INTEGER DEFAULT 0, event TEXT, command TEXT,
                due INTEGER, attempts INTEGER DEFAULT 0)""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS pending ON routes(due) WHERE due IS NOT NULL"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS consent(phone TEXT PRIMARY KEY, stamp INTEGER, command TEXT, event TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS leases(domain TEXT PRIMARY KEY, token TEXT, expires INTEGER)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS sends(domain TEXT, operation TEXT, digest TEXT, state TEXT, PRIMARY KEY(domain,operation))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS history_cursor(id INTEGER PRIMARY KEY,owner TEXT NOT NULL,through INTEGER,upper_bound INTEGER,position INTEGER DEFAULT 0,last_page TEXT)"
            )
            db.execute("""CREATE TABLE IF NOT EXISTS recovery (
                id INTEGER PRIMARY KEY, gap_start INTEGER, retry_at INTEGER,
                deep_at INTEGER DEFAULT 0, lower_bound INTEGER, ignored INTEGER DEFAULT 0)""")
            db.execute("INSERT OR IGNORE INTO recovery(id) VALUES(1)")
            db.execute("""CREATE TABLE IF NOT EXISTS pending_lids (
                event TEXT PRIMARY KEY, address TEXT NOT NULL, command TEXT NOT NULL, stamp INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS page_check(
                id INTEGER PRIMARY KEY, pages INTEGER DEFAULT 0, chain TEXT DEFAULT '',previous TEXT)""")
            db.execute("INSERT OR IGNORE INTO page_check(id) VALUES (1)")
            if "registered_at" not in {
                r[1] for r in db.execute("PRAGMA table_info(routes)")
            }:
                db.execute(
                    "ALTER TABLE routes ADD COLUMN registered_at INTEGER NOT NULL DEFAULT 0"
                )
                db.execute("UPDATE routes SET registered_at=?", (int(time.time()),))
            db.execute("CREATE INDEX IF NOT EXISTS domain_due ON routes(domain,due)")
            if not db.execute("PRAGMA user_version").fetchone()[0]:
                legacy = directory / "routes.json"
                if legacy.exists() or (directory / "routes.json.bak").exists():
                    # Не восстанавливаем автоматически устаревшие или удалённые привязки.
                    records = json.loads(legacy.read_text())
                    for phone, domain in records.items():
                        if not (
                            phone.isascii()
                            and phone.isdigit()
                            and phone.startswith("7")
                            and len(phone) == 11
                            and domain in keys
                        ):
                            raise ValueError(
                                "Check legacy routes and configured domains before migration"
                            )
                        db.execute(
                            "INSERT INTO routes(phone,domain,registered_at) VALUES (?,?,?)",
                            (phone, domain, int(time.time())),
                        )
                db.execute("PRAGMA user_version=1")
            db.execute(
                "INSERT OR IGNORE INTO consent SELECT phone,stamp,command,event FROM routes WHERE command IS NOT NULL"
            )

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def register(self, phone, domain):
        with self.transaction() as db:
            pref = db.execute(
                "SELECT stamp,command,event FROM consent WHERE phone=?", (phone,)
            ).fetchone()
            stamp, command, event = pref or (0, None, None)
            db.execute(
                "INSERT OR IGNORE INTO routes(phone,domain,stamp,command,event,due,registered_at) VALUES (?,?,?,?,?,?,?)",
                (
                    phone,
                    domain,
                    stamp,
                    command,
                    event,
                    int(time.time()) if command == "stop" else None,
                    int(time.time()),
                ),
            )
            return (
                db.execute(
                    "SELECT domain FROM routes WHERE phone=?", (phone,)
                ).fetchone()[0]
                == domain
            )

    def remove(self, phone, domain):
        with self.transaction() as db:
            db.execute("DELETE FROM routes WHERE phone=? AND domain=?", (phone, domain))

    def all(self):
        with self.transaction() as db:
            return dict(db.execute("SELECT phone,domain FROM routes"))

    def counts(self):
        with self.transaction() as db:
            return db.execute("SELECT count(*),count(due) FROM routes").fetchone()

    def enqueue(self, phone, command, mid, stamp):
        event = hashlib.sha256(mid.encode()).hexdigest()
        # При одинаковой секунде приоритет имеет отказ. Повтор не откатывает новую команду.
        with self.transaction() as db:
            db.execute(
                "DELETE FROM pending_lids WHERE event=? AND stamp=? AND command=?",
                (mid, stamp, command),
            )
            exists = db.execute(
                "SELECT registered_at FROM routes WHERE phone=?", (phone,)
            ).fetchone()
            if command == "start" and (not exists or stamp < exists[0]):
                return 0
            changed = db.execute(
                """INSERT INTO consent(phone,stamp,command,event) VALUES (?,?,?,?)
                ON CONFLICT(phone) DO UPDATE SET command=excluded.command,stamp=excluded.stamp,event=excluded.event
                WHERE consent.event IS NOT excluded.event AND (consent.stamp<excluded.stamp OR
                (consent.stamp=excluded.stamp AND consent.command='start' AND excluded.command='stop'))""",
                (phone, stamp, command, event),
            ).rowcount
            if not changed or not exists:
                return 0
            return db.execute(
                "UPDATE routes SET command=?,event=?,stamp=?,due=?,attempts=0 WHERE phone=?",
                (command, event, stamp, int(time.time()), phone),
            ).rowcount

    def reserve_send(self, domain, phone, operation, text):
        digest = hashlib.sha256((phone + "|" + text).encode()).hexdigest()
        with self.transaction() as db:
            old = db.execute(
                "SELECT digest,state FROM sends WHERE domain=? AND operation=?",
                (domain, operation),
            ).fetchone()
            if old:
                return old[1] if old[0] == digest else "conflict"
            if (
                db.execute("SELECT 1 FROM pending_lids LIMIT 1").fetchone()
                or db.execute("SELECT gap_start FROM recovery").fetchone()[0]
                is not None
            ):
                return "consent_sync_pending"
            eligible = db.execute(
                """SELECT 1 FROM routes WHERE domain=? AND phone=? AND due IS NULL
                AND NOT EXISTS(SELECT 1 FROM consent WHERE phone=? AND command='stop')""",
                (domain, phone, phone),
            ).fetchone()
            if not eligible:
                return "blocked"
            db.execute(
                "INSERT INTO sends VALUES(?,?,?,'unknown')", (domain, operation, digest)
            )
            return "new"

    def sent(self, domain, operation):
        with self.transaction() as db:
            db.execute(
                "UPDATE sends SET state='sent' WHERE domain=? AND operation=?",
                (domain, operation),
            )

    def age(self):
        with self.transaction() as db:
            oldest = db.execute(
                "SELECT min(stamp) FROM routes WHERE due IS NOT NULL"
            ).fetchone()[0]
            unknown = db.execute(
                "SELECT count(*) FROM sends WHERE state='unknown'"
            ).fetchone()[0]
            return {
                "oldest_seconds": max(0, int(time.time()) - oldest) if oldest else 0,
                "unconfirmed": unknown,
            }

    def deliver(self):
        token = secrets.token_hex(16)
        now = int(time.time())
        with self.transaction() as db:
            db.execute("DELETE FROM leases WHERE expires<=?", (now,))
            row = db.execute(
                """SELECT phone,domain,command,event,attempts FROM routes
                WHERE due<=? AND domain NOT IN (SELECT domain FROM leases) ORDER BY due,stamp LIMIT 1""",
                (now,),
            ).fetchone()
            if not row:
                return False
            phone, domain, command, event, attempts = row
            db.execute("INSERT INTO leases VALUES(?,?,?)", (domain, token, now + 60))
        success = False
        if domain in self.keys:
            data = {
                "event": "message",
                "payload": {"from": phone + "@c.us", "fromMe": False, "body": command},
            }
            try:
                with requests.post(
                    domain + "/notifications/api/whatsapp/webhook/",
                    json=data,
                    headers={"X-Api-Key": self.keys[domain]},
                    allow_redirects=False,
                    timeout=(3, 6),
                    stream=True,
                ) as response:
                    success = (
                        response.status_code == 200
                        and json.loads(
                            response.raw.read(1024, decode_content=True)
                        ).get("status")
                        == "ok"
                    )
            except (
                requests.RequestException,
                HTTPError,
                ValueError,
                AttributeError,
                OSError,
                RecursionError,
            ):
                pass
        if not success and attempts in (0, 5, 10):
            log.warning("Command pending after attempt %d", attempts + 1)
        due = (
            None
            if success
            else int(time.time()) + min(3600, 2 ** min(attempts + 1, 12))
        )
        with self.transaction() as db:
            if not db.execute(
                "DELETE FROM leases WHERE domain=? AND token=?", (domain, token)
            ).rowcount:
                return True
            db.execute(
                """UPDATE routes SET due=?,attempts=attempts+1
                WHERE phone=? AND domain=? AND event=?""",
                (due, phone, domain, event),
            )
        return True

    def hold_lid(self, mid, address, command, stamp):
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO pending_lids VALUES(?,?,?,?)",
                (mid, address, command, stamp),
            )

    def resolve_lids(self, resolver):
        with self.transaction() as db:
            rows = db.execute(
                "SELECT event,address,command,stamp FROM pending_lids"
            ).fetchall()
        for mid, address, command, stamp in rows:
            phone = resolver({"from": address})
            if phone:
                self.enqueue(phone, command, mid, stamp)

    def recovery_status(self):
        with self.transaction() as db:
            gap, retry, ignored = db.execute(
                "SELECT gap_start,retry_at,ignored FROM recovery"
            ).fetchone()
            unresolved, oldest = db.execute(
                "SELECT count(*),min(stamp) FROM pending_lids"
            ).fetchone()
            return dict(
                gap_start=gap,
                recheck_at=retry,
                unsupported=ignored,
                unresolved=unresolved,
                oldest_unresolved=oldest,
            )

    def lower_bound(self):
        with self.transaction() as db:
            return db.execute("SELECT lower_bound FROM recovery").fetchone()[0]

    def window(self, owner, now):
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO history_cursor(id,owner,through) VALUES(1,?,?)",
                (owner, now - 86400),
            )
            db.execute(
                "UPDATE history_cursor SET upper_bound=? WHERE id=1 AND upper_bound IS NULL AND owner=?",
                (now, owner),
            )
            row = db.execute(
                "SELECT through,upper_bound,position,last_page FROM history_cursor WHERE owner=?",
                (owner,),
            ).fetchone()
            if not row or row[1] < row[0]:
                raise ValueError("history owner or time changed")
            through, end, offset, _ = row
            gap, retry, deep, lower = db.execute(
                "SELECT gap_start,retry_at,deep_at,lower_bound FROM recovery"
            ).fetchone()
            if lower is None:
                # При возобновлении сверки границы периода не меняются.
                lower = max(0, through - (86400 if end - deep >= 21600 else 3600))
                if offset:
                    db.execute("UPDATE history_cursor SET position=0,last_page=NULL")
                    row = (through, end, 0, None)
                if end - through > 90 and deep and gap is None:
                    gap = through
                    retry = end + 300
                if gap is not None and end >= retry:
                    lower = min(lower, max(0, gap - 3600))
                db.execute(
                    "UPDATE recovery SET gap_start=?,retry_at=?,lower_bound=?",
                    (gap, retry, lower),
                )
            return row

    def advance(self, owner, end, offset, ids, limit, ignored=0):
        page = hashlib.sha256(json.dumps(ids).encode()).hexdigest() if ids else None
        with self.transaction() as db:
            pages, chain, previous = db.execute(
                "SELECT pages,chain,previous FROM page_check"
            ).fetchone()
            if ids:
                db.execute(
                    "UPDATE page_check SET pages=pages+1,chain=?",
                    (hashlib.sha256((chain + page).encode()).hexdigest(),),
                )
            else:
                if (pages > 1 or previous is not None) and previous != chain:
                    changed = db.execute(
                        """UPDATE history_cursor SET position=0,last_page=NULL
                        WHERE owner=? AND upper_bound=? AND position=?""",
                        (owner, end, offset),
                    )
                    if not changed.rowcount:
                        raise ValueError("stale history")
                    db.execute(
                        "UPDATE page_check SET pages=0,chain='',previous=?", (chain,)
                    )
                    return False
                db.execute("UPDATE page_check SET pages=0,chain='',previous=NULL")
            updated = db.execute(
                """UPDATE history_cursor SET through=coalesce(?,through), upper_bound=?, position=?,last_page=?
                WHERE owner=? AND upper_bound=? AND position=? AND (last_page IS NULL OR last_page IS NOT ?)""",
                (
                    end if not ids else None,
                    end if ids else None,
                    offset + len(ids) if ids else 0,
                    page,
                    owner,
                    end,
                    offset,
                    page,
                ),
            )
            if not updated.rowcount:
                raise ValueError("history page did not advance")
            db.execute("UPDATE recovery SET ignored=ignored+?", (ignored,))
            if not ids:
                db.execute(
                    """UPDATE recovery SET lower_bound=NULL,
                deep_at=CASE WHEN ?-deep_at>=21600 THEN ? ELSE deep_at END,
                gap_start=CASE WHEN retry_at<=? THEN NULL ELSE gap_start END,
                retry_at=CASE WHEN retry_at<=? THEN NULL ELSE retry_at END""",
                    (end, end, end, end),
                )

            return True

    def run(self, stop):
        while not stop.is_set():
            try:
                if self.deliver():
                    continue
            except Exception:
                log.error("Gateway delivery failed")
            stop.wait(1)
