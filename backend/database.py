"""
SQLite Oturum Geçmişi Deposu.

Yakalanan canlı oturumların (durdurulduğunda) ve çevrimdışı PCAP analizlerinin
özetlerini yerel bir SQLite veritabanında (`data/history.db`) saklar.

Güvenlik & Eşzamanlılık Notları:
    - Yalnızca standart kütüphane `sqlite3` ve parametreli sorgular kullanılır.
    - `check_same_thread=False` + `threading.Lock` ile FastAPI iş parçacıkları
      arasında güvenli erişim sağlanır.
    - Uyarı listesi en fazla 200 kayıtla sınırlandırılır.
    - Veritabanı dizini (`data/`) ihtiyaç anında otomatik oluşturulur ve `.gitignore`
      içindedir.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "history.db"
MAX_STORED_ALERTS = 200
VALID_SOURCE_TYPES = frozenset({"live", "pcap"})

_CREATE_SESSIONS_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    created_at TEXT,
    ended_at TEXT,
    source TEXT,
    source_type TEXT CHECK(source_type IN ('live','pcap')),
    total_packets INTEGER,
    protocol_counts TEXT,
    alert_count INTEGER,
    alerts TEXT,
    top_talkers TEXT,
    ai_summary TEXT
)
"""


def _decode_json(raw: str | None, default: Any) -> Any:
    """SQLite TEXT sütunundaki JSON metnini güvenli biçimde ayrıştırır."""
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class SessionHistoryDB:
    """Yerel SQLite oturum geçmişi yöneticisi."""

    def __init__(self, db_path: str | Path | None = None, *, lazy: bool = False) -> None:
        self._db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        if not lazy:
            with self._lock:
                self._ensure_conn_locked()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _ensure_conn_locked(self) -> sqlite3.Connection:
        """Bağlantıyı ve tablo şemasını ihtiyaç anında (idempotent) başlatır (kilit tutulur)."""
        if self._conn is None:
            if str(self._db_path) != ":memory:":
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute(_CREATE_SESSIONS_SQL)
            conn.commit()
            self._conn = conn
        return self._conn

    def save_session(
        self,
        *,
        source: str,
        source_type: str,
        total_packets: int,
        protocol_counts: dict[str, int],
        alert_count: int,
        alerts: list[dict[str, Any]],
        top_talkers: list[Any],
        ai_summary: str | None = None,
        created_at: str | None = None,
        ended_at: str | None = None,
    ) -> int:
        """Yeni bir oturum özetini veritabanına kaydeder ve oluşan ID'yi döner."""
        normalized_type = (source_type or "").strip().lower()
        if normalized_type not in VALID_SOURCE_TYPES:
            raise ValueError(f"Geçersiz source_type: '{source_type}' ('live' veya 'pcap' olmalı)")

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        started = created_at or now_str
        finished = ended_at or now_str

        # Uyarıları son 200 kayıtla sınırla
        capped_alerts = list(alerts)[-MAX_STORED_ALERTS:] if alerts else []

        proto_json = json.dumps(protocol_counts or {}, ensure_ascii=False)
        alerts_json = json.dumps(capped_alerts, ensure_ascii=False)
        talkers_json = json.dumps(top_talkers or [], ensure_ascii=False)
        summary_val = str(ai_summary) if ai_summary is not None else None

        with self._lock:
            conn = self._ensure_conn_locked()
            cursor = conn.execute(
                """
                INSERT INTO sessions (
                    created_at,
                    ended_at,
                    source,
                    source_type,
                    total_packets,
                    protocol_counts,
                    alert_count,
                    alerts,
                    top_talkers,
                    ai_summary
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    started,
                    finished,
                    source or "Belirtilmedi",
                    normalized_type,
                    int(total_packets),
                    proto_json,
                    int(alert_count),
                    alerts_json,
                    talkers_json,
                    summary_val,
                ),
            )
            conn.commit()
            assert cursor.lastrowid is not None
            return int(cursor.lastrowid)

    def list_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        """
        Kayıtlı oturumları en yeniden en eskiye sıralı, ağır JSON sütunları
        olmadan hafif özet listesi olarak döner.
        """
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._ensure_conn_locked()
            rows = conn.execute(
                """
                SELECT
                    id,
                    created_at,
                    ended_at,
                    source,
                    source_type,
                    total_packets,
                    alert_count
                FROM sessions
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        return [
            {
                "id": int(row["id"]),
                "created_at": row["created_at"],
                "ended_at": row["ended_at"],
                "source": row["source"],
                "source_type": row["source_type"],
                "total_packets": int(row["total_packets"] or 0),
                "alert_count": int(row["alert_count"] or 0),
            }
            for row in rows
        ]

    def get_session(self, session_id: int) -> dict[str, Any] | None:
        """Verilen ID'ye ait tam oturum kaydını JSON alanları çözülmüş olarak döner."""
        with self._lock:
            conn = self._ensure_conn_locked()
            row = conn.execute(
                """
                SELECT
                    id,
                    created_at,
                    ended_at,
                    source,
                    source_type,
                    total_packets,
                    protocol_counts,
                    alert_count,
                    alerts,
                    top_talkers,
                    ai_summary
                FROM sessions
                WHERE id = ?
                """,
                (int(session_id),),
            ).fetchone()

        if row is None:
            return None

        return {
            "id": int(row["id"]),
            "created_at": row["created_at"],
            "ended_at": row["ended_at"],
            "source": row["source"],
            "source_type": row["source_type"],
            "total_packets": int(row["total_packets"] or 0),
            "protocol_counts": _decode_json(row["protocol_counts"], {}),
            "alert_count": int(row["alert_count"] or 0),
            "alerts": _decode_json(row["alerts"], []),
            "top_talkers": _decode_json(row["top_talkers"], []),
            "ai_summary": row["ai_summary"],
        }

    def delete_session(self, session_id: int) -> bool:
        """Belirtilen ID'deki oturumu siler; kayıt varsa True, yoksa False döner."""
        with self._lock:
            conn = self._ensure_conn_locked()
            cursor = conn.execute(
                "DELETE FROM sessions WHERE id = ?",
                (int(session_id),),
            )
            conn.commit()
            return cursor.rowcount > 0

    def close(self) -> None:
        """Veritabanı bağlantısını güvenli biçimde kapatır."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
