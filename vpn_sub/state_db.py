"""
SQLite-backed state store with WAL + FULL durability, automatic corruption recovery,
verified rolling backups, 5-state quality FSM with hysteresis, source HTTP cache,
and strict home vs LTE probe separation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import shutil
import sqlite3
import threading
import time
from typing import Any

from .models import (
    AvailabilityWindows,
    NetworkType,
    ProbeResult,
    QualityState,
    ServerNode,
    SpeedResult,
    probe_passes_sla,
)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS servers (
    server_id TEXT PRIMARY KEY,
    protocol_type TEXT NOT NULL,
    protocol_family TEXT NOT NULL,
    host TEXT NOT NULL,
    resolved_ipv4 TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL,
    transport TEXT NOT NULL,
    security TEXT NOT NULL,
    sni TEXT NOT NULL DEFAULT '',
    country_iso TEXT NOT NULL DEFAULT 'EU',
    entry_cc TEXT NOT NULL DEFAULT '',
    exit_cc TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    source_tier TEXT NOT NULL DEFAULT 'public',
    raw_remark TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'Pending',
    consecutive_ok INTEGER NOT NULL DEFAULT 0,
    consecutive_fail INTEGER NOT NULL DEFAULT 0,
    quarantine_until_ts REAL NOT NULL DEFAULT 0,
    last_checked_ts REAL NOT NULL DEFAULT 0,
    last_speed_ts REAL NOT NULL DEFAULT 0,
    last_score REAL NOT NULL DEFAULT 0,
    home_verified INTEGER NOT NULL DEFAULT 0,
    lte_verified INTEGER NOT NULL DEFAULT 0,
    updated_ts REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS probe_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    network_type TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    checked_ts REAL NOT NULL,
    success INTEGER NOT NULL,
    dns_ok INTEGER NOT NULL,
    connect_ms REAL,
    tls_ms REAL,
    ttfb_ms REAL,
    http_ms REAL,
    total_https_ms REAL,
    keepalive_med_ms REAL,
    keepalive_p95_ms REAL,
    keepalive_max_ms REAL,
    keepalive_min_ms REAL,
    repeat_ttfb_med_ms REAL,
    probes_attempted INTEGER NOT NULL DEFAULT 3,
    success_rate_pct REAL NOT NULL,
    latency_stddev_ms REAL,
    disconnect_count INTEGER NOT NULL DEFAULT 0,
    http_status INTEGER,
    error_type TEXT NOT NULL DEFAULT '',
    error_detail TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(server_id) REFERENCES servers(server_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_probe_server_net_ts
    ON probe_history(server_id, network_type, checked_ts DESC);

CREATE TABLE IF NOT EXISTS speed_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    network_type TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    checked_ts REAL NOT NULL,
    download_mbps REAL,
    upload_mbps REAL,
    packet_loss_pct REAL NOT NULL DEFAULT 0,
    jitter_ms REAL,
    throughput_stability_pct REAL,
    reconnect_count INTEGER NOT NULL DEFAULT 0,
    bytes_downloaded INTEGER NOT NULL DEFAULT 0,
    bytes_uploaded INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(server_id) REFERENCES servers(server_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_speed_server_net_ts
    ON speed_history(server_id, network_type, checked_ts DESC);

CREATE TABLE IF NOT EXISTS source_cache (
    url TEXT PRIMARY KEY,
    etag TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    fetched_ts REAL NOT NULL DEFAULT 0,
    content TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS kv_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"""


class StateDB:
    """Crash-safe SQLite state database with automatic integrity check, backup, and quality FSM."""

    def __init__(self, db_path: str):
        self.db_path = os.path.abspath(db_path)
        self.backup_path = self.db_path + ".bak"
        self.recovered_from_corruption = False
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self.conn = self._open_with_recovery()

    def _connect_raw(self, path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(path, timeout=15.0, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=15000;")
            return conn
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise

    def _verify_integrity(self, conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute("PRAGMA quick_check;").fetchone()
            return bool(row and str(row[0]).lower() == "ok")
        except sqlite3.DatabaseError:
            return False

    def _quarantine_corrupt_file(self):
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                try:
                    shutil.move(p, f"{self.db_path}.corrupt.{ts}{suffix}")
                except Exception:
                    try:
                        os.remove(p)
                    except Exception:
                        pass

    def _open_with_recovery(self) -> sqlite3.Connection:
        try:
            conn = self._connect_raw(self.db_path)
            if not self._verify_integrity(conn):
                conn.close()
                raise sqlite3.DatabaseError("PRAGMA quick_check failed")
            conn.executescript(SCHEMA_SQL)
            self._migrate_schema(conn)
            conn.commit()
            return conn
        except sqlite3.DatabaseError:
            self.recovered_from_corruption = True
            self._quarantine_corrupt_file()
            # Try restoring from verified rolling backup if present
            if os.path.isfile(self.backup_path):
                try:
                    shutil.copy2(self.backup_path, self.db_path)
                    conn = self._connect_raw(self.db_path)
                    if self._verify_integrity(conn):
                        conn.executescript(SCHEMA_SQL)
                        self._migrate_schema(conn)
                        conn.commit()
                        return conn
                    conn.close()
                except Exception:
                    self._quarantine_corrupt_file()
            # Fallback to clean fresh database
            conn = self._connect_raw(self.db_path)
            conn.executescript(SCHEMA_SQL)
            self._migrate_schema(conn)
            conn.commit()
            return conn

    def _migrate_schema(self, conn: sqlite3.Connection):
        """Safely add Stage-2 columns to existing SQLite databases without losing history."""
        existing = {str(r[1]) for r in conn.execute("PRAGMA table_info(probe_history);").fetchall()}
        additions = [
            ("ttfb_ms", "REAL"),
            ("keepalive_p95_ms", "REAL"),
            ("keepalive_max_ms", "REAL"),
            ("repeat_ttfb_med_ms", "REAL"),
            ("probes_attempted", "INTEGER NOT NULL DEFAULT 3"),
        ]
        for col, col_type in additions:
            if col not in existing:
                conn.execute(f"ALTER TABLE probe_history ADD COLUMN {col} {col_type};")

    def create_verified_backup(self) -> bool:
        """Create an atomic online SQLite backup after confirming integrity."""
        if not self._verify_integrity(self.conn):
            return False
        tmp_bak = self.backup_path + ".tmp"
        dst = None
        try:
            if os.path.exists(tmp_bak):
                os.remove(tmp_bak)
            dst = sqlite3.connect(tmp_bak)
            self.conn.backup(dst)
            dst.commit()
            dst.close()
            dst = None
            os.replace(tmp_bak, self.backup_path)
            return True
        except Exception:
            if dst is not None:
                try:
                    dst.close()
                except Exception:
                    pass
            if os.path.exists(tmp_bak):
                try:
                    os.remove(tmp_bak)
                except Exception:
                    pass
            return False

    def close(self):
        try:
            self.conn.commit()
            self.conn.close()
        except Exception:
            pass

    # --- KV metadata ---
    def get_meta(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT v FROM kv_meta WHERE k = ?", (key,)).fetchone()
        return str(row["v"]) if row else default

    def set_meta(self, key: str, value: str):
        self.conn.execute(
            "INSERT INTO kv_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            (key, value),
        )
        self.conn.commit()

    # --- Source HTTP cache ---
    def get_cached_source(self, url: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM source_cache WHERE url = ?", (url,)).fetchone()
            return dict(row) if row else None

    def put_cached_source(self, url: str, content: str, etag: str = "", last_modified: str = "", fetched_ts: float | None = None):
        now = fetched_ts if fetched_ts is not None else time.time()
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO source_cache(url, etag, last_modified, fetched_ts, content)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    fetched_ts = excluded.fetched_ts,
                    content = excluded.content
                """,
                (url, etag, last_modified, now, content),
            )
            self.conn.commit()

    # --- Server upsert & retrieval ---
    def upsert_server(self, node: ServerNode):
        now = time.time()
        self.conn.execute(
            """
            INSERT INTO servers(
                server_id, protocol_type, protocol_family, host, resolved_ipv4, port,
                transport, security, sni, country_iso, entry_cc, exit_cc,
                source, source_tier, raw_remark, params_json, updated_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(server_id) DO UPDATE SET
                resolved_ipv4 = CASE WHEN excluded.resolved_ipv4 != '' THEN excluded.resolved_ipv4 ELSE servers.resolved_ipv4 END,
                country_iso = CASE WHEN excluded.country_iso != 'EU' THEN excluded.country_iso ELSE servers.country_iso END,
                entry_cc = CASE WHEN excluded.entry_cc != '' THEN excluded.entry_cc ELSE servers.entry_cc END,
                exit_cc = CASE WHEN excluded.exit_cc != '' THEN excluded.exit_cc ELSE servers.exit_cc END,
                source = excluded.source,
                source_tier = excluded.source_tier,
                raw_remark = excluded.raw_remark,
                params_json = excluded.params_json,
                updated_ts = excluded.updated_ts
            """,
            (
                node.server_id,
                node.protocol_type.value,
                node.protocol_family,
                node.host,
                node.resolved_ipv4,
                node.port,
                node.transport,
                node.security,
                node.sni,
                node.country_iso,
                node.entry_cc,
                node.exit_cc,
                node.source,
                node.source_tier,
                node.raw_remark,
                json.dumps(node.params, ensure_ascii=False),
                now,
            ),
        )
        self.conn.commit()

    def get_server_row(self, server_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM servers WHERE server_id = ?", (server_id,)).fetchone()
        return dict(row) if row else None

    def is_in_quarantine(self, server_id: str, now_ts: float | None = None) -> bool:
        row = self.get_server_row(server_id)
        if not row or row["state"] != QualityState.QUARANTINE.value:
            return False
        now = now_ts if now_ts is not None else time.time()
        return float(row["quarantine_until_ts"] or 0.0) > now

    # --- 5-State Quality FSM with Hysteresis ---
    def record_probe(
        self,
        probe: ProbeResult,
        max_ms: float = 400.0,
        recovery_required: int = 2,
        unavailable_fails: int = 2,
        quarantine_fails: int = 4,
        quarantine_cooldown_sec: int = 21600,
        max_cold_ms: float | None = None,
    ) -> QualityState:
        """
        Record a real probe measurement (tagged strictly with network_type='home'|'lte')
        and transition server quality state with anti-flap hysteresis:
          - Pending -> Healthy only after multi-probe verification (probes_passed >= 2 and <= max_ms)
          - Healthy -> Degraded on first failure or unstable/lossy pass; Unavailable on 2nd consecutive fail
          - Degraded/Unavailable/Quarantine -> NEVER returns to Healthy after 1 success!
            Requires `recovery_required` (default 2) consecutive passing checks.
          - >= quarantine_fails consecutive failures -> Quarantine with cooldown backoff.
        """
        now = time.time()
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO probe_history(
                    server_id, probe_id, network_type, timestamp_utc, checked_ts,
                    success, dns_ok, connect_ms, tls_ms, ttfb_ms, http_ms, total_https_ms,
                    keepalive_med_ms, keepalive_p95_ms, keepalive_max_ms, keepalive_min_ms,
                    repeat_ttfb_med_ms, probes_attempted, success_rate_pct, latency_stddev_ms,
                    disconnect_count, http_status, error_type, error_detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    probe.server_id,
                    probe.probe_id,
                    probe.network_type.value,
                    probe.timestamp_utc,
                    now,
                    1 if probe.success else 0,
                    1 if probe.dns_ok else 0,
                    probe.connect_ms,
                    probe.tls_ms,
                    probe.ttfb_ms,
                    probe.http_ms,
                    probe.total_https_ms,
                    probe.keepalive_med_ms,
                    probe.keepalive_p95_ms,
                    probe.keepalive_max_ms,
                    probe.keepalive_min_ms,
                    probe.repeat_ttfb_med_ms,
                    max(1, int(probe.probes_attempted or 1)),
                    probe.success_rate_pct,
                    probe.latency_stddev_ms,
                    probe.disconnect_count,
                    probe.http_status,
                    probe.error_type,
                    probe.error_detail,
                ),
            )

        row = self.get_server_row(probe.server_id)
        if not row:
            self.conn.commit()
            return QualityState.PENDING

        cur_state = QualityState(row["state"])
        consec_ok = int(row["consecutive_ok"])
        consec_fail = int(row["consecutive_fail"])
        q_until = float(row["quarantine_until_ts"] or 0.0)
        home_v = int(row["home_verified"])
        lte_v = int(row["lte_verified"])

        sla_ok = probe_passes_sla(probe, max_ms=max_ms, max_cold_ms=max_cold_ms)
        strict_pass = (
            sla_ok
            and probe.success_rate_pct >= 66.0
        )
        # Tail stability gate: extreme spikes (>120ms spread or >60ms stddev) mark Degraded, never Healthy
        tail_stable = True
        if probe.keepalive_med_ms is not None and probe.keepalive_max_ms is not None:
            if (probe.keepalive_max_ms - probe.keepalive_med_ms) > 120.0:
                tail_stable = False
        if probe.latency_stddev_ms is not None and probe.latency_stddev_ms > 60.0:
            tail_stable = False
        clean_pass = strict_pass and tail_stable and probe.disconnect_count == 0 and probe.success_rate_pct >= 99.0

        if strict_pass:
            consec_ok += 1
            consec_fail = 0
            if probe.network_type == NetworkType.HOME:
                home_v = 1
            elif probe.network_type == NetworkType.LTE:
                lte_v = 1

            if cur_state == QualityState.PENDING:
                # Require multiple successful probes on initial admission (e.g. >= 2/3 sequential probes)
                if probe.probes_passed >= 2 or consec_ok >= recovery_required:
                    new_state = QualityState.HEALTHY if clean_pass else QualityState.DEGRADED
                else:
                    new_state = QualityState.PENDING
            elif cur_state == QualityState.HEALTHY:
                new_state = QualityState.HEALTHY if clean_pass else QualityState.DEGRADED
            else:
                # Recovery from Degraded / Unavailable / Quarantine strictly requires >= recovery_required consecutive passes
                if consec_ok >= recovery_required and clean_pass:
                    new_state = QualityState.HEALTHY
                    q_until = 0.0
                else:
                    new_state = QualityState.DEGRADED if cur_state != QualityState.QUARANTINE else QualityState.QUARANTINE
        else:
            consec_ok = 0
            consec_fail += 1
            if probe.network_type == NetworkType.HOME:
                home_v = 0
            elif probe.network_type == NetworkType.LTE:
                lte_v = 0

            if consec_fail >= quarantine_fails:
                new_state = QualityState.QUARANTINE
                q_until = now + quarantine_cooldown_sec
            elif consec_fail >= unavailable_fails:
                new_state = QualityState.UNAVAILABLE
            elif cur_state == QualityState.HEALTHY:
                new_state = QualityState.DEGRADED
            else:
                new_state = QualityState.UNAVAILABLE

        self.conn.execute(
            """
            UPDATE servers
            SET state = ?, consecutive_ok = ?, consecutive_fail = ?, quarantine_until_ts = ?,
                last_checked_ts = ?, home_verified = ?, lte_verified = ?,
                exit_cc = CASE WHEN ? != '' THEN ? ELSE exit_cc END
            WHERE server_id = ?
            """,
            (
                new_state.value,
                consec_ok,
                consec_fail,
                q_until,
                now,
                home_v,
                lte_v,
                probe.exit_cc,
                probe.exit_cc,
                probe.server_id,
            ),
        )
        self.conn.commit()
        return new_state

    def record_speed(self, speed: SpeedResult):
        now = time.time()
        self.conn.execute(
            """
            INSERT INTO speed_history(
                server_id, network_type, timestamp_utc, checked_ts,
                download_mbps, upload_mbps, packet_loss_pct, jitter_ms,
                throughput_stability_pct, reconnect_count, bytes_downloaded, bytes_uploaded
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                speed.server_id,
                speed.network_type.value,
                speed.timestamp_utc,
                now,
                speed.download_mbps,
                speed.upload_mbps,
                speed.packet_loss_pct,
                speed.jitter_ms,
                speed.throughput_stability_pct,
                speed.reconnect_count,
                speed.bytes_downloaded,
                speed.bytes_uploaded,
            ),
        )
        self.conn.execute("UPDATE servers SET last_speed_ts = ? WHERE server_id = ?", (now, speed.server_id))
        self.conn.commit()

    @staticmethod
    def _row_passes_sla(r: sqlite3.Row, max_ms: float) -> bool:
        if int(r["success"]) != 1:
            return False
        vals = [
            float(v)
            for v in (r["keepalive_med_ms"], r["keepalive_p95_ms"], r["keepalive_max_ms"])
            if v is not None
        ]
        if vals:
            return all(0.0 <= v <= max_ms for v in vals)
        tot = r["total_https_ms"]
        return tot is not None and 0.0 <= float(tot) <= max_ms

    def get_availability_windows(
        self,
        server_id: str,
        max_ms: float = 400.0,
        now_ts: float | None = None,
    ) -> AvailabilityWindows:
        """
        Compute honest availability windows from SQLite history using the strict <= max_ms SLA
        across P50, P95, and Max:
          - Never reports 24h / 7d / 30d percentages before the actual observation span covers
            that window (24h, 168h, 720h respectively); leaves unmatured windows as None.
          - Always reports actual observation_hours, first_seen_utc, observed_uptime_pct,
            observed_samples, per-window sample counts, and 7d disconnect frequency.
        """
        now = now_ts if now_ts is not None else time.time()
        cut_24h = now - 86400
        cut_7d = now - (7 * 86400)
        cut_30d = now - (30 * 86400)
        with self._lock:
            first_row = self.conn.execute(
                "SELECT MIN(checked_ts) AS first_ts FROM probe_history WHERE server_id = ?",
                (server_id,),
            ).fetchone()
            rows = self.conn.execute(
                """
                SELECT checked_ts, success, keepalive_med_ms, keepalive_p95_ms, keepalive_max_ms,
                       total_https_ms, disconnect_count, probes_attempted
                FROM probe_history
                WHERE server_id = ? AND checked_ts >= ?
                ORDER BY checked_ts DESC
                """,
                (server_id, cut_30d),
            ).fetchall()

        first_ts = float(first_row["first_ts"]) if (first_row and first_row["first_ts"] is not None) else None
        obs_hours = round(max(0.0, (now - first_ts) / 3600.0), 2) if first_ts is not None else 0.0
        first_seen_utc = (
            datetime.fromtimestamp(first_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if first_ts is not None
            else ""
        )

        c24_ok = c24_tot = 0
        c7_ok = c7_tot = 0
        c30_ok = c30_tot = 0
        disc_7d = 0
        att_7d = 0

        for r in rows:
            ts = float(r["checked_ts"])
            is_ok = self._row_passes_sla(r, max_ms)
            c30_tot += 1
            if is_ok:
                c30_ok += 1
            if ts >= cut_7d:
                c7_tot += 1
                if is_ok:
                    c7_ok += 1
                disc_7d += int(r["disconnect_count"] or 0)
                att_7d += max(1, int(r["probes_attempted"] or 3))
            if ts >= cut_24h:
                c24_tot += 1
                if is_ok:
                    c24_ok += 1

        observed_pct = round((c30_ok / c30_tot) * 100.0, 2) if c30_tot else None
        return AvailabilityWindows(
            uptime_24h_pct=round((c24_ok / c24_tot) * 100.0, 2) if (c24_tot > 0 and obs_hours >= 24.0) else None,
            samples_24h=c24_tot,
            uptime_7d_pct=round((c7_ok / c7_tot) * 100.0, 2) if (c7_tot > 0 and obs_hours >= 168.0) else None,
            samples_7d=c7_tot,
            uptime_30d_pct=round((c30_ok / c30_tot) * 100.0, 2) if (c30_tot > 0 and obs_hours >= 720.0) else None,
            samples_30d=c30_tot,
            observed_uptime_pct=observed_pct,
            observed_samples=c30_tot,
            observation_hours=obs_hours,
            first_seen_utc=first_seen_utc,
            disconnect_rate_pct=round((disc_7d / att_7d) * 100.0, 2) if att_7d else 0.0,
            total_disconnects_7d=disc_7d,
        )

    def get_rolling_uptime_pct(self, server_id: str, window: int = 20, max_ms: float = 400.0) -> float:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT success, keepalive_med_ms, keepalive_p95_ms, keepalive_max_ms, total_https_ms
                FROM probe_history
                WHERE server_id = ?
                ORDER BY checked_ts DESC
                LIMIT ?
                """,
                (server_id, window),
            ).fetchall()
        if not rows:
            return 0.0
        ok = sum(1 for r in rows if self._row_passes_sla(r, max_ms))
        return round((ok / len(rows)) * 100.0, 2)

    def get_latest_speed(self, server_id: str) -> SpeedResult | None:
        row = self.conn.execute(
            "SELECT * FROM speed_history WHERE server_id = ? ORDER BY checked_ts DESC LIMIT 1",
            (server_id,),
        ).fetchone()
        if not row:
            return None
        return SpeedResult(
            server_id=row["server_id"],
            network_type=NetworkType(row["network_type"]),
            timestamp_utc=row["timestamp_utc"],
            download_mbps=row["download_mbps"],
            upload_mbps=row["upload_mbps"],
            packet_loss_pct=float(row["packet_loss_pct"]),
            jitter_ms=row["jitter_ms"],
            throughput_stability_pct=row["throughput_stability_pct"],
            reconnect_count=int(row["reconnect_count"]),
            bytes_downloaded=int(row["bytes_downloaded"]),
            bytes_uploaded=int(row["bytes_uploaded"]),
        )

    def get_lte_verified_server_ids(self, max_age_sec: int = 86400) -> set[str]:
        """Return server IDs that actually passed real LTE-tagged probes within max_age_sec."""
        cutoff = time.time() - max_age_sec
        rows = self.conn.execute(
            """
            SELECT DISTINCT s.server_id
            FROM servers s
            JOIN probe_history p ON p.server_id = s.server_id
            WHERE s.lte_verified = 1
              AND p.network_type = 'lte'
              AND p.success = 1
              AND p.checked_ts >= ?
            """,
            (cutoff,),
        ).fetchall()
        return {str(r["server_id"]) for r in rows}

    def get_state_distribution(self) -> dict[str, int]:
        rows = self.conn.execute("SELECT state, COUNT(*) AS cnt FROM servers GROUP BY state").fetchall()
        return {str(r["state"]): int(r["cnt"]) for r in rows}

    def prune_old_history(self, keep_days: int = 35):
        cutoff = time.time() - (keep_days * 86400)
        with self._lock:
            self.conn.execute("DELETE FROM probe_history WHERE checked_ts < ?", (cutoff,))
            self.conn.execute("DELETE FROM speed_history WHERE checked_ts < ?", (cutoff,))
            self.conn.commit()
