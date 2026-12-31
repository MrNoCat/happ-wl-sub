"""
Authorized public & private/VPS source loader with HTTPS/SSRF validation,
strict TLS verification, ETag/Last-Modified/TTL SQLite caching, rate limiting,
size capping, and secret-masked logging.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import AppConfig
from .models import ServerNode
from .parsers import deduplicate_nodes, parse_proxy_uri_with_reason
from .security import (
    DomainRateLimiter,
    PinnedSafeHTTPSHandler,
    SafeRedirectHandler,
    build_strict_tls_context,
    mask_secrets,
    validate_source_url,
)
from .state_db import StateDB


def _decode_payload_lines(raw_text: str) -> list[str]:
    text = (raw_text or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            arr = json.loads(text)
            if isinstance(arr, list):
                return [x for x in arr if isinstance(x, str)]
        except Exception:
            pass
    if "://" not in text:
        try:
            padded = text + "=" * (-len(text) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded.splitlines()
        except Exception:
            pass
    return text.splitlines()


def load_public_source_specs(path: str) -> list[tuple[str, str]]:
    """
    Parse sources.txt. Each non-comment line may be:
      https://...
      or
      tier|https://...   (where tier is 'whitelist' or 'public')
    """
    specs: list[tuple[str, str]] = []
    if not os.path.isfile(path):
        return specs
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "|" in line and not line.startswith("http"):
                tier, url = line.split("|", 1)
                specs.append((tier.strip().lower(), url.strip()))
            else:
                low = line.lower()
                tier = "whitelist" if any(k in low for k in ("white", "wl", "30.txt", "storage.json", "lte")) else "public"
                specs.append((tier, line))
    return specs


def load_private_sources(private_file_path: str) -> tuple[list[str], list[str]]:
    """
    Load authorized user/VPS sources from gitignored local JSON or VPN_SUB_PRIVATE_SOURCES env var.
    Returns (subscription_urls, direct_uris).
    """
    sub_urls: list[str] = []
    direct_uris: list[str] = []

    raw_env = os.environ.get("VPN_SUB_PRIVATE_SOURCES", "").strip()
    if raw_env:
        try:
            data = json.loads(raw_env)
            if isinstance(data, dict):
                sub_urls.extend(x for x in data.get("subscription_urls", []) if isinstance(x, str))
                direct_uris.extend(x for x in data.get("direct_uris", []) if isinstance(x, str))
        except Exception:
            pass

    if private_file_path and os.path.isfile(private_file_path):
        try:
            with open(private_file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                sub_urls.extend(x for x in data.get("subscription_urls", []) if isinstance(x, str))
                direct_uris.extend(x for x in data.get("direct_uris", []) if isinstance(x, str))
        except Exception:
            pass

    return sub_urls, direct_uris


class SourceFetcher:
    """Rate-limited, TLS-verified, SSRF-safe HTTP source fetcher with SQLite ETag/TTL cache."""

    def __init__(
        self,
        cfg: AppConfig,
        db: StateDB | None = None,
        proxy_url: str | None = None,
    ):
        self.cfg = cfg
        self.db = db
        self.limiter = DomainRateLimiter(cfg.concurrency.max_requests_per_host_sec)
        self.tls_ctx = build_strict_tls_context()
        handlers: list[Any] = [
            SafeRedirectHandler(),
            PinnedSafeHTTPSHandler(context=self.tls_ctx),
        ]
        if proxy_url:
            handlers.insert(0, urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        self.opener = urllib.request.build_opener(*handlers)
        self.last_collect_stats: dict[str, Any] = {}

    def fetch_url(self, url: str, timeout: int = 15, force_refresh: bool = False) -> tuple[str | None, str]:
        ok_url, reason = validate_source_url(url)
        if not ok_url:
            return None, f"blocked_url:{reason}"

        cached = self.db.get_cached_source(url) if self.db else None
        now = time.time()
        if cached and not force_refresh:
            age = now - float(cached.get("fetched_ts") or 0.0)
            if age < self.cfg.schedule.source_refresh_sec and cached.get("content"):
                return str(cached["content"]), "cache_hit"

        domain = urllib.parse.urlsplit(url).hostname or ""
        self.limiter.wait(domain)

        headers = {"User-Agent": "Happ/2.0"}
        if cached:
            if cached.get("etag"):
                headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                headers["If-Modified-Since"] = cached["last_modified"]

        last_err = ""
        for attempt in range(1, 3):
            try:
                req = urllib.request.Request(url, headers=headers)
                with self.opener.open(req, timeout=timeout) as resp:
                    raw = resp.read(self.cfg.max_source_bytes + 1)
                    if len(raw) > self.cfg.max_source_bytes:
                        return None, "payload_too_large"
                    text = raw.decode("utf-8", errors="ignore")
                    etag = resp.headers.get("ETag", "") or ""
                    lm = resp.headers.get("Last-Modified", "") or ""
                    if self.db:
                        self.db.put_cached_source(url, text, etag=etag, last_modified=lm, fetched_ts=now)
                    return text, "fetched"
            except urllib.error.HTTPError as e:
                if e.code == 304 and cached and cached.get("content"):
                    if self.db:
                        self.db.put_cached_source(
                            url,
                            cached["content"],
                            etag=cached.get("etag", ""),
                            last_modified=cached.get("last_modified", ""),
                            fetched_ts=now,
                        )
                    return str(cached["content"]), "not_modified_304"
                last_err = f"http_{e.code}"
                if 400 <= e.code < 500:
                    break
            except Exception as e:
                last_err = mask_secrets(f"{type(e).__name__}: {e}")
            if attempt < 2:
                time.sleep(1.0 * attempt)

        # Graceful fallback to stale cache if upstream is momentarily unreachable
        if cached and cached.get("content"):
            return str(cached["content"]), f"stale_cache({last_err})"
        return None, f"error:{last_err}"

    def collect_all(
        self,
        repo_dir: str = ".",
        seed_uris: list[str] | None = None,
        force_refresh: bool = False,
    ) -> tuple[list[ServerNode], dict[str, int], int, int]:
        """
        Fetch all authorized public + private/VPS sources + previous-live seed URIs,
        validate & parse all 7 protocols, deduplicate, and return:
        (unique_nodes, source_stats, duplicates_removed, invalid_rejected).
        """
        sources_path = os.path.join(repo_dir, self.cfg.sources_file) if not os.path.isabs(self.cfg.sources_file) else self.cfg.sources_file
        priv_path = os.path.join(repo_dir, self.cfg.private_sources_file) if not os.path.isabs(self.cfg.private_sources_file) else self.cfg.private_sources_file

        specs: list[tuple[str, str]] = []
        if not self.cfg.authorized_sources_only:
            specs.extend(load_public_source_specs(sources_path))
        priv_urls, priv_direct = load_private_sources(priv_path)
        for u in priv_urls:
            specs.append(("private", u))

        raw_nodes: list[ServerNode] = []
        source_stats: dict[str, int] = {}
        rejection_reasons: dict[str, int] = {}
        raw_entries_processed = 0
        invalid_rejected = 0

        def _parse_and_count(line: str, src: str, tier: str) -> ServerNode | None:
            nonlocal raw_entries_processed, invalid_rejected
            s = (line or "").strip()
            if not s or s.startswith("#"):
                return None
            raw_entries_processed += 1
            node, reason = parse_proxy_uri_with_reason(
                s,
                source=src,
                source_tier=tier,
                allow_cloudflare=self.cfg.allow_public_cloudflare_ips,
            )
            if node is not None:
                return node
            invalid_rejected += 1
            rejection_reasons[reason] = rejection_reasons.get(reason, 0) + 1
            return None

        # 1. Authorized private direct URIs (highest priority)
        priv_added = 0
        for line in priv_direct:
            n = _parse_and_count(line, "private:direct", "private")
            if n:
                raw_nodes.append(n)
                priv_added += 1
        if priv_direct:
            source_stats["private:direct"] = priv_added

        # 2. Previous-live seed URIs (re-verified fresh every cycle; skipped when authorized_sources_only=True)
        seed_added = 0
        if not self.cfg.authorized_sources_only:
            for line in (seed_uris or []):
                n = _parse_and_count(line, "previous-live", "public")
                if n:
                    raw_nodes.append(n)
                    seed_added += 1
            if seed_added:
                source_stats["previous-live"] = seed_added

        # 3. Fetch remote HTTPS sources in bounded parallel pool
        def _fetch_one(spec: tuple[str, str]) -> tuple[str, str, str | None, str]:
            tier, url = spec
            short = "/".join(url.split("/")[-3:]) if tier != "private" else f"private:{urllib.parse.urlsplit(url).hostname}"
            body, status = self.fetch_url(url, force_refresh=force_refresh)
            return tier, short, body, status

        if specs:
            workers = min(self.cfg.concurrency.source_fetch_workers, len(specs))
            with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
                futs = [ex.submit(_fetch_one, s) for s in specs]
                for fut in as_completed(futs):
                    tier, short, body, status = fut.result()
                    if body is None:
                        source_stats[short] = -1
                        continue
                    lines = _decode_payload_lines(body)
                    # Scan generously so ss:// lines or repeated CDN/SNI clones NEVER starve
                    # distinct countries & VLESS/Hysteria2/Trojan anti-stub servers!
                    # Keep accounting strictly reconciled: raw_entries_processed == valid_parsed + rejected_configs.
                    max_scan = max(self.cfg.per_source_cap * 10, 2500)
                    tls_bucket: list[ServerNode] = []
                    ss_bucket: list[ServerNode] = []
                    ss_cap = max(20, int(self.cfg.per_source_cap * 0.25))
                    sni_counts: dict[tuple[str, str, int], int] = {}
                    dropped_valid = 0
                    scanned = 0
                    for line in lines:
                        if scanned >= max_scan:
                            break
                        if len(tls_bucket) >= self.cfg.per_source_cap:
                            break
                        s = (line or "").strip()
                        if not s or s.startswith("#"):
                            continue
                        scanned += 1
                        if s.lower().startswith("ss://") and len(ss_bucket) >= ss_cap:
                            continue  # Already filled AEAD SS quota for this source; keep scanning for VLESS/Hy2/Trojan
                        n = _parse_and_count(s, short, tier)
                        if n is not None:
                            if n.protocol_family == "shadowsocks":
                                ss_bucket.append(n)
                            else:
                                # Cap identical CDN/same-backend clones (same credential + SNI + port) inside one source
                                # at 5 so 40 edge IPs of one backend never starve other countries, while NEVER capping
                                # distinct REALITY servers that merely share a popular masquerade SNI (e.g. yandex.ru)!
                                cred = str(n.params.get("uuid") or n.params.get("auth") or n.params.get("password") or "")
                                bkey = (n.protocol_family, cred, (n.sni or "").lower(), int(n.port))
                                if cred and n.sni and sni_counts.get(bkey, 0) >= 5:
                                    dropped_valid += 1
                                    continue
                                if cred and n.sni:
                                    sni_counts[bkey] = sni_counts.get(bkey, 0) + 1
                                tls_bucket.append(n)
                    rem = max(0, self.cfg.per_source_cap - len(tls_bucket))
                    chosen = tls_bucket + ss_bucket[:rem]
                    dropped_valid += len(ss_bucket) - len(ss_bucket[:rem])
                    if dropped_valid > 0:
                        raw_entries_processed -= dropped_valid
                    raw_nodes.extend(chosen)
                    source_stats[short] = len(chosen)

        unique_nodes, duplicates_removed = deduplicate_nodes(raw_nodes)
        self.last_collect_stats = {
            "raw_entries_processed": raw_entries_processed,
            "valid_parsed": len(raw_nodes),
            "rejected_configs": invalid_rejected,
            "rejection_reasons": dict(sorted(rejection_reasons.items())),
            "duplicates_removed": duplicates_removed,
            "unique_servers": len(unique_nodes),
        }
        return unique_nodes, source_stats, duplicates_removed, invalid_rejected
