"""Local crash recovery and versioned, validated publication. Caller holds the lock."""

import base64
import json
import logging
import os
import tempfile
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from .profiles import FORMATS, check, encode, render, validate
from .quality import evaluate, health, rank, reachable

logger = logging.getLogger(__name__)

STATUS = "status.json"
PUBLIC = (*FORMATS, STATUS)
PREVIOUS = ".state/previous.json"
LAST = ".state/last-good.json"
PENDING = ".state/pending.json"


def stamp(dt):
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def atomic(path, data):
    if path.is_symlink():
        raise ValueError("Unexpected symlink")
    if data is None:
        path.unlink(missing_ok=True)
        return
    if path.exists() and path.read_bytes() == data:
        return
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path:
            tmp_path.unlink(missing_ok=True)


def read(root, names=PUBLIC):
    return {f: (root / f).read_bytes() for f in names if (root / f).is_file()}


def pack(bundle):
    return encode({f: base64.b64encode(data).decode() for f, data in bundle.items()})


def unpack(blob):
    return {f: base64.b64decode(value, validate=True) for f, value in json.loads(blob).items()}


def recover(root):
    path = root / PENDING
    if path.exists():
        before = unpack(path.read_bytes())
        for f in (PREVIOUS, LAST, *PUBLIC):
            atomic(root / f, before.get(f))
        path.unlink()
        logger.warning("Restored interrupted local transaction")


@contextmanager
def lock(root):
    (root / ".state").mkdir(parents=True, exist_ok=True)
    with (root / ".state/build.lock").open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recover(root)
        yield


def hashes(files):
    return {f: sha256(data).hexdigest() for f, data in files.items()}


def inventory_id(nodes):
    return sha256(encode(sorted((k, node.name) for k, node in nodes.items()))).hexdigest()


def inspect_bundle(bundle):
    check(set(bundle) == set(PUBLIC))
    status = json.loads(bundle[STATUS])
    files = {f: bundle[f] for f in FORMATS}
    check(
        isinstance(status, dict)
        and status.get("schema_version") == 2
        and status["sha256"] == hashes(files)
    )
    check(
        status["verification_state"] in ("verified", "retained", "degraded")
        and type(status["stale"]) is bool
    )
    nodes = validate(files, status["probe_origin"])
    check(len(nodes) == status["selected_count"] == len(status["selected"]))
    for n, item in zip(nodes, status["selected"]):
        check(item["id"] == n.key and item["name"] == n.name and item["qualified"] is True)
    check(
        datetime.fromisoformat(status["last_success_utc"])
        < datetime.fromisoformat(status["valid_until_utc"])
    )
    return status


def install(root, bundle):
    status = inspect_bundle(bundle)
    before = read(root, (PREVIOUS, LAST, *PUBLIC))
    old = {k: v for k, v in before.items() if k in PUBLIC}
    # A clean checkout has no local snapshot. Seed rollback from its validated manifest.
    last = before.get(LAST)
    if not last and STATUS in old:
        try:
            inspect_bundle(old)
            last = pack(old)
        except (ValueError, KeyError, TypeError):
            logger.warning("Ignoring damaged previous publication")
    changes = {}
    if last:
        old_status = inspect_bundle(unpack(last))
        if old_status["sha256"] != status["sha256"]:
            changes[PREVIOUS] = last
    changes[LAST] = pack(bundle)
    changes.update(bundle)
    atomic(root / PENDING, pack(before))
    try:
        for name, data in changes.items():
            atomic(root / name, data)
        check(read(root) == bundle)
        (root / PENDING).unlink()
    except BaseException:
        recover(root)
        raise


def expired(status, now):
    return not status.get("valid_until_utc") or now >= datetime.fromisoformat(
        status["valid_until_utc"]
    )


def rollback(root, allowed, origin, now, verify):
    live = read(root)
    try:
        inspect_bundle(live)
        source = PREVIOUS
    except (ValueError, KeyError, TypeError):
        source = LAST
    bundle = unpack((root / source).read_bytes())
    status = inspect_bundle(bundle)
    check(origin == status["probe_origin"] and all(r["id"] in allowed for r in status["selected"]))
    verify({f: bundle[f] for f in FORMATS})
    status["stale"] = expired(status, now)
    bundle[STATUS] = encode(status)
    install(root, bundle)


def load_history(path, scope, now):
    if not path.is_file():
        return {}, None
    try:
        saved = json.loads(path.read_bytes())
        if saved["scope"] != scope:
            return {}, None
        recent = {}
        check(isinstance(saved["nodes"], dict))
        for key, entries in saved["nodes"].items():
            check(isinstance(entries, list))
            for entry in entries:
                check(isinstance(entry, dict))
                check(type(entry["successes"]) is int and type(entry["attempts"]) is int)
                check(0 <= entry["successes"] <= entry["attempts"] <= 100)
                if entry.get("qualified"):
                    check(0 <= entry["performance"] <= 90)
                if now - timedelta(days=7) <= datetime.fromisoformat(entry["at"]) <= now:
                    recent.setdefault(key, []).append(entry)
        return recent, saved.get("last_verified_utc")
    except (ValueError, TypeError, KeyError):
        logger.warning("Invalid measurement cache. Starting a new observation window.")
        return {}, None


def record(root, samples, p, origin, now, quick):
    path = root / ".state/history.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    scope = sha256(encode([origin, asdict(p), os.getenv("PROBE_SITE", "local")])).hexdigest()
    prior, last_verified = load_history(path, scope, now)
    # Keep temporarily unresolved profiles, with a bound on retired identities.
    inactive = sorted((k for k in prior if k not in samples), key=lambda k: prior[k][-1]["at"])
    nodes = {k: prior[k][-p.history_size :] for k in inactive[-128:]}
    rows = {}
    for key, sample in samples.items():
        past = prior.get(key, [])[1 - p.history_size :]
        row = health(sample) if quick else evaluate(sample, p, past)
        row.update(at=stamp(now), mode="quick" if quick else "full")
        rows[key] = row
        nodes[key] = past + [row]
        logger.info(
            "%s latency=%s jitter=%s down=%s up=%s score=%s rejected=%s",
            key,
            row["latency_ms"],
            row["jitter_ms"],
            row.get("download_mbps"),
            row.get("upload_mbps"),
            row.get("score"),
            row.get("rejected"),
        )
    history = {"scope": scope, "nodes": nodes, "last_verified_utc": last_verified}
    atomic(path, encode(history))
    return rows, history


def report_no_match(root, current, previous, rows, policy, now):
    """Keep the saved release intact. Report a changed rejection count only once."""
    if not previous:
        if set(current) != set(PUBLIC):
            return
        try:
            previous = json.loads(current[STATUS])
        except ValueError:
            return
        if (
            not isinstance(previous, dict)
            or previous.get("verification_state") != "legacy_unverified"
            or previous.get("sha256") != hashes({f: current[f] for f in FORMATS})
        ):
            return
    counts = {
        "tested_count": len(rows),
        "reachable_count": sum(reachable(r, policy) for r in rows.values()),
        "qualified_count": 0,
    }
    if previous.get("no_match") != counts:
        previous["no_match"] = counts
        previous["no_match_since_utc"] = stamp(now)
    atomic(root / STATUS, encode(previous))


def finish(root, nodes, samples, p, origin, now, quick, verify):
    check(nodes and nodes.keys() == samples.keys())
    rows, history = record(root, samples, p, origin, now, quick)
    current = read(root)
    previous = {}
    if STATUS in current:
        try:
            previous = inspect_bundle(current)
        except (ValueError, KeyError, TypeError):
            logger.warning(
                "Previous bundle missing, damaged or legacy. It cannot certify any server."
            )
    incumbent = [r["id"] for r in previous.get("selected", [])]
    chosen = [] if quick else rank(rows, incumbent, p)
    if not chosen:
        online = all(k in rows and reachable(rows[k], p) for k in incumbent)
        if previous:
            previous["stale"] = expired(previous, now)
            if not quick:
                previous["verification_state"] = "retained"
            elif not online and previous["verification_state"] != "retained":
                previous["verification_state"] = "degraded"
            elif online and previous["verification_state"] == "degraded":
                previous["verification_state"] = "verified"
            if quick:
                atomic(root / STATUS, encode(previous))
        if not quick:
            report_no_match(root, current, previous, rows, p, now)
        logger.info(
            "No subscription changes. Last full verification %s", previous.get("last_success_utc")
        )
        if quick and online and any(reachable(r, p) for r in rows.values()):
            return 0
        return 2

    files = render([nodes[k] for k in chosen], origin)
    checked = validate(files, origin)
    check([n.key for n in checked] == chosen)
    verify(files)
    history["last_verified_utc"] = stamp(now)
    atomic(root / ".state/history.json", encode(history))
    # Archive health samples separately. Refresh public telemetry at half TTL,
    # on material changes or immediately when recovering from a degraded state.
    if (
        previous.get("sha256") == hashes(files)
        and previous.get("inventory_id") == inventory_id(nodes)
        and previous.get("policy") == asdict(p)
        and previous["verification_state"] == "verified"
        and not previous["stale"]
        and now
        < datetime.fromisoformat(previous["last_success_utc"]) + timedelta(hours=p.ttl_hours / 2)
    ):
        logger.info("Verified, identical publication. Fresh measurements retained locally.")
        return 0
    report = {
        "schema_version": 2,
        "last_success_utc": stamp(now),
        "valid_until_utc": stamp(now + timedelta(hours=p.ttl_hours)),
        "stale": False,
        "verification_state": "verified",
        "probe_origin": origin,
        "inventory_id": inventory_id(nodes),
        "policy": asdict(p),
        "sha256": hashes(files),
        "tested_count": len(rows),
        "selected_count": len(chosen),
        "selected": [dict(id=n.key, name=n.name, **rows[n.key]) for n in checked],
    }
    install(root, {**files, STATUS: encode(report)})
    logger.info("Published %d/%d profiles. Verified %s", len(chosen), len(nodes), stamp(now))
    return 0
