"""Choose GitHub's scheduled work without granting trust to legacy profiles."""

import argparse
import base64
import json
import os
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import publish, xray
from .profiles import FORMATS, check, origin_url
from .quality import HEAD_LIMIT_MS, evaluate_head


def plan(root, requested, env):
    enabled = env.get("ENABLE_PUBLIC_SUBSCRIPTIONS", "").strip().lower()
    if enabled not in ("", "true", "false"):
        raise ValueError("ENABLE_PUBLIC_SUBSCRIPTIONS must be true or false")
    if requested == "inspect" or enabled == "false":
        if requested not in ("auto", "inspect"):
            raise ValueError("Publication is disabled")
        return "inspect"
    source = (root / "sources.txt").read_text(encoding="utf-8-sig")
    listed = any(s.strip() and not s.lstrip().startswith("#") for s in source.splitlines())
    private = bool(env.get("PUBLIC_VLESS", "").strip())
    origin = env.get("PROBE_ORIGIN", "").strip()
    if not (listed or private or origin or enabled) and requested == "auto":
        return "inspect"
    if private and enabled != "true":
        raise ValueError("PUBLIC_VLESS requires explicit ENABLE_PUBLIC_SUBSCRIPTIONS=true")
    if not (listed or private):
        raise ValueError("No approved profiles in sources.txt or PUBLIC_VLESS")
    if requested == "head" or (requested == "auto" and not origin):
        return "head"
    if not origin:
        raise ValueError("Set PROBE_ORIGIN to your measurement service")
    origin_url(origin)
    return requested


def cycle_mode(root, nodes, policy, origin, now):
    """Use elapsed time instead of a fixed cron slot, so a delayed run can catch up."""
    try:
        current = publish.inspect_bundle(publish.read(root))
        verified = datetime.fromisoformat(current["last_success_utc"])
        if (
            current["verification_state"] != "verified"
            or current["stale"]
            or publish.expired(current, now)
            or not timedelta(0) <= now - verified < timedelta(hours=min(6, policy.ttl_hours / 2))
            or current["probe_origin"] != origin
            or current["policy"] != asdict(policy)
            or current.get("inventory_id") != publish.inventory_id(nodes)
        ):
            return "full"
    except (ValueError, KeyError, TypeError):
        return "full"
    return "quick"


def inspect(root, verify, now):
    """Validate artifacts with no network access to any VPN or measurement server."""
    bundle = publish.read(root)
    if not bundle:
        return {
            "verification_state": "empty",
            "stale": True,
            "selected_count": 0,
            "last_success_utc": None,
        }
    check(set(bundle) == set(publish.PUBLIC))
    status = json.loads(bundle[publish.STATUS])
    check(isinstance(status, dict))
    files = {f: bundle[f] for f in FORMATS}
    if status.get("verification_state") == "legacy_unverified":
        check(status.get("last_success_utc") is None and status["stale"] is True)
        check(status["sha256"] == publish.hashes(files))
        lines = [s for s in files["sub.txt"].splitlines() if s.startswith(b"vless://")]
        check(
            lines
            and base64.b64decode(files["sub_base64.txt"].strip(), validate=True).splitlines()
            == lines
        )
        check(len({s.split(b"#", 1)[0] for s in lines}) == status["selected_count"])
        for f in FORMATS[2:]:
            check(len(json.loads(files[f])) == len(lines))
    else:
        status = publish.inspect_bundle(bundle)
    verify(files)
    return {
        "verification_state": status["verification_state"],
        "selected_count": status["selected_count"],
        "stale": status["stale"] or publish.expired(status, now),
        "last_success_utc": status["last_success_utc"],
    }


def note(text):
    print(text, flush=True)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as output:
            print(text, file=output)


def head_summary(samples, policy):
    def show(value):
        return "n/a" if value is None else f"{value:.2f}"

    lines = []
    for i, sample in enumerate(samples.values(), 1):
        row = evaluate_head(sample, policy.quick)
        reason = ",".join(row["rejected"]) or "ok"
        lines.append(
            f"№{i} {row['successes']}/{policy.quick}, max cold {show(row['cold_max_ms'])} ms, "
            f"max keepalive {show(row['head_max_ms'])} ms ({reason})"
        )
    note(
        f"### HTTPS HEAD 204 (< {HEAD_LIMIT_MS} ms)\n\n" + "\n".join("- " + line for line in lines)
    )
    if os.getenv("GITHUB_ACTIONS") == "true":
        print("::notice::" + " | ".join(lines))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("plan", "inspect"))
    parser.add_argument(
        "--mode", choices=("auto", "quick", "full", "inspect", "head"), default="auto"
    )
    args = parser.parse_args()
    root = Path.cwd()
    if args.command == "plan":
        mode = plan(root, args.mode, os.environ)
        if path := os.getenv("GITHUB_OUTPUT"):
            with open(path, "a", encoding="utf-8") as output:
                print(f"mode={mode}", file=output)
        if mode == "inspect":
            note(
                "### Проверка без публикации\n\nВнешние VPN-серверы не опрашиваются. "
                "Для автоматического выпуска нужны разрешённые URI в \x60sources.txt\x60. Инструкция в README.md, раздел 6."
            )
        else:
            note(f"### Проверка разрешённых серверов ({mode})")
        return
    with xray.cores(Path(os.getenv("XRAY_CACHE", root / "xray_bin"))) as binaries:
        report = inspect(root, lambda files: xray.verify(files, binaries), datetime.now(UTC))
    note(
        "### Состояние подписки\n\n"
        f"- Профилей в сохранённой версии — {report['selected_count']}\n"
        f"- Последняя полная проверка — {report['last_success_utc'] or 'нет данных'}\n"
        f"- Результаты устарели — {'да' if report['stale'] else 'нет'}\n"
        "- Файлы подписки не изменены."
    )
    if report["stale"]:
        print(
            "::warning::Нет актуальных замеров VPN. Локальный стенд не подтверждает качество серверов."
        )


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, KeyError, TypeError, OSError) as exc:
        note("**Проверка остановлена. Подписка не обновлена.**")
        raise SystemExit(str(exc)) from None
