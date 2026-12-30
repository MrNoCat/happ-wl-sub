"""
Client compatibility validator for Happ (iOS/Android/Desktop) and Incy,
plus official Xray-core `run -test` configuration verification.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Any

from .models import ServerNode
from .parsers import build_clean_uri, build_xray_outbound


SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FLAG_PREFIX_RE = re.compile(r"^[\U0001F1E6-\U0001F1FF]{2}\s+")


def check_node_compatibility(node: ServerNode, display_label: str) -> tuple[bool, list[str]]:
    """
    Validate a ServerNode + label against Happ (iOS 6.5+ / Android / Desktop) and Incy rules:
    - Label starts with a regional flag emoji (renders circular flag icon in Happ & Incy)
    - Clean URI parses with no forbidden params (noises, fragment, allowInsecure=1, malformed alpn)
    - Supported protocol/transport/security combination
    - Valid TLS certificate enforcement (allowInsecure=False)
    - Both Xray 26.12+ flat JSON and legacy JSON outbounds build cleanly
    """
    issues: list[str] = []

    if not display_label or not _FLAG_PREFIX_RE.match(display_label):
        issues.append("label_must_start_with_flag_emoji")
    if len(display_label) > 64:
        issues.append("label_too_long")

    if not (1 <= int(node.port) <= 65535):
        issues.append("invalid_port")

    try:
        uri = build_clean_uri(node, display_label)
    except Exception as e:
        return False, [f"uri_build_failed:{e}"]

    low_uri = uri.lower()
    if "noises=" in low_uri:
        issues.append("happ_ios_crash_noises_param")
    if "fragment=" in low_uri:
        issues.append("happ_ios_broken_fragment_param")
    if "allowinsecure=1" in low_uri or "allowinsecure=true" in low_uri or "insecure=1" in low_uri:
        issues.append("insecure_tls_disabled")
    if "alpn=%5b" in low_uri or "alpn=[" in low_uri:
        issues.append("malformed_alpn_brackets")
    if "&fp=&" in low_uri or low_uri.endswith("&fp="):
        issues.append("empty_fingerprint")

    # Validate outbound schemas for both Xray 26.12+ (flat) and legacy Xray <=26.11
    for flat in (True, False):
        try:
            ob = build_xray_outbound(node, "proxy", flat_schema=flat)
            ts = ob.get("streamSettings", {}).get("tlsSettings")
            if isinstance(ts, dict) and ts.get("allowInsecure") is True:
                issues.append("outbound_allowInsecure_true")
        except Exception as e:
            issues.append(f"outbound_build_failed(flat={flat}):{e}")

    return len(issues) == 0, issues


def validate_xray_json_configs(xray_exe: str, configs: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """
    Validate a list of complete Xray JSON subscription configs using `xray run -test`
    plus structural checks (no `mixed` inbound which breaks Happ iOS; no `noises`; no `allowInsecure=true`).
    """
    errors: list[str] = []
    for idx, cfg in enumerate(configs):
        remarks = cfg.get("remarks", f"entry-{idx}")
        # Structural Happ/Incy checks
        for inb in cfg.get("inbounds", []):
            if inb.get("protocol") == "mixed":
                errors.append(f"{remarks}: forbidden 'mixed' inbound (breaks Happ iOS)")
        for ob in cfg.get("outbounds", []):
            ts = ob.get("streamSettings", {}).get("tlsSettings")
            if isinstance(ts, dict) and ts.get("allowInsecure") is True:
                errors.append(f"{remarks}: allowInsecure=true forbidden")

        # Real Xray binary syntax & schema test
        tmp_path = ""
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                json.dump(cfg, tf)
                tmp_path = tf.name
            res = subprocess.run(
                [xray_exe, "run", "-test", "-c", tmp_path],
                capture_output=True,
                text=True,
                timeout=12,
                creationflags=SUBPROCESS_FLAGS,
            )
            if res.returncode != 0:
                snippet = (res.stdout + " " + res.stderr).strip().replace("\n", " ")[:240]
                errors.append(f"{remarks}: xray -test failed (rc={res.returncode}): {snippet}")
        except Exception as e:
            errors.append(f"{remarks}: xray -test exception: {e}")
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass

    return len(errors) == 0, errors
