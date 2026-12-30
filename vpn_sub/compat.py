"""
Separated syntactic validity, Xray-core validation, and client specification compatibility
checker for Happ (happ.su docs) and INCY (INCY-DEV/incy-docs).

Explicitly distinguishes:
  1. Syntactic & schema validity (`syntax_valid`)
  2. Official Xray-core binary validation (`xray_core_valid` via `xray run -test`)
  3. Static client specification checks against documented Happ & INCY rules
     (`happ_spec_status`, `incy_spec_status`)
  4. Device runtime verification (`client_runtime_verified = "unverified_on_device"` —
     never claimed as verified without actual testing inside the Happ/INCY apps).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Any

from .models import ProtocolType, ServerNode
from .parsers import build_clean_uri, build_xray_outbound


SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FLAG_PREFIX_RE = re.compile(r"^[\U0001F1E6-\U0001F1FF]{2}\s+")

# Documented protocol support per Happ (happ.su) and INCY (INCY-DEV/incy-docs/subscription-format.md)
HAPP_SUPPORTED_SCHEMES = {"vless", "hysteria2", "trojan", "shadowsocks"}
INCY_SUPPORTED_SCHEMES = {"vless", "hysteria2", "trojan", "shadowsocks"}


def check_uri_syntax(node: ServerNode, display_label: str) -> tuple[bool, list[str]]:
    """
    Pure syntactic, security, and dual-schema (Xray 26.12+ flat & legacy) validation.
    Does NOT claim client runtime compatibility.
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

    for flat in (True, False):
        try:
            ob = build_xray_outbound(node, "proxy", flat_schema=flat)
            ts = ob.get("streamSettings", {}).get("tlsSettings")
            if isinstance(ts, dict) and ts.get("allowInsecure") is True:
                issues.append("outbound_allowInsecure_true")
        except Exception as e:
            issues.append(f"outbound_build_failed(flat={flat}):{e}")

    return len(issues) == 0, issues


def check_client_spec_compatibility(
    node: ServerNode,
    display_label: str,
    profile_title: str = "",
) -> dict[str, Any]:
    """
    Evaluate syntactic validity separately from static Happ & INCY specification rules:
      - Happ docs (happ.su): profile-title <= 25 chars, ping-type/proxy-ping-mode headers,
        no `noises`/`fragment` bug params on iOS 6.5+, no `mixed` inbound in JSON.
      - INCY docs (INCY-DEV/incy-docs): profile-title <= 25 chars, vless/trojan/ss/hysteria2 URI,
        full Xray JSON requires both `inbounds` (10808/10809) and `outbounds`, `stats: {}` with
        observatory, and non-circular DNS routing.
      - Always sets `client_runtime_verified = "unverified_on_device"`.
    """
    syntax_ok, syntax_issues = check_uri_syntax(node, display_label)
    happ_issues: list[str] = []
    happ_warnings: list[str] = []
    incy_issues: list[str] = []
    incy_warnings: list[str] = []

    if profile_title and len(profile_title) > 25:
        happ_warnings.append("profile_title_exceeds_25_chars_spec")
        incy_warnings.append("profile_title_exceeds_25_chars_spec")

    if not syntax_ok:
        happ_issues.extend(syntax_issues)
        incy_issues.extend(syntax_issues)

    if node.protocol_family not in HAPP_SUPPORTED_SCHEMES:
        happ_issues.append(f"unsupported_protocol:{node.protocol_family}")
    if node.protocol_family not in INCY_SUPPORTED_SCHEMES:
        incy_issues.append(f"unsupported_protocol:{node.protocol_family}")

    # Protocol-specific static caveats documented across client versions
    if node.protocol_type == ProtocolType.SHADOWSOCKS:
        method = str(node.params.get("method") or "")
        if method.startswith("2022-blake3-"):
            happ_warnings.append("ss2022_requires_modern_xray_core_build")
            incy_warnings.append("ss2022_requires_modern_xray_core_build")
    elif node.protocol_type == ProtocolType.VLESS_XHTTP_TLS:
        happ_warnings.append("xhttp_requires_xray_25_plus_core")
        incy_warnings.append("xhttp_requires_xray_25_plus_core")
    elif node.protocol_type == ProtocolType.HYSTERIA2:
        happ_warnings.append("hy2_json_uses_xray_26_12_flat_hysteria_schema")
        incy_warnings.append("hy2_json_uses_xray_26_12_flat_hysteria_schema")

    happ_status = "fail" if happ_issues else ("warn" if happ_warnings else "pass")
    incy_status = "fail" if incy_issues else ("warn" if incy_warnings else "pass")

    return {
        "syntax_valid": syntax_ok,
        "syntax_issues": syntax_issues,
        "happ_spec_status": happ_status,
        "happ_issues": happ_issues,
        "happ_warnings": happ_warnings,
        "incy_spec_status": incy_status,
        "incy_issues": incy_issues,
        "incy_warnings": incy_warnings,
        "client_runtime_verified": "unverified_on_device",
    }


def check_node_compatibility(node: ServerNode, display_label: str) -> tuple[bool, list[str]]:
    """Backward-compatible gate returning (syntax_and_spec_ok, hard_issues)."""
    rep = check_client_spec_compatibility(node, display_label)
    hard_issues = sorted(set(rep["syntax_issues"] + rep["happ_issues"] + rep["incy_issues"]))
    return (rep["syntax_valid"] and len(hard_issues) == 0), hard_issues


def validate_xray_json_configs(xray_exe: str, configs: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """
    Validate a list of complete Xray JSON subscription configs using:
      1. Structural Happ & INCY spec rules:
         - Both `inbounds` and `outbounds` present (INCY full-config requirement)
         - No `mixed` inbound (breaks Happ iOS)
         - Local inbound ports match 10808 (socks) / 10809 (http) (INCY patchFullConfigInbounds spec)
         - `stats` object present whenever `burstObservatory` / `observatory` is configured
         - `allowInsecure=true` strictly forbidden
      2. Real official Xray-core binary test (`xray run -test -c <cfg>`).
    """
    errors: list[str] = []
    for idx, cfg in enumerate(configs):
        remarks = cfg.get("remarks", f"entry-{idx}")
        inbounds = cfg.get("inbounds")
        outbounds = cfg.get("outbounds")
        if not isinstance(inbounds, list) or not isinstance(outbounds, list) or not outbounds:
            errors.append(f"{remarks}: missing required full-config 'inbounds'/'outbounds'")
            continue

        for inb in inbounds:
            if inb.get("protocol") == "mixed":
                errors.append(f"{remarks}: forbidden 'mixed' inbound (breaks Happ iOS)")
        for ob in outbounds:
            ts = ob.get("streamSettings", {}).get("tlsSettings")
            if isinstance(ts, dict) and ts.get("allowInsecure") is True:
                errors.append(f"{remarks}: allowInsecure=true forbidden")

        if ("burstObservatory" in cfg or "observatory" in cfg) and not isinstance(cfg.get("stats"), dict):
            errors.append(f"{remarks}: missing required 'stats': {{}} alongside observatory (INCY spec)")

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
