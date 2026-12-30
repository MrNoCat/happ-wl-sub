"""Unit tests for SSRF blocking, input sanitization, TLS strictness, key masking, and rate limiting."""

import ssl
import time
import unittest

from vpn_sub.security import (
    DomainRateLimiter,
    build_strict_tls_context,
    is_internal_or_reserved_ip,
    mask_secrets,
    validate_public_host,
    validate_source_url,
)


class TestSecurityControls(unittest.TestCase):
    def test_ssrf_internal_ips_blocked(self):
        for bad_ip in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",   # AWS/GCP/Azure metadata
            "100.64.0.1",        # CGNAT
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",  # IPv4-mapped loopback
            "::ffff:169.254.169.254",
        ):
            self.assertTrue(is_internal_or_reserved_ip(bad_ip), f"Expected blocked: {bad_ip}")
            self.assertFalse(validate_public_host(bad_ip, allow_cloudflare=True))

    def test_public_ips_and_domains_allowed(self):
        self.assertFalse(is_internal_or_reserved_ip("8.8.8.8"))
        self.assertTrue(validate_public_host("8.8.8.8"))
        self.assertTrue(validate_public_host("185.86.147.66"))
        self.assertTrue(validate_public_host("node.example.net"))

    def test_cloudflare_traps_blocked_by_default(self):
        self.assertFalse(validate_public_host("104.21.6.186", allow_cloudflare=False))
        self.assertFalse(validate_public_host("test.workers.dev", allow_cloudflare=False))
        self.assertFalse(validate_public_host("foo.pages.dev", allow_cloudflare=False))
        self.assertTrue(validate_public_host("104.21.6.186", allow_cloudflare=True))

    def test_source_url_enforces_https_and_blocks_ssrf_and_creds(self):
        ok, reason = validate_source_url("http://raw.githubusercontent.com/user/repo/main/sub.txt")
        self.assertFalse(ok)
        self.assertEqual(reason, "https_required")

        ok, reason = validate_source_url("https://169.254.169.254/latest/meta-data/")
        self.assertFalse(ok)

        ok, reason = validate_source_url("https://127.0.0.1:8443/internal")
        self.assertFalse(ok)

        ok, reason = validate_source_url("https://localhost/sub.txt")
        self.assertFalse(ok)

        ok, reason = validate_source_url("https://user:secret@example.net/sub.txt")
        self.assertFalse(ok)
        self.assertEqual(reason, "embedded_credentials_forbidden")

        ok, reason = validate_source_url("https://raw.githubusercontent.com/MrNoCat/happ-wl-sub/main/sub.txt")
        self.assertTrue(ok, reason)

    def test_strict_tls_context_enforces_cert_verification(self):
        ctx = build_strict_tls_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_mask_secrets_redacts_all_credential_types(self):
        raw = (
            "vless://01859903-3904-4787-8390-31b47dc2d7b9@1.2.3.4:443?pbk=SECRET_PBK_VALUE&sid=01 "
            "trojan://superSecretPass@5.6.7.8:443 "
            "hysteria2://hy2pass@9.9.9.9:443 "
            "Authorization: Bearer tok_123456789 "
            '{"password": "my_json_secret"}'
        )
        masked = mask_secrets(raw)
        for leak in ("01859903-3904-4787-8390-31b47dc2d7b9", "SECRET_PBK_VALUE", "superSecretPass", "hy2pass", "tok_123456789", "my_json_secret"):
            self.assertNotIn(leak, masked, f"Secret leaked into log: {leak}")
        self.assertIn("***MASKED***", masked)

    def test_domain_rate_limiter_enforces_spacing(self):
        limiter = DomainRateLimiter(max_per_sec=10.0)  # 0.1s min interval
        t0 = time.monotonic()
        limiter.wait("example.org")
        limiter.wait("example.org")
        elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.08)


if __name__ == "__main__":
    unittest.main()
