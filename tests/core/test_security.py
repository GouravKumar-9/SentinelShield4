"""
Tests — Core: Security Utilities
"""

from __future__ import annotations

import pytest

from app.core.security import (
    calculate_file_hash,
    generate_identifier,
    generate_token,
    hash_password,
    is_valid_domain,
    is_valid_ip,
    is_valid_url,
    sanitize_filename,
    sha256_hash,
    utc_timestamp,
    verify_password,
)


class TestPasswordHashing:

    def test_hash_is_not_plaintext(self):
        pw = "super_secret_123"
        hashed = hash_password(pw)
        assert hashed != pw

    def test_verify_correct_password(self):
        pw = "correct_password"
        hashed = hash_password(pw)
        assert verify_password(pw, hashed) is True

    def test_reject_wrong_password(self):
        hashed = hash_password("correct")
        assert verify_password("wrong", hashed) is False

    def test_different_passwords_different_hashes(self):
        h1 = hash_password("password1")
        h2 = hash_password("password2")
        assert h1 != h2

    def test_bcrypt_uses_salt(self):
        """Same password hashed twice should produce different hashes."""
        pw = "salted_password"
        assert hash_password(pw) != hash_password(pw)


class TestTokenGeneration:

    def test_token_is_string(self):
        assert isinstance(generate_token(), str)

    def test_token_length(self):
        # token_hex(32) → 64 hex chars
        token = generate_token(32)
        assert len(token) == 64

    def test_tokens_are_unique(self):
        t1 = generate_token()
        t2 = generate_token()
        assert t1 != t2

    def test_identifier_prefix(self):
        ident = generate_identifier("TEST")
        assert ident.startswith("TEST-")


class TestValidators:

    def test_valid_ipv4(self):
        assert is_valid_ip("192.168.1.1")

    def test_valid_ipv6(self):
        assert is_valid_ip("::1")

    def test_invalid_ip(self):
        assert not is_valid_ip("999.999.999.999")
        assert not is_valid_ip("not-an-ip")
        assert not is_valid_ip("")

    def test_valid_domain(self):
        assert is_valid_domain("example.com")
        assert is_valid_domain("sub.domain.co.uk")

    def test_invalid_domain(self):
        assert not is_valid_domain("-starts-with-dash.com")
        assert not is_valid_domain("no-tld")
        assert not is_valid_domain("")

    def test_valid_url(self):
        assert is_valid_url("https://example.com")
        assert is_valid_url("http://sub.domain.org/path?q=1")

    def test_invalid_url(self):
        assert not is_valid_url("ftp://example.com")
        assert not is_valid_url("not-a-url")


class TestHashing:

    def test_sha256_known_hash(self):
        # SHA-256 of empty string
        result = sha256_hash("")
        assert result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_sha256_consistency(self):
        assert sha256_hash("hello") == sha256_hash("hello")


class TestFileUtils:

    def test_sanitize_filename_removes_special_chars(self):
        name = sanitize_filename('file<>:"/\\|?*.txt')
        assert "<" not in name
        assert ">" not in name
        assert '"' not in name

    def test_sanitize_filename_preserves_safe_chars(self):
        name = sanitize_filename("my_file-name.txt")
        assert name == "my_file-name.txt"


class TestTimestamp:

    def test_utc_timestamp_is_string(self):
        ts = utc_timestamp()
        assert isinstance(ts, str)

    def test_utc_timestamp_format(self):
        ts = utc_timestamp()
        # ISO 8601 format starts with year
        assert ts[:4].isdigit()
