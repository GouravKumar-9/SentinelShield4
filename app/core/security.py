"""
SentinelShield3
Security Utilities

Provides common security-related helper functions.

Author: Gourav Kumar
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

import bcrypt

# Regular expressions
DOMAIN_REGEX = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z]{2,})+$"
)

URL_REGEX = re.compile(
    r"^https?://"
    r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
    r"(?::\d+)?"
    r"(?:/.*)?$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------
# Password Utilities
# ---------------------------------------------------------------------

def hash_password(password: str) -> str:
    """
    Hash a password using bcrypt.
    """
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, hashed_password: str) -> bool:
    """
    Verify a password against a bcrypt hash.
    """
    try:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            hashed_password.encode("utf-8")
        )
    except ValueError:
        return False


# ---------------------------------------------------------------------
# Token Generation
# ---------------------------------------------------------------------

def generate_token(length: int = 32) -> str:
    """
    Generate a cryptographically secure random token.
    """
    return secrets.token_hex(length)


# ---------------------------------------------------------------------
# Hash Functions
# ---------------------------------------------------------------------

def md5_hash(data: str) -> str:
    return hashlib.md5(data.encode()).hexdigest()


def sha1_hash(data: str) -> str:
    return hashlib.sha1(data.encode()).hexdigest()


def sha256_hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


# ---------------------------------------------------------------------
# File Hashing
# ---------------------------------------------------------------------

def calculate_file_hash(
    file_path: str | Path,
    algorithm: str = "sha256",
) -> str:
    """
    Calculate hash of a file.

    Supported:
        md5
        sha1
        sha256
    """

    algorithm = algorithm.lower()

    if algorithm == "md5":
        hasher = hashlib.md5()

    elif algorithm == "sha1":
        hasher = hashlib.sha1()

    elif algorithm == "sha256":
        hasher = hashlib.sha256()

    else:
        raise ValueError("Unsupported hashing algorithm")

    with open(file_path, "rb") as file:

        while chunk := file.read(8192):
            hasher.update(chunk)

    return hasher.hexdigest()


# ---------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------

def is_valid_ip(ip: str) -> bool:
    """
    Validate IPv4 or IPv6 address.
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    """
    Validate a domain name.
    """
    return bool(DOMAIN_REGEX.fullmatch(domain))


def is_valid_url(url: str) -> bool:
    """
    Validate an HTTP/HTTPS URL.
    """
    return bool(URL_REGEX.fullmatch(url))


# ---------------------------------------------------------------------
# Timestamp
# ---------------------------------------------------------------------

def utc_timestamp() -> str:
    """
    Current UTC timestamp in ISO 8601 format.
    """
    return datetime.now(UTC).isoformat()


# ---------------------------------------------------------------------
# Filename Sanitizer
# ---------------------------------------------------------------------

def sanitize_filename(filename: str) -> str:
    """
    Remove unsafe characters from filenames.
    """
    return re.sub(r'[<>:"/\\|?*]', "_", filename)


# ---------------------------------------------------------------------
# Random Identifier
# ---------------------------------------------------------------------

def generate_identifier(prefix: str = "EVT") -> str:
    """
    Example:
        EVT-7F9A8D4B32
    """
    return f"{prefix}-{secrets.token_hex(5).upper()}"