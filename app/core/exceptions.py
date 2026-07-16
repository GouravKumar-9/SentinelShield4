"""
SentinelShield3
Custom Exception Classes

Author: Gourav Kumar
"""

from __future__ import annotations


class SentinelShieldError(Exception):
    """
    Base exception for all SentinelShield3 errors.
    """

    def __init__(self, message: str = "An unknown SentinelShield error occurred.") -> None:
        self.message = message
        super().__init__(self.message)


# ============================
# Configuration Exceptions
# ============================

class ConfigurationError(SentinelShieldError):
    """
    Raised when configuration loading fails.
    """
    pass


class InvalidConfigurationError(ConfigurationError):
    """
    Raised when configuration values are invalid.
    """
    pass


# ============================
# Database Exceptions
# ============================

class DatabaseError(SentinelShieldError):
    """
    Raised when a database operation fails.
    """
    pass


class DatabaseConnectionError(DatabaseError):
    """
    Raised when the application cannot connect to the database.
    """
    pass


# ============================
# Detection Exceptions
# ============================

class DetectionError(SentinelShieldError):
    """
    Raised during threat detection failures.
    """
    pass


class RuleEngineError(DetectionError):
    """
    Raised when a detection rule cannot be executed.
    """
    pass


# ============================
# Threat Intelligence Exceptions
# ============================

class ThreatIntelError(SentinelShieldError):
    """
    Raised for Threat Intelligence related failures.
    """
    pass


class VirusTotalError(ThreatIntelError):
    """
    VirusTotal API Error.
    """
    pass


class AbuseIPDBError(ThreatIntelError):
    """
    AbuseIPDB API Error.
    """
    pass


# ============================
# Monitoring Exceptions
# ============================

class MonitoringError(SentinelShieldError):
    """
    Raised for monitoring failures.
    """
    pass


class PacketCaptureError(MonitoringError):
    """
    Packet Capture failed.
    """
    pass


class FileMonitorError(MonitoringError):
    """
    File Integrity Monitor failed.
    """
    pass


class ProcessMonitorError(MonitoringError):
    """
    Process Monitor failed.
    """
    pass


# ============================
# Response Exceptions
# ============================

class ResponseError(SentinelShieldError):
    """
    Raised when automated response fails.
    """
    pass


class FirewallError(ResponseError):
    """
    Firewall operation failed.
    """
    pass


class QuarantineError(ResponseError):
    """
    File quarantine failed.
    """
    pass


# ============================
# Authentication Exceptions
# ============================

class AuthenticationError(SentinelShieldError):
    """
    Authentication failed.
    """
    pass


class AuthorizationError(SentinelShieldError):
    """
    Authorization failed.
    """
    pass


# ============================
# Plugin Exceptions
# ============================

class PluginError(SentinelShieldError):
    """
    Plugin loading or execution failed.
    """
    pass


class PluginLoadError(PluginError):
    """
    Plugin could not be loaded.
    """
    pass