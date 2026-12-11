"""Explicit domain, policy, and persistence exceptions for VERITAS-VAPT."""

from __future__ import annotations


class VeritasError(Exception):
    """Base exception for all VERITAS-VAPT errors."""


class ConfigError(VeritasError):
    """Raised when configuration cannot be loaded or fails validation."""


class ScopePolicyError(VeritasError):
    """Raised when a target or action violates lab-scope or safety policy."""


class EvidenceIntegrityError(VeritasError):
    """Raised when evidence digest or lifecycle invariants fail."""


class ClaimVerificationError(VeritasError):
    """Raised when claim verification fails invariant preconditions."""


class StorageError(VeritasError):
    """Raised on SQLite persistence or transactional failures."""


class NotFoundError(StorageError):
    """Raised when a referenced entity does not exist in storage."""


class DuplicateIdentifierError(StorageError):
    """Raised when attempting to insert a duplicate unique identifier."""


class MigrationError(StorageError):
    """Raised when database schema migration or version checks fail."""
