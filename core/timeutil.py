"""Time helpers.

`datetime.utcnow()` is deprecated from Python 3.12 onward. This module provides
a single replacement used across the codebase. It deliberately returns a *naive*
UTC datetime (no tzinfo) so that values remain directly comparable with the
naive timestamps already persisted in the SQLite columns — switching the whole
codebase to aware datetimes at once would risk naive/aware comparison errors.
"""

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (matching legacy utcnow behavior)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
