"""Password hashing and access tokens.

Passwords are slow to check on purpose, so stolen hashes are hard to guess. Tokens are random and
far too long to guess, so a fast hash protects them well enough.
"""

import hashlib
import re
import secrets

from anyio import CapacityLimiter, to_thread
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

# Argon2id with 64 MiB of memory, the second recommended option of RFC 9106.
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4, type=Type.ID)

# Unknown emails are checked against this, so they take as long as a wrong password.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))

# At most this many checks run at once, so many logins together cannot use up the memory.
MAX_PARALLEL_CHECKS = 4

# 32 random bytes become 43 characters.
_TOKEN_BYTES = 32
_TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


class PasswordChecker:
    """Checks passwords without blocking other requests.

    One check needs about 64 MiB of memory and 40 ms. It runs in a separate thread, and only a few
    run at the same time.
    """

    def __init__(self) -> None:
        """Creates the limit for checks that run at the same time."""
        self._limiter = CapacityLimiter(MAX_PARALLEL_CHECKS)

    async def matches(self, password: str, password_hash: str | None) -> bool:
        """Says whether a password is correct.

        Args:
            password: What the user typed.
            password_hash: The stored hash, or None if there is no such account. None is checked
                against a dummy hash, so the answer takes as long as for a wrong password.

        Returns:
            True only if there is an account and the password is correct.
        """
        correct = await to_thread.run_sync(
            _verify, password_hash or _DUMMY_HASH, password, limiter=self._limiter
        )
        return correct and password_hash is not None


def _verify(password_hash: str, password: str) -> bool:
    """Compares a password with a hash. Slow on purpose, so run it only in a thread.

    Args:
        password_hash: A hash made by hash_password.
        password: The password to check.

    Returns:
        True if they belong together. A damaged hash raises an error of argon2 instead of returning
        False, so that a broken account is noticed.
    """
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


async def hash_password(password: str) -> str:
    """Hashes a new password with Argon2id for storing. Runs in a thread, like the check.

    Args:
        password: The password as typed. Its full length counts, unlike with bcrypt.

    Returns:
        Text that holds the hash, its random salt and the settings used.
    """
    return await to_thread.run_sync(_hasher.hash, password)


def new_token() -> str:
    """Creates an access token.

    Returns:
        256 random bits as 43 letters, digits, "-" and "_". It contains no information.
    """
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_token(token: str) -> bytes:
    """Hashes a token for storing and for looking it up.

    Only the hash is stored, so a copy of the database does not let anyone sign in.

    Args:
        token: The token as the client sends it.

    Returns:
        The SHA-256 hash, 32 bytes.
    """
    return hashlib.sha256(token.encode()).digest()


def read_bearer_token(authorization: str | None) -> str | None:
    """Takes the token out of an Authorization header.

    Args:
        authorization: The header, such as "Bearer abc...", or None if it is missing.

    Returns:
        The token, or None if it cannot be one of ours. That saves a database query.
    """
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not _TOKEN_FORMAT.fullmatch(token):
        return None
    return token
