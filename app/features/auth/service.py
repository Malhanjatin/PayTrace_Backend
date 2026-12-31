"""The steps of signing in, signing out and checking a token.

This file knows the rules and their order. It knows nothing about HTTP requests, and it leaves the
queries to repository.py.
"""

from datetime import UTC, datetime, timedelta

from anyio import CapacityLimiter

from app.core.errors import ApiError, unauthorized
from app.core.security import (
    MAX_PARALLEL_CHECKS,
    PasswordChecker,
    hash_token,
    new_token,
    read_bearer_token,
)
from app.core.settings import Settings
from app.db.database import Database
from app.features.auth import repository
from app.features.auth.repository import CurrentUser

# More waiting logins than this are refused at once, so a flood cannot build an endless queue.
MAX_WAITING_LOGINS = 50


class AuthService:
    """Signs people in and says who a token belongs to. The app has one of these."""

    def __init__(self, database: Database, settings: Settings) -> None:
        """Prepares the service with its limits.

        Args:
            database: The app's database connections.
            settings: Token lifetime and login limits.
        """
        self._database = database
        self._passwords = PasswordChecker()
        # Fewer than the database connections, so a flood of logins leaves some for other requests.
        self._logins = CapacityLimiter(MAX_PARALLEL_CHECKS)
        self._lifetime = timedelta(seconds=settings.token_lifetime_seconds)
        self._window = timedelta(seconds=settings.login_window_seconds)
        self._max_attempts = settings.login_max_attempts
        self._max_attempts_per_address = settings.login_max_attempts_per_address

    async def login(self, email: str, password: str, address: str | None) -> tuple[str, int]:
        """Waits for a free place and signs in.

        Args:
            email: The email as typed.
            password: The password as typed.
            address: The visitor's address, or None if the frontend did not send it.

        Returns:
            A new access token and its lifetime in seconds.

        Raises:
            ApiError: 503 "busy" if too many logins are waiting already. _login lists the others.
        """
        if self._logins.statistics().tasks_waiting >= MAX_WAITING_LOGINS:
            raise ApiError(503, "busy")
        async with self._logins:
            return await self._login(email, password, address)

    async def _login(self, email: str, password: str, address: str | None) -> tuple[str, int]:
        """Checks a login.

        1. Count the attempt, and stop if there were too many.
        2. Look up the account.
        3. Check the password. This also happens for an unknown email, so both take equally long.
        4. Record the result in the audit log.
        5. If it was correct, store a new token and reset the count for the email.

        The attempt is counted before the password is checked, so sending many guesses at the same
        moment does not get around the limit.

        Args:
            email: The email as typed.
            password: The password as typed.
            address: The visitor's address, or None.

        Returns:
            A new access token and its lifetime in seconds.

        Raises:
            ApiError: 401 "invalid_credentials" for an unknown email or wrong password, or 429 from
                _count_attempt.
        """
        email = normalize_email(email)
        await self._count_attempt(email, address)

        async with self._database.public_transaction() as db:
            user = await repository.find_login_user(db, email)
        # No transaction is open here, because the check is slow and would hold a connection.
        is_correct = await self._passwords.matches(password, user.password_hash if user else None)
        if user is None or not is_correct:
            # A known account is recorded under its company, an unknown email under none.
            async with self._database.transaction(user.tenant_id if user else None) as db:
                await repository.add_audit_log(db, "login_failed", email, address, user)
            raise ApiError(401, "invalid_credentials")

        # All of this is saved together or not at all.
        token = new_token()
        async with self._database.tenant_transaction(user.tenant_id) as db:
            repository.add_session(db, user, hash_token(token), datetime.now(UTC) + self._lifetime)
            await repository.add_audit_log(db, "login_succeeded", email, address, user)
            if address:
                await repository.forgive_attempt(db, address)
            await repository.clear_attempts(db, email)
        return token, int(self._lifetime.total_seconds())

    async def _count_attempt(self, email: str, address: str | None) -> None:
        """Counts one attempt for the address and for the email.

        Once an address is blocked, its attempts no longer count against the email. So one visitor
        can lock only a few accounts. The audit log gets only the first refusal, so a flood cannot
        fill it.

        Args:
            email: The email, after normalize_email.
            address: The visitor's address, or None to count only the email.

        Raises:
            ApiError: 429 "too_many_attempts" if the address or the email has had too many.
        """
        async with self._database.public_transaction() as db:
            # How many attempts are over the limit. 1 means that this is the first refused one.
            extra = 0
            if address:
                count = await repository.count_attempt(
                    db, repository.address_key(address), self._window
                )
                extra = count - self._max_attempts_per_address
            if extra <= 0:
                count = await repository.count_attempt(
                    db, repository.email_key(email), self._window
                )
                extra = count - self._max_attempts
            if extra == 1:
                await repository.add_audit_log(db, "login_blocked", email, address, None)
            await repository.delete_old_attempts(db, self._window)
        # Raised after the transaction, because an error inside it would undo the counting.
        if extra > 0:
            raise ApiError(429, "too_many_attempts")

    async def logout(self, user: CurrentUser) -> None:
        """Cancels the token that the user sent, and no other token.

        Args:
            user: The result of current_user. It holds the session, so nobody can name another one.
        """
        async with self._database.tenant_transaction(user.tenant_id) as db:
            await repository.cancel_session(db, user.session_id)

    async def current_user(self, authorization: str | None) -> CurrentUser:
        """Finds out who sent a request. Every private endpoint relies on this.

        Args:
            authorization: The Authorization header, or None if it is missing.

        Returns:
            The user and their company.

        Raises:
            ApiError: 401 "unauthorized" if the token is missing, invalid, expired or cancelled.
        """  # noqa: DOC501, DOC502 - unauthorized() creates the ApiError
        token = read_bearer_token(authorization)
        if token is None:
            raise unauthorized()
        async with self._database.public_transaction() as db:
            user = await repository.find_current_user(db, hash_token(token))
        if user is None:
            raise unauthorized()
        return user


def normalize_email(email: str) -> str:
    """Gives an email one spelling, so Ana@shop.test and ana@shop.test are the same account.

    Args:
        email: The email as typed.

    Returns:
        The email in lower case, without spaces around it.
    """
    return email.strip().lower()
