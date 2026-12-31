"""Settings from environment variables, or from .env in development.

A missing or wrong value stops the program at startup. This is the only place that reads them.
README.md lists every setting.
"""

from typing import Annotated, Literal, Self
from urllib.parse import parse_qs, urlsplit

from pydantic import AfterValidator, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _check_database_url(value: SecretStr) -> SecretStr:
    """Accepts only addresses for the async PostgreSQL driver.

    Args:
        value: The address from the environment.

    Returns:
        The same address.

    Raises:
        ValueError: The address is for another database or driver.
    """
    if not value.get_secret_value().startswith("postgresql+asyncpg://"):
        raise ValueError("must start with postgresql+asyncpg://")
    return value


def _is_private_connection(url: str) -> bool:
    """Says whether nobody on the network can read a database connection.

    Args:
        url: The database address.

    Returns:
        True if the address requires encryption, or if the database is on this machine.
    """
    parts = urlsplit(url)
    mode = parse_qs(parts.query).get("ssl", [""])[-1]
    is_local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    return is_local or mode in {"require", "verify-ca", "verify-full"}


# SecretStr shows "***" when it is printed, so the password in the address stays hidden.
DatabaseUrl = Annotated[SecretStr, AfterValidator(_check_database_url)]

# Real environment variables win over .env. extra="ignore" allows the other names in .env, and
# hide_input_in_errors keeps a mistyped password out of the startup error.
_CONFIG = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)


class Settings(BaseSettings):
    """What the API needs.

    It does not include the owner's database address on purpose. The API must never have it, because
    the owner is not limited by Row-Level Security.
    """

    model_config = _CONFIG

    # Production turns off /docs and requires the checks in _check_production.
    app_env: Literal["development", "production"]
    # Address for the limited user paytrace_app.
    database_url: DatabaseUrl
    # How long a token works, from 1 minute to 24 hours.
    token_lifetime_seconds: int = Field(default=8 * 60 * 60, ge=60, le=24 * 60 * 60)
    # Login attempts for one email in one window. A correct login resets the count.
    login_max_attempts: int = Field(default=5, ge=1, le=20)
    # Length of the window in which attempts are counted together.
    login_window_seconds: int = Field(default=15 * 60, ge=60)
    # Higher than for one email, because a whole office can share one address.
    login_max_attempts_per_address: int = Field(default=50, ge=1, le=1000)
    # Proves that the visitor's address was sent by our own frontend server.
    frontend_proxy_secret: SecretStr | None = Field(default=None, min_length=32)

    @model_validator(mode="after")
    def _check_production(self) -> Self:
        """Refuses a production setup that would be unsafe.

        Pydantic calls it after reading the values.

        Returns:
            The settings, unchanged.

        Raises:
            ValueError: The frontend's secret is missing, or a remote database has no encryption.
        """
        if self.app_env == "production":
            if self.frontend_proxy_secret is None:
                raise ValueError("FRONTEND_PROXY_SECRET is required in production")
            if not _is_private_connection(self.database_url.get_secret_value()):
                raise ValueError("DATABASE_URL needs ?ssl=verify-full (or require) in production")
        return self


class OwnerSettings(BaseSettings):
    """What migrations and the admin script need. The API does not use it."""

    model_config = _CONFIG

    # Address for paytrace_owner, who owns the tables and sees all companies.
    database_owner_url: DatabaseUrl

    @model_validator(mode="after")
    def _check_encryption(self) -> Self:
        """Refuses a remote database without encryption, because password hashes are sent to it.

        Returns:
            The settings, unchanged.

        Raises:
            ValueError: Someone on the network could read the connection.
        """
        if not _is_private_connection(self.database_owner_url.get_secret_value()):
            raise ValueError("DATABASE_OWNER_URL needs ?ssl=verify-full (or require)")
        return self
