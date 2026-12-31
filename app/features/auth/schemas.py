"""The JSON of the auth endpoints.

The frontend depends on these names, so changing one breaks it. An answer contains only the fields
listed here, so a private field cannot slip in.
"""

from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr, StringConstraints

# The frontend uses the same two limits.
MAX_EMAIL_LENGTH = 254
MAX_PASSWORD_LENGTH = 1024


def _refuse_control_characters(value: str) -> str:
    """Refuses characters such as NUL, which PostgreSQL cannot store.

    Args:
        value: The email, already without spaces around it.

    Returns:
        The same email.

    Raises:
        ValueError: The email has a character that cannot be printed.
    """
    if not value.isprintable():
        raise ValueError("contains characters that are not allowed")
    return value


def _refuse_broken_text(value: SecretStr) -> SecretStr:
    """Refuses half of an emoji, which JSON can contain but no text encoding can hold.

    Without this check, hashing such a password would fail with a 500.

    Args:
        value: The password as it arrived.

    Returns:
        The same password.

    Raises:
        ValueError: The password contains such a character.
    """
    try:
        value.get_secret_value().encode()
    except UnicodeEncodeError:
        raise ValueError("contains broken characters") from None
    return value


# Spaces around the email are removed first. The other rules check what is left.
Email = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_EMAIL_LENGTH),
    AfterValidator(_refuse_control_characters),
]


class LoginRequest(BaseModel):
    """The body of POST /api/v1/auth/login. Unknown fields are refused.

    The password is not trimmed, because spaces can be part of it. SecretStr shows "***" if the
    password is ever printed or logged.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: Email
    password: Annotated[
        SecretStr,
        Field(min_length=1, max_length=MAX_PASSWORD_LENGTH),
        AfterValidator(_refuse_broken_text),
    ]


class LoginResponse(BaseModel):
    """The answer to a correct login."""

    # 43 characters. The frontend stores it in an httpOnly cookie.
    access_token: str
    # Seconds until the token stops working. The cookie disappears then too.
    expires_in: int


class MeResponse(BaseModel):
    """The answer of GET /api/v1/auth/me."""

    # In lower case, as it is stored.
    email: str
    # Unsafe text. It is sent unchanged, and the frontend shows it as plain text.
    company_name: str
