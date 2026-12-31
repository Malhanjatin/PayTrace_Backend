"""Creates .env from .env.example with new random secrets.

    uv run python -m scripts.make_env

Run it once after downloading the project. Passwords are never typed or copied by hand this way.
"""

import os
import secrets
from pathlib import Path

# The folder of the project.
ROOT = Path(__file__).resolve().parent.parent
# Words in .env.example that stand for a secret.
PLACEHOLDERS = ("SUPERUSER_PASSWORD", "OWNER_PASSWORD", "APP_PASSWORD", "PROXY_SECRET")


def fill_in(template: str) -> str:
    """Replaces each placeholder with a random value, the same wherever that placeholder appears.

    A database password is needed twice: when Docker creates the user, and in the address.

    Args:
        template: The text of .env.example.

    Returns:
        The text for .env. Comments stay as they are.
    """
    passwords = {name: secrets.token_hex(24) for name in PLACEHOLDERS}
    lines = []
    for line in template.splitlines():
        name, equals, value = line.partition("=")
        if equals and not line.startswith("#"):
            for placeholder, password in passwords.items():
                value = value.replace(placeholder, password)
        lines.append(f"{name}{equals}{value}")
    return "\n".join(lines) + "\n"


def main() -> None:
    """Writes .env, readable only by you.

    Raises:
        SystemExit: .env already exists. It is never overwritten, because it holds the passwords of
            your database.
    """
    content = fill_in((ROOT / ".env.example").read_text())
    # O_EXCL fails if the file exists, and 0o600 lets only you read it.
    try:
        descriptor = os.open(ROOT / ".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise SystemExit(".env already exists. Delete it first if you want a new one.") from None
    with os.fdopen(descriptor, "w") as file:
        file.write(content)
    print("Created .env")


if __name__ == "__main__":
    main()
