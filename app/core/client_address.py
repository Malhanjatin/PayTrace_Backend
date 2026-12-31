"""Finds out the visitor's address, which only our own frontend server may tell us.

Every request reaches the API from the Next.js server, so the address of the connection is always
the same. The login limit needs the real visitor. The frontend sends that address in one header and
proves who it is with a secret in another.
"""

import hmac
from ipaddress import IPv6Address, IPv6Network, ip_address

from pydantic import SecretStr
from starlette.datastructures import Headers

# The two headers that the frontend sends with a login. README.md describes them.
ADDRESS_HEADER = "X-PayTrace-Client-IP"
SECRET_HEADER = "X-PayTrace-Proxy-Secret"  # noqa: S105 - a name, gitleaks:allow


def read_client_address(headers: Headers, secret: SecretStr | None) -> str | None:
    """Reads the visitor's address from a request.

    X-Forwarded-For is ignored on purpose, because anyone can write it. One household or server owns
    a whole /64 block of IPv6 addresses, so that block counts as one visitor. An IPv4 address
    written in the IPv6 way becomes a normal IPv4 address, so a visitor cannot count twice.

    Args:
        headers: All headers of the request.
        secret: The value of FRONTEND_PROXY_SECRET, or None if it is not set.

    Returns:
        An IPv4 address such as "203.0.113.5", an IPv6 block such as "2001:db8:1:2::/64", or None if
        the sender did not prove to be our frontend or sent no valid address.
    """
    sent_secret = headers.get(SECRET_HEADER, "")
    # compare_digest takes equally long for every wrong value, so the secret cannot be guessed bit
    # by bit from the time of the answer.
    if secret is None or not hmac.compare_digest(
        sent_secret.encode(), secret.get_secret_value().encode()
    ):
        return None
    try:
        address = ip_address(headers.get(ADDRESS_HEADER, ""))
    except ValueError:
        return None
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(IPv6Network((int(address), 64), strict=False))
    return str(address)
