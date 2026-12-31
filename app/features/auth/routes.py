"""The /api/v1/auth endpoints.

This file only translates between HTTP and AuthService. It also has get_current_user, which every
private endpoint must depend on.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.core.client_address import read_client_address
from app.features.auth.repository import CurrentUser
from app.features.auth.schemas import LoginRequest, LoginResponse, MeResponse
from app.features.auth.service import AuthService

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def get_auth_service(request: Request) -> AuthService:
    """Returns the service that create_app made. FastAPI calls it through Depends.

    Args:
        request: Gives access to the app.

    Returns:
        The one AuthService of the app.
    """
    service: AuthService = request.app.state.auth
    return service


async def get_current_user(
    request: Request, auth: Annotated[AuthService, Depends(get_auth_service)]
) -> CurrentUser:
    """Requires a valid token. Every private endpoint must depend on this.

    Args:
        request: The request with the Authorization header.
        auth: The service that checks the token.

    Returns:
        The user and their company. Without a valid token the endpoint does not run, and the answer
        is 401.
    """
    return await auth.current_user(request.headers.get("authorization"))


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> LoginResponse:
    """Exchanges an email and password for an access token.

    Args:
        body: The checked JSON body.
        request: The request, for the visitor's address and the settings.
        auth: The service that signs in.

    Returns:
        The token and its lifetime in seconds.
    """
    address = read_client_address(request.headers, request.app.state.settings.frontend_proxy_secret)
    token, expires_in = await auth.login(body.email, body.password.get_secret_value(), address)
    return LoginResponse(access_token=token, expires_in=expires_in)


@router.post("/logout", status_code=204)
async def logout(
    user: Annotated[CurrentUser, Depends(get_current_user)],
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> None:
    """Cancels the token that was sent, so it stops working at once. The answer has no body.

    The user stays signed in on other devices, because each one has its own token. Sending the same
    token again gets 401, which also means that it no longer works.

    Args:
        user: The owner of the token.
        auth: The service that signs out.
    """
    await auth.logout(user)


@router.get("/me")
async def me(user: Annotated[CurrentUser, Depends(get_current_user)]) -> MeResponse:
    """Says who is signed in. The frontend calls this each time a private page opens.

    Args:
        user: The owner of the token.

    Returns:
        The user's email and the name of their company.
    """
    return MeResponse(email=user.email, company_name=user.company_name)
