"""Same-origin admin sessions shared by HTTP and WebSocket handlers."""
import hmac
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, SecretStr
from starlette.requests import HTTPConnection

router = APIRouter(prefix="/api/auth")
_COOKIE = "pg_session"
_TTL = 12 * 3600


def _secure(conn: HTTPConnection) -> bool:
    return conn.url.scheme in ("https", "wss") or conn.headers.get(
        "x-forwarded-proto", ""
    ).split(",")[0].strip().lower() == "https"


def _same_origin(conn: HTTPConnection) -> bool:
    origin = conn.headers.get("origin")
    if not origin:
        return True
    try:
        parsed = urlsplit(origin)
        return (parsed.scheme == ("https" if _secure(conn) else "http")
                and parsed.netloc.lower() == conn.headers.get("host", "").lower())
    except ValueError:
        return False


def _signed(token: str, expiry: str) -> str:
    signature = hmac.digest(token.encode(), f"pg_session:{expiry}".encode(), "sha256")
    return f"{expiry}.{signature.hex()}"


def authenticated(conn: HTTPConnection) -> bool:
    token = conn.app.state.settings.admin_auth_token
    if not token:
        return True
    auth = conn.headers.get("authorization", "")
    supplied = conn.headers.get("x-admin-token", "").strip()
    if not supplied and auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    if supplied and hmac.compare_digest(supplied.encode(), token.encode()):
        return True
    cookie = conn.cookies.get(_COOKIE, "")
    expiry = cookie.partition(".")[0]
    return (cookie.isascii() and 0 < len(expiry) <= 12 and expiry.isdecimal()
            and int(expiry) > time.time() and _same_origin(conn)
            and hmac.compare_digest(cookie, _signed(token, expiry)))


class Login(BaseModel):
    token: SecretStr


@router.get("/status")
def status(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"auth_required": bool(request.app.state.settings.admin_auth_token),
            "authenticated": authenticated(request)}


@router.post("/login")
def login(body: Login, request: Request, response: Response):
    token = request.app.state.settings.admin_auth_token
    if not _same_origin(request):
        raise HTTPException(403, "请从面板同源登录")
    if token:
        if not hmac.compare_digest(body.token.get_secret_value().encode(), token.encode()):
            raise HTTPException(401, "管理令牌不正确")
        response.set_cookie(_COOKIE, _signed(token, str(int(time.time()) + _TTL)),
                            max_age=_TTL, secure=_secure(request), httponly=True, samesite="lax")
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response):
    if not _same_origin(request):
        raise HTTPException(403, "请从面板同源退出")
    response.delete_cookie(_COOKIE, secure=_secure(request), httponly=True, samesite="lax")
    return {"ok": True}
