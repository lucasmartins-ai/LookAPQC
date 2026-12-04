import ssl
import jwt


def issue_token(payload: dict, key: str) -> str:
    return jwt.encode(payload, key, algorithm="RS256")


def create_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("prime256v1")
    return ctx
