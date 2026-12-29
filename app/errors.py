"""Xatolar: panelda o'zbekcha matn, API da barqaror `code` va inglizcha matn."""

ENGLISH = {
    "invalid_request": "The request is invalid.",
    "invalid_dn": "The distinguished name is malformed or outside this domain.",
    "invalid_login": "Login must be 1-20 characters: Latin letters, digits, dot, dash or underscore.",
    "invalid_name": "First and last name together must be 1-64 characters.",
    "password_policy": "The password does not meet the domain password policy.",
    "unauthorized": "The API key is missing, wrong, expired or revoked.",
    "insufficient_scope": "This application does not have the scope that this call needs.",
    "ip_not_allowed": "This application may not connect from this IP address.",
    "ou_not_allowed": "This organizational unit is not available to this application.",
    "protected_object": "This object is protected and can only be changed in Active Directory itself.",
    "directory_denied": "Active Directory refused: the service account lacks this right on the OU.",
    "not_found": "Not found, or not available to this application.",
    "login_taken": "This login is already in use.",
    "name_taken": "An object with this name already exists in the organizational unit.",
    "conflict": "The object was changed at the same time, or is already in this state. Read it again and retry.",
    "too_many_attempts": "Too many sign-in attempts. Try again later.",
    "rate_limited": "Too many requests. Slow down.",
    "account_disabled_or_locked": "The account is disabled or locked out.",
    "password_expired": "The password has expired or must be changed.",
    "partially_created": "Active Directory refused the new user's settings. A disabled user may be left behind.",
    "directory_error": "Active Directory rejected the request.",
    "directory_unavailable": "Active Directory is not reachable.",
    "not_ready": "The panel is not configured or is locked. An administrator must open its setup page.",
    "internal_error": "Internal error.",
}


class PanelError(Exception):
    """Kutilgan xato: panel foydalanuvchisiga `message`, API ga `code` ko'rsatiladi."""

    def __init__(self, message: str, status: int = 400, code: str = "invalid_request"):
        super().__init__(message)
        assert code in ENGLISH, code
        self.message = message
        self.status = status
        self.code = code
