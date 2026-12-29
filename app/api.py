"""Dasturchilar uchun REST API (/api/v1). Matnlar inglizcha: OpenAPI hujjati shulardan yasaladi."""
import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal

import ldap
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from ldap.filter import escape_filter_chars as esc
from pydantic import BaseModel, ConfigDict, Field

from . import core
from .apps import App
from .directory import BIT_AND, CONTAINERS, LIST_ATTRS, USERS, VISIBLE, Connection, Entry, filetime, gentime, is_within
from .errors import PanelError

GROUPS = "(objectClass=group)"
TEXT = r"^[^\x00-\x1f\x7f]*$"
bearer = HTTPBearer(auto_error=False, description="API key of the application: `adp_...`")


class ErrorBody(BaseModel):
    code: str = Field(examples=["login_taken"])
    message: str
    fields: list[str] | None = Field(None, description="Invalid fields, only for `invalid_request`.")


class ErrorOut(BaseModel):
    error: ErrorBody


ERRORS = {code: {"model": ErrorOut, "description": text} for code, text in {
    400: "Invalid request or password policy", 401: "Bad API key", 403: "Not allowed", 404: "Not found",
    409: "Conflict", 429: "Too many requests", 503: "Active Directory is unavailable"}.items()}
router = APIRouter(prefix="/api/v1", responses=ERRORS)


# --- Kalit va huquqlar ---

def caller(request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> App:
    app = core.apps.authenticate(credentials.credentials) if credentials else None
    if app is None:
        raise PanelError("API kaliti noto'g'ri.", 401, "unauthorized")
    if not app.allows_ip(core.client_ip(request)):
        raise PanelError("Bu IP dan ruxsat yo'q.", 403, "ip_not_allowed")
    if not core.api_rate.allow(app.id):
        raise PanelError("So'rovlar ko'p.", 429, "rate_limited")
    return app


def scope(name: str):
    def check(app: Annotated[App, Depends(caller)]) -> App:
        if name not in app.scopes:
            raise PanelError(f"Ilovada {name} huquqi yo'q.", 403, "insufficient_scope")
        return app
    return Depends(check)


def in_scope(app: App, dn: str) -> bool:
    """Ilova OU si hali ham panel boshqaradigan OU ichida bo'lishi shart."""
    return any(is_within(dn, ou) for ou in app.ous) and any(is_within(dn, ou) for ou in core.settings.managed_ous)


def bases(app: App, ou: str | None) -> list[str]:
    if ou:
        if not in_scope(app, ou):
            raise PanelError("Bu OU ilovaga berilmagan.", 403, "ou_not_allowed")
        return [ou]
    # Sozlamadan olib tashlangan OU lar tashlab ketiladi
    return [ou for ou in app.ous if in_scope(app, ou)]


def fetch(ad: Connection, app: App, guid: uuid.UUID, flt: str) -> Entry:
    entry = ad.by_guid(guid, flt)
    if entry is None or not in_scope(app, entry.dn):
        raise PanelError("Topilmadi.", 404, "not_found")
    return entry


def act(request: Request, app: App, action: str, target: str, work):
    return core.audited(f"app:{app.name}", action, target, core.client_ip(request), work)


# --- Modellar ---

class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class User(BaseModel):
    id: uuid.UUID = Field(description="objectGUID. Never changes, store this in your system.")
    login: str
    upn: str | None
    dn: str = Field(description="Changes when the user is moved or renamed. Do not store it.")
    first_name: str | None
    last_name: str | None
    display_name: str | None
    mail: str | None
    title: str | None
    department: str | None
    phone: str | None
    description: str | None
    enabled: bool
    locked: bool = Field(description="Locked out after wrong passwords.")
    must_change_password: bool
    created_at: datetime | None
    changed_at: datetime | None
    password_changed_at: datetime | None
    last_logon_at: datetime | None = Field(description="Approximate: AD updates it with a delay of up to 14 days.")


class Group(BaseModel):
    id: uuid.UUID
    name: str
    login: str | None = Field(description="sAMAccountName of the group.")
    dn: str
    description: str | None


class UserPage(BaseModel):
    items: list[User]
    next_cursor: str | None = Field(description="Pass as `cursor` to get the next page. null on the last page.")


class GroupPage(BaseModel):
    items: list[Group]
    next_cursor: str | None


class Ou(BaseModel):
    dn: str
    name: str


class Whoami(BaseModel):
    id: str
    name: str
    scopes: list[str]
    ous: list[str]
    expires_at: datetime | None


class Policy(BaseModel):
    min_length: int
    complex: bool = Field(description="At least 3 of: upper case, lower case, digit, symbol. No login or name inside.")


Short = Annotated[str, Field(max_length=64, pattern=TEXT)]
Mail = Annotated[str, Field(max_length=256, pattern=TEXT)]
Title = Annotated[str, Field(max_length=128, pattern=TEXT)]
Long = Annotated[str, Field(max_length=1024, pattern=TEXT)]


class NewUser(Model):
    # Parol chetidagi bo'shliqlar kesilmasin
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    login: str = Field(min_length=1, max_length=20, examples=["a.valiyev"])
    first_name: Short = Field(examples=["Ali"])
    last_name: Short = Field("", examples=["Valiyev"])
    password: str = Field(min_length=1, max_length=127)
    must_change_password: bool = Field(True, description="The user must set a new password at first sign-in.")
    ou: str | None = Field(None, max_length=2048, description="Target OU. Optional if the application has exactly one OU.")
    mail: Mail = ""
    title: Title = ""
    department: Short = ""
    phone: Short = ""
    description: Long = ""


class UserPatch(Model):
    """Only the fields you send change. `null` clears a field."""
    first_name: Short | None = None
    last_name: Short | None = None
    display_name: Annotated[str, Field(min_length=1, max_length=256, pattern=TEXT)] = None
    mail: Mail | None = None
    title: Title | None = None
    department: Short | None = None
    phone: Short | None = None
    description: Long | None = None


class NewPassword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=127)
    must_change_password: bool = True
    unlock: bool = Field(True, description="Also clear a lockout.")


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login: str = Field(min_length=1, max_length=256, description="`login`, `DOMAIN\\login` or UPN.")
    password: str = Field(max_length=256)


class Verdict(BaseModel):
    valid: bool
    reason: Literal["invalid_credentials", "account_disabled_or_locked", "password_expired"] | None = None
    user: User | None = None


ATTRS = {"first_name": "givenName", "last_name": "sn", "display_name": "displayName", "mail": "mail", "title": "title",
         "department": "department", "phone": "telephoneNumber", "description": "description"}


def to_user(e: Entry) -> User:
    return User(
        id=e.guid, login=e.get("sAMAccountName") or "", upn=e.get("userPrincipalName"), dn=e.dn,
        enabled=not e.disabled, locked=e.locked, must_change_password=e.int("pwdLastSet") == 0,
        created_at=gentime(e.get("whenCreated")), changed_at=gentime(e.get("whenChanged")),
        password_changed_at=filetime(e.get("pwdLastSet")), last_logon_at=filetime(e.get("lastLogonTimestamp")),
        **{field: e.get(attr) for field, attr in ATTRS.items()})


def to_group(e: Entry) -> Group:
    return Group(id=e.guid, name=e.get("name") or "", login=e.get("sAMAccountName"), dn=e.dn,
                 description=e.get("description"))


Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[uuid.UUID | None, Query(description="`next_cursor` of the previous page.")]
Search = Annotated[str | None, Query(min_length=2, max_length=100)]


# --- Ilova ---

@router.get("/whoami", tags=["application"], summary="Who am I")
def whoami(app: Annotated[App, Depends(caller)]) -> Whoami:
    """The calling application, its scopes and OUs. Use it to check your API key."""
    return Whoami(id=app.id, name=app.name, scopes=list(app.scopes), ous=bases(app, None), expires_at=app.expires_at)


@router.get("/ous", tags=["application"], summary="List OUs")
def list_ous(app: App = scope("users:read")) -> list[Ou]:
    """OUs that this application may use, including nested ones."""
    found = {}
    with core.directory.connect() as ad:
        for base in bases(app, None):
            for e in ad.search(base, ldap.SCOPE_SUBTREE, f"(&{CONTAINERS}{VISIBLE})", LIST_ATTRS, limit=10000)[0]:
                found[e.dn] = Ou(dn=e.dn, name=e.get("name") or e.dn)
    return sorted(found.values(), key=lambda o: o.dn.lower())


@router.get("/password-policy", tags=["application"], summary="Domain password policy")
def password_policy(_: Annotated[App, Depends(caller)]) -> Policy:
    with core.directory.connect() as ad:
        return Policy(**ad.password_policy())


# --- Userlar ---

@router.get("/users", tags=["users"], summary="List or search users")
def list_users(
    q: Annotated[str | None, Query(min_length=2, max_length=100, description="Part of login, name or mail.")] = None,
    login: Annotated[str | None, Query(max_length=256, description="Exact login.")] = None,
    mail: Annotated[str | None, Query(max_length=256, description="Exact mail.")] = None,
    ou: Annotated[str | None, Query(max_length=2048, description="Only this OU and below.")] = None,
    enabled: bool | None = None,
    changed_since: Annotated[datetime | None, Query(description="Only users changed at or after this time. "
                                                                "Useful for periodic sync.")] = None,
    cursor: Cursor = None, limit: Limit = 50, app: App = scope("users:read"),
) -> UserPage:
    parts = [USERS]
    if q:
        parts.append("(|" + "".join(f"({a}=*{esc(q)}*)" for a in (
            "sAMAccountName", "displayName", "name", "mail", "userPrincipalName")) + ")")
    if login:
        parts.append(f"(sAMAccountName={esc(login)})")
    if mail:
        parts.append(f"(mail={esc(mail)})")
    if enabled is not None:
        off = f"(userAccountControl:{BIT_AND}:=2)"
        parts.append(f"(!{off})" if enabled else off)
    if changed_since:
        utc = changed_since.astimezone(timezone.utc) if changed_since.tzinfo else changed_since
        parts.append(f"(whenChanged>={utc:%Y%m%d%H%M%S}.0Z)")
    with core.directory.connect() as ad:
        entries, following = ad.page(bases(app, ou), f"(&{''.join(parts)})", cursor, limit)
    return UserPage(items=[to_user(e) for e in entries], next_cursor=following)


@router.post("/users", tags=["users"], status_code=201, summary="Create a user")
def create_user(body: NewUser, request: Request, app: App = scope("users:create")) -> User:
    """Creates an enabled user with a password. Fails with `login_taken` if the login exists anywhere in the domain."""
    ou = body.ou
    if not ou:
        if len(app.ous) != 1:
            raise PanelError("`ou` kerak: ilovada bir nechta OU bor.", 400, "ou_not_allowed")
        ou = app.ous[0]
    extra = {ATTRS[f]: getattr(body, f).strip() for f in ("mail", "title", "department", "phone", "description")}

    def work(ad):
        bases(app, ou)
        return ad.create_user(ou, body.first_name.strip(), body.last_name.strip(), body.login.strip(), body.password,
                              body.must_change_password, extra, by_app=True)
    return to_user(act(request, app, "user yaratish", f"{body.login} ({ou})", work))


@router.get("/users/{user_id}", tags=["users"], summary="Get a user")
def get_user(user_id: uuid.UUID, app: App = scope("users:read")) -> User:
    with core.directory.connect() as ad:
        return to_user(fetch(ad, app, user_id, USERS))


def on_user(request: Request, app: App, user_id: uuid.UUID, action: str, work):
    """Userni ilova doirasida topadi, keyin amalni jurnal bilan bajaradi."""
    with core.directory.connect() as ad:
        dn = fetch(ad, app, user_id, USERS).dn
    return act(request, app, action, dn, lambda ad: work(ad, fetch(ad, app, user_id, USERS).dn))


@router.patch("/users/{user_id}", tags=["users"], summary="Update a user")
def update_user(user_id: uuid.UUID, body: UserPatch, request: Request, app: App = scope("users:update")) -> User:
    """Changes profile fields. Login, UPN and the object name (CN) do not change."""
    changes = {ATTRS[f]: getattr(body, f) for f in body.model_fields_set}
    action = "o'zgartirish: " + ", ".join(sorted(body.model_fields_set))
    return to_user(on_user(request, app, user_id, action, lambda ad, dn: ad.update_user(dn, changes, None)))


@router.post("/users/{user_id}/disable", tags=["users"], summary="Disable a user")
def disable_user(user_id: uuid.UUID, request: Request, app: App = scope("users:status")) -> User:
    """Safe to repeat: a disabled user stays disabled."""
    return to_user(on_user(request, app, user_id, "disable", lambda ad, dn: ad.set_disabled(dn, True, None)))


@router.post("/users/{user_id}/enable", tags=["users"], summary="Enable a user")
def enable_user(user_id: uuid.UUID, request: Request, app: App = scope("users:status")) -> User:
    """Safe to repeat."""
    return to_user(on_user(request, app, user_id, "enable", lambda ad, dn: ad.set_disabled(dn, False, None)))


@router.put("/users/{user_id}/password", tags=["users"], status_code=204, summary="Set a new password")
def set_password(user_id: uuid.UUID, body: NewPassword, request: Request, app: App = scope("users:password")):
    on_user(request, app, user_id, "parol almashtirish", lambda ad, dn: ad.reset_password(
        dn, body.password, body.must_change_password, body.unlock, None))
    return Response(status_code=204)


@router.post("/users/{user_id}/unlock", tags=["users"], summary="Clear a lockout")
def unlock_user(user_id: uuid.UUID, request: Request, app: App = scope("users:password")) -> User:
    """Safe to repeat."""
    return to_user(on_user(request, app, user_id, "blokdan chiqarish", lambda ad, dn: ad.unlock(dn, None)))


@router.get("/users/{user_id}/groups", tags=["groups"], summary="Groups of a user")
def user_groups(user_id: uuid.UUID, nested: Annotated[bool, Query(description="Also groups reached through other groups.")] = False,
                app: App = scope("groups:read")) -> list[Group]:
    """Includes groups outside the application's OUs. The primary group (usually Domain Users) is not listed."""
    with core.directory.connect() as ad:
        found = ad.groups_of(fetch(ad, app, user_id, USERS).dn, nested)
    return sorted((to_group(g) for g in found), key=lambda g: g.name.lower())


# --- Guruhlar ---

@router.get("/groups", tags=["groups"], summary="List or search groups")
def list_groups(q: Search = None, cursor: Cursor = None, limit: Limit = 50, app: App = scope("groups:read")) -> GroupPage:
    """Groups inside the application's OUs."""
    flt = f"(&{GROUPS}(|(name=*{esc(q)}*)(sAMAccountName=*{esc(q)}*)))" if q else GROUPS
    with core.directory.connect() as ad:
        entries, following = ad.page(bases(app, None), flt, cursor, limit)
    return GroupPage(items=[to_group(e) for e in entries], next_cursor=following)


@router.get("/groups/{group_id}", tags=["groups"], summary="Get a group")
def get_group(group_id: uuid.UUID, app: App = scope("groups:read")) -> Group:
    with core.directory.connect() as ad:
        return to_group(fetch(ad, app, group_id, GROUPS))


@router.get("/groups/{group_id}/members", tags=["groups"], summary="Users in a group")
def group_members(group_id: uuid.UUID, cursor: Cursor = None, limit: Limit = 50, app: App = scope("groups:read")) -> UserPage:
    """Direct members that are users inside the application's OUs."""
    with core.directory.connect() as ad:
        group = fetch(ad, app, group_id, GROUPS)
        entries, following = ad.page(bases(app, None), f"(&{USERS}(memberOf={esc(group.dn)}))", cursor, limit)
    return UserPage(items=[to_user(e) for e in entries], next_cursor=following)


def change_member(group_id, user_id, request, app, member: bool) -> Response:
    with core.directory.connect() as ad:
        group, user = fetch(ad, app, group_id, GROUPS), fetch(ad, app, user_id, USERS)
    action = "guruhga qo'shish" if member else "guruhdan chiqarish"
    act(request, app, action, f"{user.dn} / {group.dn}", lambda ad: ad.set_member(
        fetch(ad, app, group_id, GROUPS), fetch(ad, app, user_id, USERS), member))
    return Response(status_code=204)


@router.put("/groups/{group_id}/members/{user_id}", tags=["groups"], status_code=204, summary="Add a user to a group")
def add_member(group_id: uuid.UUID, user_id: uuid.UUID, request: Request, app: App = scope("groups:write")):
    """Safe to repeat. Groups that give administrator rights are refused."""
    return change_member(group_id, user_id, request, app, True)


@router.delete("/groups/{group_id}/members/{user_id}", tags=["groups"], status_code=204, summary="Remove a user from a group")
def remove_member(group_id: uuid.UUID, user_id: uuid.UUID, request: Request, app: App = scope("groups:write")):
    """Safe to repeat."""
    return change_member(group_id, user_id, request, app, False)


# --- Login tekshirish ---

@router.post("/auth/verify", tags=["auth"], summary="Check a user's login and password")
def verify(body: Credentials, request: Request, app: App = scope("auth:verify")) -> Verdict:
    """Lets your system sign users in with their AD password. The answer is 200 also for a wrong password: read `valid`.

    Wrong attempts are counted per user and shared with the panel's own sign-in, so that AD accounts are not locked out.
    """
    actor, ip = f"app:{app.name}", core.client_ip(request)
    try:
        with core.directory.connect() as ad:
            entry = core.verify_login(ad, body.login, body.password, f"app:{app.id}", 300, lambda e: in_scope(app, e.dn))
    except PanelError as exc:
        core.audit.write(actor, "login tekshirish", body.login, "rad etildi", ip, exc.message)
        if exc.code in ("account_disabled_or_locked", "password_expired"):
            return Verdict(valid=False, reason=exc.code)
        raise
    core.audit.write(actor, "login tekshirish", body.login, "ok" if entry else "rad etildi", ip,
                     "" if entry else "login yoki parol noto'g'ri")
    return Verdict(valid=True, user=to_user(entry)) if entry else Verdict(valid=False, reason="invalid_credentials")
