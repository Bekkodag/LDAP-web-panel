"""AD bilan ishlash: 389-port, GSSAPI (Kerberos), kamida 128-bit shifrlash."""
import logging
import re
import struct
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import ldap
import ldap.dn
import ldap.sasl
from ldap.controls import SimplePagedResultsControl
from ldap.filter import escape_filter_chars as esc

from . import kerberos
from .config import Settings
from .errors import PanelError

log = logging.getLogger("adpanel")

MIN_SSF = 128
UAC_DISABLED = 0x0002
UAC_NORMAL = 0x0200
IN_CHAIN = "1.2.840.113556.1.4.1941"
BIT_AND = "1.2.840.113556.1.4.803"
USERS = "(&(objectCategory=person)(objectClass=user))"
LIST_LIMIT = 2000
PAGE = 500
# Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, GPO Creators,
# RODC, Key Admins, Enterprise Key Admins
PRIVILEGED_RIDS = (512, 516, 518, 519, 520, 521, 526, 527)
# Administrators, Account/Server/Print/Backup Operators, Replicator
PRIVILEGED_BUILTIN = (544, 548, 549, 550, 551, 552)

TREE_LIMIT = 20000
CONTAINERS = ("(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain)"
              "(objectClass=lostAndFound)(objectClass=msDS-QuotaContainer))")
LEAVES = "(|(objectCategory=person)(objectClass=group)(objectClass=computer))"
VISIBLE = "(!(showInAdvancedViewOnly=TRUE))"
LIST_ATTRS = ["objectClass", "objectGUID", "name", "sAMAccountName", "displayName", "description", "userAccountControl"]
DETAIL_ATTRS = LIST_ATTRS + [
    "userPrincipalName", "givenName", "sn", "mail", "title", "department", "telephoneNumber", "memberOf",
    "whenCreated", "whenChanged", "groupType", "lastLogonTimestamp", "pwdLastSet", "objectSid", "adminCount",
    "isCriticalSystemObject", "primaryGroupID", "msDS-User-Account-Control-Computed"]

SAM_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,18}[A-Za-z0-9_-])?")


def norm_dn(dn: str) -> tuple:
    try:
        return tuple(tuple(sorted((a.lower(), v.lower()) for a, v, _ in rdn)) for rdn in ldap.dn.str2dn(dn))
    except ldap.DECODING_ERROR:
        raise PanelError("DN noto'g'ri yozilgan.", 400, "invalid_dn") from None


def is_within(dn: str, parent: str) -> bool:
    child, top = norm_dn(dn), norm_dn(parent)
    return len(child) >= len(top) and child[len(child) - len(top):] == top


def sid_text(raw: bytes) -> str:
    count = raw[1]
    parts = struct.unpack(f"<{count}I", raw[8:8 + 4 * count])
    return "-".join(["S", str(raw[0]), str(int.from_bytes(raw[2:8], "big")), *map(str, parts)])


def filetime(value: str | None) -> str | None:
    if not value or int(value) <= 0 or int(value) >= 2**63 - 1:
        return None
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(value) // 10)).isoformat()


def gentime(value: str | None) -> str | None:
    if not value:
        return None
    return datetime.strptime(value[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).isoformat()


class Entry:
    def __init__(self, dn: str, attrs: dict[str, list[bytes]]):
        self.dn = dn
        self._attrs = {k.lower(): v for k, v in attrs.items()}

    def raw(self, name: str) -> bytes | None:
        values = self._attrs.get(name.lower())
        return values[0] if values else None

    def all(self, name: str) -> list[str]:
        return [v.decode("utf-8", "replace") for v in self._attrs.get(name.lower(), [])]

    def get(self, name: str) -> str | None:
        values = self.all(name)
        return values[0] if values else None

    def int(self, name: str) -> int:
        return int(self.get(name) or 0)

    @property
    def kind(self) -> str:
        classes = {c.lower() for c in self.all("objectClass")}
        for name, kind in (("computer", "computer"), ("group", "group"), ("user", "user"),
                           ("contact", "contact"), ("organizationalunit", "ou"), ("domaindns", "domain")):
            if name in classes:
                return kind
        return "container"

    @property
    def disabled(self) -> bool:
        return bool(self.int("userAccountControl") & UAC_DISABLED)

    @property
    def locked(self) -> bool:
        return bool(self.int("msDS-User-Account-Control-Computed") & 0x10)

    @property
    def sid(self) -> str:
        raw = self.raw("objectSid")
        return sid_text(raw) if raw else ""

    @property
    def guid(self) -> str:
        raw = self.raw("objectGUID")
        return str(uuid.UUID(bytes_le=raw)) if raw else ""

    def summary(self) -> dict:
        kind = self.kind
        return {
            "dn": self.dn, "guid": self.guid, "kind": kind, "name": self.get("name") or self.dn,
            "login": self.get("sAMAccountName"), "description": self.get("description"),
            "disabled": self.disabled if kind in ("user", "computer") else None,
        }


class Directory:
    def __init__(self, settings: Settings):
        self.s = settings

    @contextmanager
    def connect(self):
        conn = self._bind()
        try:
            yield Connection(self.s, conn)
        finally:
            try:
                conn.unbind_ext_s()
            except ldap.LDAPError:
                pass

    def _bind(self):
        kerberos.refresh(self.s)
        last = None
        for host in self.s.dc_hosts:
            conn = ldap.initialize(f"ldap://{host}:389", bytes_mode=False)
            conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
            conn.set_option(ldap.OPT_REFERRALS, 0)
            conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 5)
            conn.set_option(ldap.OPT_TIMEOUT, 20)
            conn.set_option(ldap.OPT_X_SASL_NOCANON, 1)
            conn.set_option(ldap.OPT_X_SASL_SSF_MIN, MIN_SSF)
            try:
                conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
                if conn.get_option(ldap.OPT_X_SASL_SSF) < MIN_SSF:
                    raise PanelError("AD ulanishi shifrlanmadi, panel to'xtatildi.", 503, "directory_unavailable")
                return conn
            except (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR, ldap.UNAVAILABLE, ldap.BUSY) as exc:
                log.warning("DC %s javob bermadi: %s", host, exc)
                last = exc
            except ldap.LDAPError as exc:
                log.error("DC %s: servis akkaunt ulana olmadi: %s", host, exc)
                last = exc
        raise PanelError("AD ga ulanib bo'lmadi. Server logini ko'ring.", 503, "directory_unavailable") from last


class Connection:
    def __init__(self, settings: Settings, conn):
        self.s, self.c = settings, conn
        self._domain_sid = None
        self._access: dict[str, list[Entry]] = {}

    # --- O'qish ---

    def search(self, base, scope, flt, attrs, limit=LIST_LIMIT) -> tuple[list[Entry], bool]:
        control = SimplePagedResultsControl(True, size=PAGE, cookie="")
        found: list[Entry] = []
        while True:
            msgid = self.c.search_ext(base, scope, flt, attrs, serverctrls=[control])
            _, data, _, controls = self.c.result3(msgid)
            found += [Entry(dn, a) for dn, a in data if dn]
            cookie = next((c.cookie for c in controls if c.controlType == control.controlType), b"")
            if len(found) > limit:
                return found[:limit], True
            if not cookie:
                return found, False
            control.cookie = cookie

    def read(self, dn: str, attrs=DETAIL_ATTRS) -> Entry:
        if not is_within(dn, self.s.base_dn):
            raise PanelError("Obyekt bu domenda emas.", 400, "invalid_dn")
        try:
            data = self.c.search_ext_s(dn, ldap.SCOPE_BASE, "(objectClass=*)", attrs)
        except ldap.NO_SUCH_OBJECT:
            data = []
        entries = [Entry(d, a) for d, a in data if d]
        if not entries:
            raise PanelError("Obyekt topilmadi.", 404, "not_found")
        return entries[0]

    def _sorted(self, entries):
        order = {"ou": 0, "container": 1, "user": 2, "group": 3, "contact": 4, "computer": 5}
        return sorted(entries, key=lambda e: (order.get(e["kind"], 9), e["name"].lower()))

    def tree(self, system: bool = False) -> dict:
        """Domenning butun daraxti. system: ADUC dagi "Advanced Features" kabi tizim papkalari ham."""
        found, cut = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE,
                                 CONTAINERS if system else f"(&{CONTAINERS}{VISIBLE})", LIST_ATTRS, limit=TREE_LIMIT)
        nodes = {norm_dn(e.dn): {**e.summary(), "managed": self.managed(e.dn), "children": []} for e in found}
        root = norm_dn(self.s.base_dn)
        top: list[dict] = []
        for key, node in nodes.items():
            if key[1:] == root:
                top.append(node)
            elif key[1:] in nodes:  # ota papkasi yashirin bo'lsa, o'zi ham ko'rsatilmaydi
                nodes[key[1:]]["children"].append(node)
        for node in nodes.values():
            node["children"] = self._sorted(node["children"])
        return {"items": self._sorted(top), "truncated": cut}

    def objects(self, dn: str) -> dict:
        self.read(dn, ["objectClass"])
        found, cut = self.search(dn, ldap.SCOPE_ONELEVEL, f"(&{LEAVES}{VISIBLE})", LIST_ATTRS)
        return {"items": self._sorted([e.summary() for e in found]), "truncated": cut}

    def find(self, text: str) -> dict:
        q = esc(text)
        fields = ("sAMAccountName", "displayName", "name", "mail", "userPrincipalName")
        flt = "(|" + "".join(f"({f}=*{q}*)" for f in fields) + ")"
        found, cut = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE,
                                 f"(&{LEAVES}{VISIBLE}{flt})", LIST_ATTRS, limit=200)
        return {"items": self._sorted([e.summary() for e in found]), "truncated": cut}

    def details(self, dn: str, actor_dn: str) -> dict:
        e = self.read(dn)
        out = e.summary() | {
            "display_name": e.get("displayName"), "upn": e.get("userPrincipalName"), "mail": e.get("mail"),
            "title": e.get("title"), "department": e.get("department"), "phone": e.get("telephoneNumber"),
            "groups": sorted(e.all("memberOf"), key=str.lower), "created": gentime(e.get("whenCreated")),
            "last_logon": filetime(e.get("lastLogonTimestamp")), "password_set": filetime(e.get("pwdLastSet")),
            "locked": e.locked, "members": [],
        }
        if e.kind == "group":
            members, cut = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, f"(memberOf={esc(e.dn)})",
                                       LIST_ATTRS, limit=500)
            out["members"] = self._sorted([m.summary() for m in members])
            out["members_truncated"] = cut
        if e.kind == "user":
            out["blocked_reason"] = self.blocked_reason(e, actor_dn)
        return out

    # --- Ruxsatlar ---

    def can_create_in(self, ou: str) -> bool:
        """Servis akkauntga bu OU da user yaratish huquqi berilganmi (AD o'zi hisoblab beradi)."""
        return "user" in (c.lower() for c in self.read(ou, ["allowedChildClassesEffective"]).all("allowedChildClassesEffective"))

    def managed(self, dn: str) -> bool:
        return any(is_within(dn, ou) for ou in self.s.managed_ous)

    def find_login(self, login: str) -> Entry | None:
        q = esc(login)
        flt = f"(&{USERS}(|(sAMAccountName={q})(userPrincipalName={q})))"
        found, _ = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, flt, DETAIL_ATTRS, limit=5)
        exact = [e for e in found if (e.get("sAMAccountName") or "").lower() == login.lower()]
        found = exact or found
        return found[0] if len(found) == 1 else None

    def access(self, role: str) -> list[Entry]:
        """Sozlamada shu rolga tanlangan OU, guruh va userlar. AD da topilmaganlari tushib qoladi."""
        if role not in self._access:
            name, guids = ((self.s.admin_group, self.s.admins) if role == "superadmin"
                           else (self.s.viewer_group, self.s.viewers))
            wanted = [f"(&(objectClass=group)(sAMAccountName={esc(name)}))"] if name else []
            wanted += [f"(objectGUID={''.join(f'\\{b:02x}' for b in uuid.UUID(g).bytes_le)})" for g in guids]
            self._access[role] = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, f"(|{''.join(wanted)})",
                                             [*LIST_ATTRS, "objectSid"])[0] if wanted else []
        return self._access[role]

    def has_role(self, dn: str, role: str) -> bool:
        chosen = self.access(role)
        if any(is_within(dn, e.dn) if e.kind in ("ou", "container") else norm_dn(dn) == norm_dn(e.dn) for e in chosen):
            return True
        groups = [e.dn for e in chosen if e.kind == "group"]
        if not groups:
            return False
        if self._member_of(dn, groups):
            return True
        # Domain Users kabi asosiy guruh memberOf da ko'rinmaydi
        primary = self.read(dn, ["primaryGroupID"]).int("primaryGroupID")
        found = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, f"(objectSid={self._domain()}-{primary})", ["name"])[0] if primary else []
        return any(norm_dn(g.dn) in map(norm_dn, groups) or self._member_of(g.dn, groups) for g in found)

    def role(self, dn: str) -> str | None:
        """Panel roli: superadmin, viewer yoki None (kira olmaydi)."""
        user = self.read(dn, ["userAccountControl", "sAMAccountName"])
        if user.disabled:
            return None
        if self.s.read_only:
            return "superadmin" if (user.get("sAMAccountName") or "").lower() == self.s.service_user.lower() else None
        return next((role for role in ("superadmin", "viewer") if self.has_role(dn, role)), None)

    def panel_users(self) -> list[dict]:
        """Panelga kira oladiganlar, ichma-ich guruhlar bilan."""
        found: dict[str, dict] = {}
        for role in ("viewer", "superadmin"):
            for e in self.access(role):
                base, flt = self.s.base_dn, USERS
                if e.kind == "group":
                    rid = e.sid.rsplit("-", 1)[-1]
                    flt = f"(&{USERS}(|(memberOf:{IN_CHAIN}:={esc(e.dn)})(primaryGroupID={rid})))"
                else:
                    base = e.dn
                users, _ = self.search(base, ldap.SCOPE_SUBTREE, flt, LIST_ATTRS)
                found |= {u.guid: {**u.summary(), "role": role} for u in users}
        return sorted(found.values(), key=lambda u: (u["role"], u["name"].lower()))

    def _member_of(self, dn: str, group_dns: list[str]) -> bool:
        flt = "(|" + "".join(f"(memberOf:{IN_CHAIN}:={esc(g)})" for g in group_dns) + ")"
        return bool(self.c.search_ext_s(dn, ldap.SCOPE_BASE, flt, ["name"]))

    def _domain(self) -> str:
        if self._domain_sid is None:
            self._domain_sid = self.read(self.s.base_dn, ["objectSid"]).sid
        return self._domain_sid

    def _privileged_groups(self) -> list[str]:
        sids = [f"{self._domain()}-{r}" for r in PRIVILEGED_RIDS] + [f"S-1-5-32-{r}" for r in PRIVILEGED_BUILTIN]
        flt = "(|" + "".join(f"(objectSid={s})" for s in sids) + ")"
        return [e.dn for e in self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, flt, ["name"])[0]]

    def blocked_reason(self, e: Entry, actor_dn: str | None) -> str | None:
        """User panel orqali o'zgartirilmaydigan bo'lsa, sababini qaytaradi.

        actor_dn None bo'lsa, amalni API ilovasi bajaradi. Ilova panel adminlariga tegmaydi:
        aks holda admin parolini almashtirib, panelga kirib olishi mumkin edi.
        """
        if e.kind != "user":
            return "Bu user emas."
        if self.s.read_only:
            return "Sinov rejimi: panel faqat ko'rsatadi, hech narsani o'zgartirmaydi."
        if not self.managed(e.dn):
            return "User panel boshqaradigan OU ichida emas."
        principal = self.s.service_principal.split("@")[0].lower()
        if (e.get("userPrincipalName") or "").lower().split("@")[0] == principal:
            return "Bu panelning servis akkaunti."
        rid = int(e.sid.rsplit("-", 1)[1]) if e.sid else 0
        if rid < 1000 or e.get("isCriticalSystemObject") == "TRUE":
            return "Bu tizim akkaunti."
        if (e.int("adminCount") or e.int("primaryGroupID") in PRIVILEGED_RIDS
                or self._member_of(e.dn, self._privileged_groups())):
            return "Bu administrator akkaunti, uni faqat AD ning o'zida o'zgartiring."
        if actor_dn is None:
            if not self.access("superadmin") or self.has_role(e.dn, "superadmin"):
                return "Bu panel administratori, uni API orqali o'zgartirib bo'lmaydi."
        elif norm_dn(e.dn) == norm_dn(actor_dn):
            return "O'z akkauntingizni o'zgartira olmaysiz."
        return None

    # --- O'zgartirish ---

    def guard(self, e: Entry, actor_dn: str | None) -> None:
        reason = self.blocked_reason(e, actor_dn)
        if reason:
            raise PanelError(reason, 403, "protected_object")

    def set_disabled(self, dn: str, disabled: bool, actor_dn: str | None) -> Entry:
        e = self.read(dn)
        self.guard(e, actor_dn)
        old = e.int("userAccountControl")
        new = old | UAC_DISABLED if disabled else old & ~UAC_DISABLED
        if new == old:
            if actor_dn is None:
                return e
            raise PanelError("User allaqachon shu holatda.", 409, "conflict")
        try:
            # Eski qiymat orada o'zgargan bo'lsa, AD rad etadi: boshqa bitlar yo'qolmaydi.
            self.c.modify_ext_s(e.dn, [(ldap.MOD_DELETE, "userAccountControl", [str(old).encode()]),
                                       (ldap.MOD_ADD, "userAccountControl", [str(new).encode()])])
        except ldap.NO_SUCH_ATTRIBUTE:
            raise PanelError("User hozirgina boshqa joydan o'zgartirildi. Sahifani yangilab, qayta urining.",
                             409, "conflict") from None
        except (ldap.UNWILLING_TO_PERFORM, ldap.CONSTRAINT_VIOLATION):
            raise PanelError("AD rad etdi: userda siyosatga mos parol yo'q bo'lishi mumkin.",
                             400, "password_policy") from None
        return self.read(e.dn)

    def password_policy(self) -> dict:
        e = self.read(self.s.base_dn, ["minPwdLength", "pwdProperties"])
        return {"min_length": e.int("minPwdLength"), "complex": bool(e.int("pwdProperties") & 1)}

    def create_user(self, ou: str, first: str, last: str, sam: str, password: str,
                    must_change: bool, extra: dict[str, str], by_app: bool = False) -> Entry:
        if not self.managed(ou):
            raise PanelError("Bu OU da user yaratishga ruxsat yo'q.", 403, "ou_not_allowed")
        if by_app and self.has_role(ou, "superadmin"):  # aks holda ilova o'ziga superadmin yaratib olardi
            raise PanelError("Bu OU dagi userlar panel superadmini, API orqali yaratib bo'lmaydi.", 403, "ou_not_allowed")
        if self.read(ou, ["objectClass"]).kind not in ("ou", "container"):
            raise PanelError("User faqat OU ichida yaratiladi.", 400, "invalid_dn")
        if not SAM_RE.fullmatch(sam):
            raise PanelError("Login 1-20 belgi: lotin harflari, raqam, nuqta, chiziqcha.", 400, "invalid_login")
        full = " ".join(p for p in (first, last) if p)
        if not full or len(full) > 64:
            raise PanelError("Ism va familiya 1-64 belgi bo'lishi kerak.", 400, "invalid_name")
        problem = password_problem(password, sam, full, self.password_policy())
        if problem:
            raise PanelError(problem, 400, "password_policy")
        upn = f"{sam}@{self.s.upn_suffix}"
        taken, _ = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE,
                               f"(|(sAMAccountName={esc(sam)})(userPrincipalName={esc(upn)}))", ["name"], limit=1)
        if taken:
            raise PanelError(f"'{sam}' logini band: {taken[0].dn}", 409, "login_taken")

        dn = f"CN={ldap.dn.escape_dn_chars(full)},{ou}"
        attrs = {"sAMAccountName": sam, "userPrincipalName": upn, "displayName": full,
                 "givenName": first, "sn": last, **extra}
        record = [("objectClass", [b"top", b"person", b"organizationalPerson", b"user"]),
                  ("userAccountControl", [str(UAC_NORMAL | UAC_DISABLED).encode()])]
        record += [(k, [v.encode()]) for k, v in attrs.items() if v]
        try:
            self.c.add_ext_s(dn, record)
        except ldap.ALREADY_EXISTS:
            raise PanelError(f"Bu OU da '{full}' nomli obyekt bor.", 409, "name_taken") from None
        try:
            self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, "unicodePwd", [f'"{password}"'.encode("utf-16-le")])])
            if must_change:
                self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, "pwdLastSet", [b"0"])])
            self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, "userAccountControl", [str(UAC_NORMAL).encode()])])
        except ldap.LDAPError as exc:
            raise PanelError(self._undo_create(dn, exc), 400, "partially_created") from exc
        return self.read(dn)

    def update_user(self, dn: str, changes: dict[str, str | None], actor_dn: str | None) -> Entry:
        """changes: LDAP atributi -> yangi qiymat, None yoki bo'sh bo'lsa atribut tozalanadi."""
        self.guard(self.read(dn), actor_dn)
        if changes:
            self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, k, [v.encode()] if v else None) for k, v in changes.items()])
        return self.read(dn)

    def reset_password(self, dn: str, password: str, must_change: bool, unlock: bool, actor_dn: str | None) -> None:
        e = self.read(dn)
        self.guard(e, actor_dn)
        problem = password_problem(password, e.get("sAMAccountName") or "", e.get("displayName") or "",
                                   self.password_policy())
        if problem:
            raise PanelError(problem, 400, "password_policy")
        mods = [(ldap.MOD_REPLACE, "unicodePwd", [f'"{password}"'.encode("utf-16-le")])]
        try:
            self.c.modify_ext_s(dn, mods)
        except (ldap.CONSTRAINT_VIOLATION, ldap.UNWILLING_TO_PERFORM):
            raise PanelError("AD parolni qabul qilmadi (parol siyosati).", 400, "password_policy") from None
        self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, "pwdLastSet", [b"0" if must_change else b"-1"])])
        if unlock and e.locked:
            self.unlock(dn, actor_dn)

    def unlock(self, dn: str, actor_dn: str | None) -> Entry:
        e = self.read(dn)
        self.guard(e, actor_dn)
        if e.locked:
            self.c.modify_ext_s(dn, [(ldap.MOD_REPLACE, "lockoutTime", [b"0"])])
        return self.read(dn)

    # --- Guruhlar (API) ---

    def group_blocked_reason(self, g: Entry) -> str | None:
        """A'zolarini o'zgartirish xavfli bo'lgan guruhlar: administrator huquqi beradiganlar."""
        if g.kind != "group" or not self.managed(g.dn):
            return "Guruh panel boshqaradigan OU ichida emas."
        admins = self.access("superadmin")
        panel = [e.dn for e in [*admins, *self.access("viewer")] if e.kind == "group"]
        rid = int(g.sid.rsplit("-", 1)[1]) if g.sid else 0
        if (not admins or norm_dn(g.dn) in map(norm_dn, panel) or rid < 1000 or g.int("adminCount")
                or g.get("isCriticalSystemObject") == "TRUE"
                or self._member_of(g.dn, [*panel, *self._privileged_groups()])):
            return "Bu guruh administrator yoki panelga kirish huquqini beradi, uni faqat AD ning o'zida o'zgartiring."
        return None

    def set_member(self, group: Entry, user: Entry, member: bool) -> bool:
        """O'zgarish bo'lsa True. Takroriy so'rov xato emas."""
        reason = self.group_blocked_reason(group)
        if reason:
            raise PanelError(reason, 403, "protected_object")
        now = bool(self.c.search_ext_s(user.dn, ldap.SCOPE_BASE, f"(memberOf={esc(group.dn)})", ["name"]))
        if now == member:
            return False
        try:
            self.c.modify_ext_s(group.dn, [(ldap.MOD_ADD if member else ldap.MOD_DELETE, "member", [user.dn.encode()])])
        except (ldap.ALREADY_EXISTS, ldap.TYPE_OR_VALUE_EXISTS, ldap.NO_SUCH_ATTRIBUTE):
            return False
        return True

    def groups_of(self, dn: str, nested: bool) -> list[Entry]:
        rule = f"member:{IN_CHAIN}:" if nested else "member"
        return self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, f"(&(objectClass=group)({rule}={esc(dn)}))",
                           DETAIL_ATTRS, limit=5000)[0]

    # --- Identifikator bo'yicha o'qish va sahifalash (API) ---

    def by_guid(self, guid: uuid.UUID, flt: str) -> Entry | None:
        found, _ = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, f"(&{flt}{guid_filter(guid)})", DETAIL_ATTRS, limit=2)
        return found[0] if found else None

    def page(self, bases: list[str], flt: str, after: uuid.UUID | None, limit: int) -> tuple[list[Entry], str | None]:
        """GUID tartibida bitta sahifa. Avval faqat GUID lar, keyin sahifadagi yozuvlar to'liq o'qiladi."""
        ids: set[uuid.UUID] = set()
        for base in bases:
            found, _ = self.search(base, ldap.SCOPE_SUBTREE, flt, ["objectGUID"], limit=10**7)
            ids.update(uuid.UUID(bytes_le=e.raw("objectGUID")) for e in found)
        ordered = sorted(i for i in ids if after is None or i > after)
        chosen = ordered[:limit]
        if not chosen:
            return [], None
        any_of = "(|" + "".join(guid_filter(i) for i in chosen) + ")"
        entries, _ = self.search(self.s.base_dn, ldap.SCOPE_SUBTREE, any_of, DETAIL_ATTRS, limit=limit)
        entries.sort(key=lambda e: uuid.UUID(e.guid))
        return entries, str(chosen[-1]) if len(ordered) > limit else None

    def _undo_create(self, dn: str, exc: ldap.LDAPError) -> str:
        log.error("User sozlanmadi (%s): %s", dn, exc)
        if isinstance(exc, (ldap.CONSTRAINT_VIOLATION, ldap.UNWILLING_TO_PERFORM)):
            why = "AD parolni qabul qilmadi (parol siyosati)."
        elif isinstance(exc, ldap.INSUFFICIENT_ACCESS):
            why = "Servis akkauntga bu OU da parol o'rnatish yoki userni yoqish huquqi berilmagan."
        else:
            why = "AD bilan aloqa uzildi."
        try:
            self.c.delete_ext_s(dn)
            return f"{why} User yaratilmadi."
        except ldap.LDAPError:
            return (f"{why} User disabled holatda qolib ketdi: {dn}. "
                    "Uni AD da o'chiring yoki parolini o'rnating, keyin qayta urining.")


def guid_filter(guid: uuid.UUID) -> str:
    return "(objectGUID=" + "".join(f"\\{b:02x}" for b in guid.bytes_le) + ")"


def password_problem(password: str, sam: str, full: str, policy: dict) -> str | None:
    """Domen siyosatini oldindan tekshirish: AD da yarim tayyor user qolmasin."""
    if not password or len(password) > 127 or any(ord(c) < 32 for c in password):
        return "Parol bo'sh, juda uzun yoki noto'g'ri belgili."
    if len(password) < policy["min_length"]:
        return f"Parol kamida {policy['min_length']} belgi bo'lishi kerak."
    if policy["complex"]:
        kinds = [any(c.isupper() for c in password), any(c.islower() for c in password),
                 any(c.isdigit() for c in password), any(not c.isalnum() for c in password)]
        if sum(kinds) < 3:
            return "Parolda katta harf, kichik harf, raqam va belgidan kamida 3 turi bo'lsin."
        parts = [sam] + re.split(r"[\s,.\-_#]+", full)
        if any(len(p) >= 3 and p.lower() in password.lower() for p in parts):
            return "Parol ichida login, ism yoki familiya bo'lmasin."
    return None
