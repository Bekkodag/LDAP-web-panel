"""Sozlash sahifasida AD daraxtidan tanlash va OU, guruh, user bo'yicha rollar."""
import os

import pytest

if os.environ.get("ADPANEL_LIVE_TEST") != "1":
    pytest.skip("ADPANEL_LIVE_TEST=1 bo'lmasa, jonli test ishlamaydi", allow_module_level=True)

from app import core  # noqa: E402
from test_live import PW, login  # noqa: E402
from test_setup import FULL, K64, blank, create, opened  # noqa: E402,F401

B = "DC=test,DC=local"
LINK = {"auth": "keytab", "domain": "test.local", "dc_hosts": ["dc01.test.local"], "service_user": ""}


def browse(c, **kw):
    return c.post("/api/setup/browse", json={"code": core.setup_code, "values": LINK, "keytab": K64} | kw)


def pick(c, text):
    """Oynadagi kabi: qidirib yoki daraxtdan bitta obyektni oladi."""
    items = browse(c, text=text).json()["items"]
    if not items:
        items, wait = [], list(browse(c).json()["items"])
        while wait:
            node = wait.pop()
            wait += node["children"]
            items += [node] if node["name"] == text else []
    return {k: items[0][k] for k in ("guid", "kind", "name", "dn")}


def setup_with(c, admins=(), viewers=(), **kw):
    r = create(c, values=FULL | {"admin_group": "", "viewer_group": "", "admins": list(admins), "viewers": list(viewers)} | kw)
    assert r.status_code == 200, r.text


def role(name):
    r = login(name)[1]
    return r.json()["role"] if r.status_code == 200 else r.status_code


def test_browse(blank):  # noqa: F811
    tree = {i["name"]: i for i in browse(blank).json()["items"]}
    assert [i["name"] for i in tree["Xodimlar"]["children"]] == ["Buxgalteriya", "IT"] and tree["Xodimlar"]["guid"]
    inside = browse(blank, dn=f"OU=Buxgalteriya,OU=Xodimlar,{B}").json()["items"]
    assert "ali" in [i["login"] for i in inside]
    assert [i["login"] for i in browse(blank, text="VPN").json()["items"]] == ["VPN"]
    assert {i["kind"] for i in browse(blank, text="dc01").json()["items"]} == set()  # kompyuter tanlanmaydi
    assert core.state() == "setup"


def test_browse_by_password(blank):  # noqa: F811
    link = LINK | {"auth": "password", "service_user": "oddiy"}
    assert browse(blank, values=link, keytab=None, service_password=PW).status_code == 200
    r = browse(blank, values=link, keytab=None, service_password="xato-parol")
    assert r.status_code == 400 and "parol noto'g'ri" in r.json()["error"]


def test_browse_needs_code_or_token(blank):  # noqa: F811
    assert browse(blank, code="xato").status_code == 403
    assert "keytab" in browse(blank, keytab=None).json()["error"]
    setup_with(blank, [pick(blank, "Bek Admin")])
    assert browse(blank).status_code == 401  # sozlangach kod ishlamaydi
    opened(blank)
    assert browse(blank, keytab=None).status_code == 200  # saqlangan keytab bilan


def test_browse_code_guessing_is_limited(blank):  # noqa: F811
    assert [browse(blank, code=f"xato{i}").status_code for i in range(6)] == [403] * 5 + [429]
    assert create(blank).status_code == 429


def test_user_group_and_ou(blank):  # noqa: F811
    setup_with(blank, [pick(blank, "Oddiy User"), pick(blank, "IT-Bolim")], [pick(blank, "Buxgalteriya")])
    assert (role("oddiy"), role("nested"), role("ali"), role("chet")) == ("superadmin", "superadmin", "viewer", 403)
    c = login("oddiy")[0]
    data = c.get("/api/panel-users").json()
    assert {u["login"]: u["role"] for u in data["items"]}.items() >= {"oddiy": "superadmin", "nested": "superadmin", "ali": "viewer"}.items()
    assert [(a["name"], a["kind"]) for a in data["access"] if a["role"] == "viewer"] == [("Buxgalteriya", "ou")]


def test_primary_group(blank):  # noqa: F811
    """Domain Users a'zoligi memberOf da ko'rinmaydi, lekin tanlansa ishlashi kerak."""
    setup_with(blank, [pick(blank, "Bek Admin")], [pick(blank, "Domain Users")])
    assert (role("bek"), role("chet")) == ("superadmin", "viewer")


def test_missing_is_refused(blank):  # noqa: F811
    gone = pick(blank, "Bek Admin") | {"guid": "00000000-0000-0000-0000-000000000001", "name": "Yoq Odam"}
    r = create(blank, values=FULL | {"admins": [gone]})
    assert r.status_code == 400 and "Yoq Odam" in r.json()["error"]
    assert "superadmin tanlang" in create(blank, values=FULL | {"admin_group": ""}).json()["error"]


def test_ou_without_rights_is_refused(blank):  # noqa: F811
    r = create(blank, values=FULL | {"managed_ous": [f"OU=Xodimlar,{B}", f"OU=Boshqa,{B}"]})
    assert r.status_code == 400 and "OU=Boshqa" in r.json()["error"] and "OU=Xodimlar" not in r.json()["error"]
    assert "-GrantOnly" in r.json()["error"]


def test_api_cannot_make_superadmin(blank):  # noqa: F811
    """Superadminlar OU si panel boshqaradigan OU ichida bo'lsa ham, ilova u yerda user yarata olmaydi."""
    setup_with(blank, [pick(blank, "Bek Admin"), pick(blank, "Buxgalteriya")], [pick(blank, "VPN")])
    c = login()[0]
    ou = f"OU=Xodimlar,{B}"
    key = c.post("/api/apps", json={"name": "Ilova", "scopes": ["users:read", "users:create", "users:password", "groups:read", "groups:write"], "ous": [ou]}).json()["key"]
    blank.headers["Authorization"] = f"Bearer {key}"
    body = {"ou": f"OU=Buxgalteriya,{ou}", "first_name": "Yashirin", "login": "yashirin1", "password": PW}
    r = blank.post("/api/v1/users", json=body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "ou_not_allowed", r.text
    ali = blank.get("/api/v1/users", params={"login": "ali"}).json()["items"][0]["id"]
    assert blank.put(f"/api/v1/users/{ali}/password", json={"password": "Yangi-Parol-777"}).status_code == 403
    group = next(g for g in blank.get("/api/v1/groups").json()["items"] if g["name"] == "VPN")
    assert blank.put(f"/api/v1/groups/{group['id']}/members/{ali}").status_code == 403
