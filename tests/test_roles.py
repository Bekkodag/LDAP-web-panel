"""Rollar va TOTP jonli testlari."""
import base64
import dataclasses
import os
import time

import pytest

if os.environ.get("ADPANEL_LIVE_TEST") != "1":
    pytest.skip("ADPANEL_LIVE_TEST=1 bo'lmasa, jonli test ishlamaydi", allow_module_level=True)

from app import core, main, totp  # noqa: E402
from test_live import IT, PW, login, new  # noqa: E402

ALI = "CN=Ali Valiyev,OU=Buxgalteriya,OU=Xodimlar,DC=test,DC=local"


@pytest.fixture(autouse=True)
def clean():
    settings = core.settings
    core.limiter._hits.clear()
    core.totp.clear()
    yield
    core.settings = settings
    core.totp.clear()
    core.limiter._hits.clear()


@pytest.fixture
def clock(monkeypatch):
    """Vaqtni oldinga suradi: har bir kod faqat bir marta o'tadi."""
    shift = [0]
    real = time.time
    monkeypatch.setattr(totp.time, "time", lambda: real() + shift[0])
    return shift


def code(secret, clock=None):
    if clock is not None:
        clock[0] += 60
    return totp.code_at(secret, int(totp.time.time()) // 30)


def enroll(c):
    secret = base64.b32decode(c.post("/api/totp/start").json()["secret"])
    r = c.post("/api/totp/enable", json={"code": code(secret)})
    assert r.status_code == 200, r.text
    return secret


def with_code(name, value):
    c, _ = login("yoq-user", "x")
    return c.post("/api/login", json={"username": name, "password": PW, "code": value})


def test_rfc6238_vectors():
    for at, expected in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
        assert totp.code_at(b"12345678901234567890", at // 30) == expected


def test_viewer_only_reads():
    c, r = login("kuzat")
    assert r.status_code == 200 and r.json()["role"] == "viewer"
    for path in ("/api/tree", f"/api/objects?dn={IT}", "/api/search?q=vali", f"/api/object?dn={ALI}", "/api/audit"):
        assert c.get(path).status_code == 200, path
    for path in ("/api/apps", "/api/panel-users"):
        assert c.get(path).status_code == 403, path
    app = {"name": "Ilova", "scopes": ["users:read"], "ous": [IT]}
    for path, body in (("users", new("kuzatmasin")), ("users/disable", {"dn": ALI}), ("users/enable", {"dn": ALI}), ("apps", app),
                       ("apps/x/rotate", {}), ("apps/x/revoke", {}), ("panel-users/totp-reset", {"dn": ALI})):
        assert c.post(f"/api/{path}", json=body).status_code == 403, path
    assert login("oddiy")[1].status_code == 403


def test_every_panel_write_needs_superadmin():
    """Yangi POST qo'shilsa va rol tekshiruvi unutilsa, shu test yiqiladi."""
    free = {"/api/login", "/api/logout", "/api/totp/start", "/api/totp/enable", "/api/totp/disable",
            "/api/setup/create", "/api/setup/open", "/api/setup/save"}

    def calls(dependant):
        return {dependant.call}.union(*(calls(d) for d in dependant.dependencies))
    routes = [r for r in main.app.routes if getattr(r, "methods", None) and "POST" in r.methods]
    checked = [r.path for r in routes if not r.path.startswith("/api/v1/") and r.path not in free]
    assert len(checked) >= 7
    for r in routes:
        if r.path in checked:
            assert main.superadmin in calls(r.dependant), r.path


def test_role_follows_ad(monkeypatch):
    c, _ = login()
    monkeypatch.setattr(main, "ROLE_CHECK_SECONDS", -1)
    monkeypatch.setattr("app.directory.Connection.role", lambda self, dn: "viewer")
    assert c.get("/api/me").json()["role"] == "viewer" and c.get("/api/apps").status_code == 403
    monkeypatch.setattr("app.directory.Connection.role", lambda self, dn: None)
    assert c.get("/api/me").status_code == 401 and c.get("/api/me").status_code == 401


def test_panel_users():
    items = {u["login"]: u for u in login()[0].get("/api/panel-users").json()["items"]}
    assert items["bek"]["role"] == items["nested"]["role"] == "superadmin" and items["kuzat"]["role"] == "viewer"
    assert "oddiy" not in items and "guid" not in items["bek"]


def test_totp_life(clock):
    c, r = login()
    assert not r.json()["totp_enabled"]
    assert c.post("/api/totp/enable", json={"code": "000000"}).status_code == 409  # start siz
    c.post("/api/totp/start")
    assert c.post("/api/totp/enable", json={"code": "abcdef"}).status_code == 400
    secret = enroll(c)
    assert secret not in open(core.totp.path, "rb").read()
    assert c.post("/api/totp/start").status_code == 409

    _, r = login()
    assert r.json() == {"code_required": True} and "set-cookie" not in r.headers
    assert with_code("bek", "000000").status_code == 401
    used = code(secret, clock)
    assert with_code("bek", used).status_code == 200
    assert with_code("bek", used).status_code == 401  # kod ikkinchi marta o'tmaydi
    assert c.post("/api/totp/disable", json={"code": "000000"}).status_code == 400
    assert c.post("/api/totp/disable", json={"code": code(secret, clock)}).status_code == 200
    assert "csrf" in login()[1].json()


def test_totp_guessing_is_limited(clock):
    secret = enroll(login()[0])
    assert [with_code("bek", f"00000{i}").status_code for i in range(6)] == [401] * 5 + [429]
    assert with_code("bek", code(secret, clock)).status_code == 429


def test_password_is_checked_before_code():
    enroll(login()[0])
    assert login(password="xato-parol")[1].status_code == 401


@pytest.mark.parametrize("rule,name,forced", [("admins", "bek", True), ("admins", "kuzat", False), ("all", "kuzat", True)])
def test_required(rule, name, forced):
    core.settings = dataclasses.replace(core.settings, totp=rule)
    c, r = login(name)
    assert r.json()["needs_totp"] is forced
    assert c.get("/api/tree").status_code == (403 if forced else 200)
    if forced:
        if name == "bek":
            assert c.post("/api/users/disable", json={"dn": ALI}).status_code == 403
        secret = enroll(c)
        assert c.get("/api/tree").status_code == 200
        assert c.post("/api/totp/disable", json={"code": code(secret)}).status_code == 403


def test_reset_by_superadmin():
    viewer, r = login("kuzat")
    enroll(viewer)
    admin, _ = login()
    dn = next(u["dn"] for u in admin.get("/api/panel-users").json()["items"] if u["login"] == "kuzat" and u["totp"])
    assert admin.post("/api/panel-users/totp-reset", json={"dn": dn}).status_code == 200
    assert viewer.get("/api/me").status_code == 401 and "csrf" in login("kuzat")[1].json()


def test_wrong_key_refuses(clock):
    secret = enroll(login()[0])
    core.totp.key = b"0" * 32
    assert with_code("bek", code(secret, clock)).status_code == 401
    assert core.totp.remove_login("BEK") == 1
