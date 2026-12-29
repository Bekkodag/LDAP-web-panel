"""Jonli test: haqiqiy AD yoki Samba AD test domeniga qarshi ishlaydi.

ISHCHI DOMENDA ISHLATMANG: userlar yaratadi va o'zgartiradi. Kerakli obyektlar tests/samba/setup.sh da.
"""
import json
import os
import time

import pytest
from fastapi.testclient import TestClient

if os.environ.get("ADPANEL_LIVE_TEST") != "1":
    pytest.skip("ADPANEL_LIVE_TEST=1 bo'lmasa, jonli test ishlamaydi", allow_module_level=True)

from app import core, main  # noqa: E402

B = core.settings.base_dn
PW = "Parol-Test-123"
IT = f"OU=IT,OU=Xodimlar,{B}"
RUN = format(int(time.time()) % 10**7, "d")


@pytest.fixture(autouse=True)
def fresh_limits():
    core.limiter._hits.clear()
    core.api_rate._windows.clear()


def login(name="bek", password=PW):
    c = TestClient(main.app, base_url="https://testserver")
    r = c.post("/api/login", json={"username": name, "password": password})
    if r.status_code == 200:
        c.headers["X-CSRF-Token"] = r.json().get("csrf", "")
    return c, r


@pytest.fixture
def client():
    c, r = login()
    assert r.status_code == 200, r.text
    return c


def new(login_name, **kw):
    return {"ou": IT, "first_name": "Yangi", "last_name": login_name, "login": login_name,
            "password": "Quyosh!Bahor77", **kw}


@pytest.mark.parametrize("name", ["bek", "BEK", "TEST\\bek", "bek@test.local", "nested"])
def test_login_ok(name):
    assert login(name)[1].status_code == 200


@pytest.mark.parametrize("name,password,code", [
    ("bek", "xato", 401), ("bek", "", 401), ("yoq-user", PW, 401), ("*", PW, 401),
    ("oddiy", PW, 403), ("oddiy", "xato", 401), ("bek)(cn=*", PW, 401)])
def test_login_refused(name, password, code):
    assert login(name, password)[1].status_code == code


def test_limiter():
    names = ["bek", "BEK", "TEST\\bek", "bek@test.local", "bek"]
    codes = [login(names[_ % 5], "xato")[1].status_code for _ in range(core.settings.login_attempts + 1)]
    assert codes[-1] == 429 and set(codes[:-1]) == {401}


def test_needs_session_and_csrf(client):
    anon = TestClient(main.app, base_url="https://testserver")
    for path in ("/api/me", "/api/tree", "/api/objects?dn=x", "/api/search?q=abc", "/api/audit", "/api/object?dn=x"):
        assert anon.get(path).status_code == 401
    del client.headers["X-CSRF-Token"]
    assert client.post("/api/users/disable", json={"dn": f"CN=Oddiy User,{IT}"}).status_code == 403


def test_tree(client):
    names = {i["name"]: i for i in client.get("/api/tree").json()["items"]}
    assert names["Xodimlar"]["managed"] and not names["Boshqa"]["managed"] and "System" not in names
    assert [i["name"] for i in names["Xodimlar"]["children"]] == ["Buxgalteriya", "IT"]
    full = {i["name"]: i for i in client.get("/api/tree", params={"system": True}).json()["items"]}
    assert set(names) < set(full) and "Policies" in [i["name"] for i in full["System"]["children"]]
    items = client.get("/api/objects", params={"dn": IT}).json()["items"]
    assert "bek" in [i["login"] for i in items]
    assert client.get("/api/objects", params={"dn": "DC=boshqa,DC=local"}).status_code == 400
    assert client.get("/api/objects", params={"dn": f"OU=yoq,{B}"}).status_code == 404


def test_search_and_details(client):
    assert [i["login"] for i in client.get("/api/search", params={"q": "vali"}).json()["items"]] == ["ali"]
    assert client.get("/api/search", params={"q": "*)(cn=*"}).json()["items"] == []
    group = client.get("/api/object", params={"dn": f"CN=AD-Panel-Admins,CN=Users,{B}"}).json()
    assert {m["login"] for m in group["members"]} == {"bek", "IT-Bolim", "Yashirin-Panel"}


def test_create_disable_enable(client):
    name = f"t{RUN}"
    r = client.post("/api/users", json=new(name, last_name=f"O'g'li, {RUN}", must_change=False, mail="t@test.local"))
    assert r.status_code == 200, r.text
    user = r.json()
    assert user["disabled"] is False
    assert login(name, "Quyosh!Bahor77")[1].status_code == 403  # parol ishlaydi, faqat guruhda emas
    assert client.post("/api/users/disable", json={"dn": user["dn"]}).json()["disabled"] is True
    assert client.post("/api/users/disable", json={"dn": user["dn"]}).status_code == 409
    assert "o'chirilgan" in login(name, "Quyosh!Bahor77")[1].json()["error"]
    assert client.post("/api/users/enable", json={"dn": user["dn"]}).json()["disabled"] is False
    assert client.post("/api/users", json=new(name)).status_code == 409


def test_must_change(client):
    name = f"m{RUN}"
    assert client.post("/api/users", json=new(name)).status_code == 200
    assert "muddati" in login(name, "Quyosh!Bahor77")[1].json()["error"]


@pytest.mark.parametrize("change,code", [
    ({"password": "qisqa"}, 400), ({"password": "faqatkichikharf"}, 400), ({"login": "a b"}, 400),
    ({"login": "x" * 21}, 422), ({"login": "bek"}, 409), ({"ou": f"OU=Boshqa,{B}"}, 403),
    ({"ou": f"CN=Oddiy User,{IT}"}, 400), ({"first_name": "a\x00b"}, 422), ({"userAccountControl": 512}, 422)])
def test_create_refused(client, change, code):
    r = client.post("/api/users", json=new(f"r{RUN}") | change)
    assert r.status_code == code, r.text


@pytest.mark.parametrize("dn", [
    f"CN=krbtgt,CN=Users,{B}", f"CN=Administrator,CN=Users,{B}", f"CN=Domen Admini,{IT}",
    f"CN=Panel Servis,OU=Servis,{B}", f"CN=Chet User,OU=Boshqa,{B}", f"CN=Bek Admin,{IT}",
    f"CN=IT-Bolim,CN=Users,{B}"])
def test_protected(client, dn):
    assert client.post("/api/users/disable", json={"dn": dn}).status_code == 403


def test_audit_has_no_password(client):
    text = open(core.audit.path).read()
    assert PW not in text and "Quyosh" not in text
    last = [json.loads(line) for line in text.splitlines()]
    assert {"login", "user yaratish", "disable", "enable"} <= {r["action"] for r in last}


def test_encrypted():
    import ldap
    with core.directory.connect() as ad:
        assert ad.c.get_option(ldap.OPT_X_SASL_SSF) >= 128


def test_ous_enforced_by_ad():
    """Panel tekshiruvi chetlab o'tilsa ham, AD ning o'zi boshqa OU ga yozdirmaydi."""
    import ldap
    with core.directory.connect() as ad, pytest.raises(ldap.INSUFFICIENT_ACCESS):
        ad.c.modify_ext_s(f"CN=Chet User,OU=Boshqa,{B}", [(ldap.MOD_REPLACE, "userAccountControl", [b"514"])])


def test_failed_password_never_leaves_enabled_user(client, monkeypatch):
    """AD parolni rad etsa, user yoqilmaydi va xato aniq aytiladi."""
    from app import directory
    monkeypatch.setattr(directory, "password_problem", lambda *_: None)
    r = client.post("/api/users", json=new(f"f{RUN}", password="abc"))
    assert r.status_code == 400 and "parolni qabul qilmadi" in r.json()["error"]
    left = client.get("/api/search", params={"q": f"f{RUN}"}).json()["items"]
    assert all(i["disabled"] for i in left)
