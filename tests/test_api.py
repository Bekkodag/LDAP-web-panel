"""/api/v1 jonli testlari (test_live.py bilan bir xil test domeni)."""
import os
import time

import pytest

if os.environ.get("ADPANEL_LIVE_TEST") != "1":
    pytest.skip("ADPANEL_LIVE_TEST=1 bo'lmasa, jonli test ishlamaydi", allow_module_level=True)

from fastapi.testclient import TestClient  # noqa: E402

from app import core, main  # noqa: E402
from app.apps import SCOPES  # noqa: E402
from test_live import B, IT, PW, fresh_limits, login  # noqa: E402, F401

ALL = list(SCOPES)
STAFF = f"OU=Xodimlar,{B}"
RUN = format(time.time_ns() % 10**8, "d")
GOOD = "Quyosh!Bahor77"


@pytest.fixture(scope="module")
def panel():
    core.limiter._hits.clear()
    c, r = login()
    assert r.status_code == 200, r.text
    return c


def make(panel, scopes=ALL, ous=(STAFF,), **kw):
    r = panel.post("/api/apps", json={"name": f"t{time.time_ns()}", "scopes": list(scopes), "ous": list(ous), **kw})
    assert r.status_code == 200, r.text
    return r.json()["app"], bearer(r.json()["key"])


def bearer(key):
    return TestClient(main.app, base_url="https://testserver", headers={"Authorization": f"Bearer {key}"})


@pytest.fixture(scope="module")
def full(panel):
    return make(panel)[1]


def find(c, name):
    items = c.get("/api/v1/users", params={"login": name}).json()["items"]
    return items[0]["id"] if items else None


def group(c, name):
    return next(g["id"] for g in c.get("/api/v1/groups", params={"q": name}).json()["items"] if g["name"] == name)


def code(r):
    return r.status_code, r.json()["error"]["code"]


def test_key_lifecycle(panel):
    app, c = make(panel)
    assert c.get("/api/v1/whoami").json()["name"] == app["name"]
    key = panel.post(f"/api/apps/{app['id']}/rotate", json={}).json()["key"]
    assert code(c.get("/api/v1/whoami")) == (401, "unauthorized")
    assert bearer(key).get("/api/v1/whoami").status_code == 200
    assert panel.post(f"/api/apps/{app['id']}/revoke", json={}).status_code == 200
    assert code(bearer(key).get("/api/v1/whoami")) == (401, "unauthorized")
    assert panel.post(f"/api/apps/{app['id']}/rotate", json={}).status_code == 404
    raw = open(core.settings.apps_file, "rb").read()
    assert key.split("_", 2)[2].encode() not in raw


def test_bad_keys():
    for key in ("", "x", "adp_000000000000_" + "a" * 43):
        assert bearer(key or "x").get("/api/v1/users").status_code == 401
    assert TestClient(main.app).get("/api/v1/users").status_code == 401


def test_expired_and_ip(panel):
    app, c = make(panel, expires_days=1)
    import sqlite3
    with sqlite3.connect(core.settings.apps_file) as db:
        db.execute("UPDATE apps SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (app["id"],))
    assert c.get("/api/v1/whoami").status_code == 401
    assert code(make(panel, networks=["10.9.0.0/16"])[1].get("/api/v1/whoami")) == (403, "ip_not_allowed")


def test_app_management_needs_admin(panel):
    anon = TestClient(main.app, base_url="https://testserver")
    assert anon.get("/api/apps").status_code == 401
    body = {"name": "x1", "scopes": ["users:read"], "ous": [STAFF]}
    assert anon.post("/api/apps", json=body).status_code == 401
    assert panel.post("/api/apps", json=body | {"ous": [f"OU=Boshqa,{B}"]}).status_code == 403
    assert panel.post("/api/apps", json=body | {"scopes": ["all"]}).status_code == 400
    assert panel.post("/api/apps", json=body | {"networks": ["abc"]}).status_code == 400


def test_every_route_checks_scope(panel, full):
    """Huquqi yo'q ilova hech bir amalni bajara olmaydi (whoami va password-policy dan tashqari)."""
    uid, gid = find(full, "ali"), group(full, "VPN")
    bodies = {("post", "/api/v1/users"): {"login": "zz", "first_name": "Z", "password": GOOD},
              ("patch", "/api/v1/users/{user_id}"): {"title": "x"}, ("put", "/api/v1/users/{user_id}/password"): {"password": GOOD},
              ("post", "/api/v1/auth/verify"): {"login": "ali", "password": PW}}
    seen = 0
    for path, methods in main.app.openapi()["paths"].items():
        assert path.startswith("/api/v1/")
        if path.endswith(("/whoami", "/password-policy")):
            continue
        for method in methods:
            need = {"/api/v1/auth/verify": "auth:verify"}.get(path)
            other = "users:status" if need or "status" not in path else "users:read"
            if path.endswith(("/disable", "/enable")):
                other = "users:read"
            c = make(panel, [other])[1]
            r = c.request(method, path.format(user_id=uid, group_id=gid), json=bodies.get((method, path)))
            assert code(r) == (403, "insufficient_scope"), (method, path, r.text)
            seen += 1
    assert seen == 16


def test_ou_isolation(panel, full):
    c = make(panel, ous=[f"OU=Buxgalteriya,{STAFF}"])[1]
    assert [u["login"] for u in c.get("/api/v1/users").json()["items"]] == ["ali"]
    assert [o["name"] for o in c.get("/api/v1/ous").json()] == ["Buxgalteriya"]
    oddiy = find(full, "oddiy")
    for r in (c.get(f"/api/v1/users/{oddiy}"), c.post(f"/api/v1/users/{oddiy}/disable"),
              c.patch(f"/api/v1/users/{oddiy}", json={"title": "x"}),
              c.put(f"/api/v1/users/{oddiy}/password", json={"password": GOOD}),
              c.get(f"/api/v1/users/{oddiy}/groups"), c.get(f"/api/v1/groups/{group(full, 'VPN')}")):
        assert code(r) == (404, "not_found")
    assert code(c.get("/api/v1/users", params={"ou": IT})) == (403, "ou_not_allowed")
    new = {"login": f"q{RUN}", "first_name": "Q", "password": GOOD, "ou": IT}
    assert code(c.post("/api/v1/users", json=new)) == (403, "ou_not_allowed")
    assert c.post("/api/v1/auth/verify", json={"login": "oddiy", "password": PW}).json()["valid"] is False
    assert find(full, "chet") is None


def test_user_life(full):
    name = f"a{RUN}"
    r = full.post("/api/v1/users", json={"login": name, "first_name": "Ali", "last_name": f"Yo'ldoshev {RUN}",
                                          "password": GOOD, "must_change_password": False, "ou": IT, "phone": "+998 71 000"})
    assert r.status_code == 201, r.text
    u = r.json()
    path = f"/api/v1/users/{u['id']}"
    assert u["enabled"] and u["phone"] == "+998 71 000" and not u["must_change_password"]
    assert code(full.post("/api/v1/users", json={"login": name, "first_name": "B", "password": GOOD})) == (409, "login_taken")

    u = full.patch(path, json={"title": "Muhandis", "phone": None, "mail": "a@test.local"}).json()
    assert (u["title"], u["phone"], u["mail"], u["first_name"]) == ("Muhandis", None, "a@test.local", "Ali")
    assert full.patch(path, json={}).status_code == 200
    assert full.get("/api/v1/users", params={"mail": "a@test.local", "q": RUN}).json()["items"][0]["login"] == name

    def verify(password):
        return full.post("/api/v1/auth/verify", json={"login": name, "password": password}).json()
    assert verify(GOOD)["user"]["id"] == u["id"]
    assert verify("xato") == {"valid": False, "reason": "invalid_credentials", "user": None}

    for _ in range(2):
        assert full.post(f"{path}/disable").json()["enabled"] is False
    assert verify(GOOD)["reason"] == "account_disabled_or_locked"
    assert name in [i["login"] for i in full.get("/api/v1/users", params={"enabled": False, "limit": 200}).json()["items"]]
    for _ in range(2):
        assert full.post(f"{path}/enable").json()["enabled"] is True

    assert code(full.put(f"{path}/password", json={"password": "qisqa"})) == (400, "password_policy")
    assert full.put(f"{path}/password", json={"password": "Yangi-Kuz!2027", "must_change_password": False}).status_code == 204
    assert verify("Yangi-Kuz!2027")["valid"]
    assert full.put(f"{path}/password", json={"password": "Yana-Kuz!2028"}).status_code == 204
    assert verify("Yana-Kuz!2028")["reason"] == "password_expired"
    assert full.get(path).json()["must_change_password"] is True


def test_unlock(full):
    """Panel cheklovini chetlab, AD da haqiqiy lockout hosil qilinadi."""
    from app import kerberos
    name = f"l{RUN}"
    uid = full.post("/api/v1/users", json={"login": name, "first_name": name, "password": GOOD,
                                           "must_change_password": False, "ou": IT}).json()["id"]
    for _ in range(7):
        try:
            kerberos.check_password(core.settings, name, "xato")
        except main.PanelError:
            pass
    assert full.get(f"/api/v1/users/{uid}").json()["locked"] is True
    assert full.post(f"/api/v1/users/{uid}/unlock").json()["locked"] is False
    assert full.post("/api/v1/auth/verify", json={"login": name, "password": GOOD}).json()["valid"]


@pytest.mark.parametrize("name", ["bek", "nested", "domadm"])
def test_admins_are_protected(full, name):
    path = f"/api/v1/users/{find(full, name)}"
    for r in (full.post(f"{path}/disable"), full.put(f"{path}/password", json={"password": GOOD}),
              full.patch(path, json={"title": "x"}), full.post(f"{path}/unlock")):
        assert code(r) == (403, "protected_object")


def test_groups(full):
    uid, vpn = find(full, "ali"), group(full, "VPN")
    member = f"/api/v1/groups/{vpn}/members/{uid}"
    for _ in range(2):
        assert full.put(member).status_code == 204
    assert [u["login"] for u in full.get(f"/api/v1/groups/{vpn}/members").json()["items"]] == ["ali"]
    names = lambda nested: {g["name"] for g in full.get(f"/api/v1/users/{uid}/groups", params={"nested": nested}).json()}  # noqa: E731
    assert names(False) == {"VPN"} and names(True) == {"VPN", "Masofaviy"}
    for _ in range(2):
        assert full.delete(member).status_code == 204
    assert full.get(f"/api/v1/groups/{vpn}/members").json()["items"] == []


@pytest.mark.parametrize("name", ["Yashirin-Admin", "Yashirin-Panel"])
def test_admin_groups_are_protected(full, name):
    r = full.put(f"/api/v1/groups/{group(full, name)}/members/{find(full, 'ali')}")
    assert code(r) == (403, "protected_object")


def test_paging(full):
    seen, cursor = [], None
    while True:
        page = full.get("/api/v1/users", params={"limit": 3} | ({"cursor": cursor} if cursor else {})).json()
        assert len(page["items"]) <= 3
        seen += [u["id"] for u in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    whole = [u["id"] for u in full.get("/api/v1/users", params={"limit": 200}).json()["items"]]
    assert seen == whole and len(set(seen)) == len(seen) > 5


def test_changed_since(full):
    assert full.get("/api/v1/users", params={"changed_since": "2100-01-01T00:00:00Z"}).json()["items"] == []
    assert full.get("/api/v1/users", params={"changed_since": "2020-01-01T00:00:00+05:00"}).json()["items"]


def test_errors_never_echo_input(full):
    r = full.post("/api/v1/users", json={"login": "x", "password": "Maxfiy-Parol-1", "extra": 1})
    assert code(r) == (400, "invalid_request") and "Maxfiy" not in r.text
    assert r.json()["error"]["fields"] == ["extra", "first_name"]
    assert code(full.get("/api/v1/yoq")) == (404, "not_found")
    assert full.get("/api/v1/users", params={"q": "*)(cn=*"}).json()["items"] == []


def test_rate_limit(panel, monkeypatch):
    c = make(panel)[1]
    monkeypatch.setattr(core.api_rate, "per_minute", 3)
    codes = [c.get("/api/v1/whoami") for _ in range(5)]
    assert codes[-1].status_code == 429 and codes[-1].headers["retry-after"] == "60"


def test_verify_attempts_are_limited(full):
    body = {"login": "oddiy", "password": "xato"}
    results = [full.post("/api/v1/auth/verify", json=body) for _ in range(core.settings.login_attempts + 1)]
    assert code(results[-1]) == (429, "too_many_attempts")


def test_no_secrets_in_audit(full):
    text = open(core.settings.audit_file).read()
    assert "app:" in text and "Kuz!" not in text and "adp_" not in text and GOOD not in text
