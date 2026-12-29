"""/setup jonli testlari: birinchi sozlash, qulf, o'zgartirish."""
import base64
import os

import pytest

if os.environ.get("ADPANEL_LIVE_TEST") != "1":
    pytest.skip("ADPANEL_LIVE_TEST=1 bo'lmasa, jonli test ishlamaydi", allow_module_level=True)

from fastapi.testclient import TestClient  # noqa: E402

from app import config, core, main  # noqa: E402
from app.vault import Vault  # noqa: E402
from conftest import KEYTAB, VALUES  # noqa: E402
from test_live import login  # noqa: E402

MASTER = "Master-Parol-2027"
FULL = config.DEFAULTS | VALUES
K64 = base64.b64encode(KEYTAB).decode()


@pytest.fixture
def blank(tmp_path, monkeypatch):
    """Hali sozlanmagan panel. Test tugagach, odatdagi sozlama qaytadi."""
    core.limiter._hits.clear()
    monkeypatch.setattr(core, "vault", Vault(str(tmp_path / "settings.enc")))
    core.settings = core.directory = None
    yield TestClient(main.app, base_url="https://testserver")
    core.activate(VALUES, KEYTAB)
    core.limiter._hits.clear()


def create(c, **kw):
    return c.post("/api/setup/create", json={"code": core.setup_code, "master_password": MASTER, "values": FULL,
                                             "keytab": K64} | kw)


def opened(c, password=MASTER):
    r = c.post("/api/setup/open", json={"master_password": password})
    if r.status_code == 200:
        c.headers["X-Setup-Token"] = r.json()["token"]
    return r


def test_not_ready(blank):
    assert blank.get("/api/setup/state").json()["state"] == "setup"
    assert blank.get("/api/me").status_code == 503
    r = blank.get("/api/v1/whoami")
    assert r.status_code == 503 and r.json()["error"]["code"] == "not_ready"
    assert blank.get("/healthz").json() == {"ok": True, "state": "setup"}
    assert opened(blank).status_code == 409


def test_create_lock_unlock(blank):
    assert create(blank).json() == {"state": "ready"}
    assert login()[1].status_code == 200
    assert create(blank).status_code == 409  # ikkinchi marta sozlab bo'lmaydi
    raw = open(core.vault.path).read()
    assert "test.local" not in raw and K64[:40] not in raw and MASTER not in raw

    core.settings = core.directory = None  # restart
    assert blank.get("/api/setup/state").json()["state"] == "locked"
    assert create(blank).status_code == 409
    assert opened(blank, "xato-parol-123").status_code == 403
    r = opened(blank)
    assert r.json()["was_locked"] and "keytab" not in r.json() and K64[:40] not in r.text
    assert login()[1].status_code == 200


@pytest.mark.parametrize("change,text", [
    ({"code": "xato"}, "kodi noto'g'ri"), ({"master_password": "qisqa"}, "12 belgi"), ({"keytab": "YWJj"}, "keytab fayli emas"),
    ({"values": FULL | {"dc_hosts": ["yoq.test.local"]}}, "389-portiga ulanib bo'lmadi"),
    ({"values": FULL | {"panel_host": "boshqa.test.local"}}, "keytab 'panel.test.local' uchun"),
    ({"values": FULL | {"admin_group": "Yoq-Guruh"}}, "guruhi topilmadi"),
    ({"values": FULL | {"viewer_group": "Yoq-Kuzatuvchi"}}, "guruhi topilmadi"),
    ({"values": FULL | {"managed_ous": ["OU=Yoq,DC=test,DC=local"]}}, "OU topilmadi")])
def test_create_refused(blank, change, text):
    r = create(blank, **change)
    assert r.status_code in (400, 403) and text in r.json()["error"], r.text
    assert core.state() == "setup" and not core.vault.exists()


def test_force(blank):
    bad = FULL | {"dc_hosts": ["yoq.test.local"]}
    assert create(blank, values=bad, force=True).status_code == 200
    # AD ishlamasa ham, sozlamani master-parol bilan tuzatib bo'ladi
    assert login()[1].status_code == 503
    assert opened(blank).status_code == 200
    assert blank.post("/api/setup/save", json={"values": FULL}).status_code == 200
    assert login()[1].status_code == 200


def test_save(blank):
    create(blank)
    panel, _ = login()
    assert blank.post("/api/setup/save", json={"values": FULL}).status_code == 401
    opened(blank)
    bad = blank.post("/api/setup/save", json={"values": FULL | {"admin_group": "Yoq"}})
    assert bad.status_code == 400 and core.settings.admin_group == "AD-Panel-Admins"
    r = blank.post("/api/setup/save", json={"values": FULL | {"login_attempts": 7}, "new_master_password": "Yangi-Master-2028"})
    assert r.status_code == 200, r.text
    assert core.limiter.per_user == 7 and panel.get("/api/me").status_code == 401
    assert blank.post("/api/setup/save", json={"values": FULL}).status_code == 401  # token bir martalik
    assert opened(blank).status_code == 403
    assert opened(blank, "Yangi-Master-2028").json()["values"]["login_attempts"] == 7


def test_guessing_is_limited(blank):
    create(blank)
    codes = [opened(blank, f"xato-parol-{i}").status_code for i in range(6)]
    assert codes == [403] * 5 + [429]
    assert opened(blank).status_code == 429


def test_auto_unlock(blank, tmp_path, monkeypatch):
    create(blank)
    path = tmp_path / "master-password"
    monkeypatch.setattr(core, "MASTER_FILE", str(path))
    for text, state in ((None, "locked"), ("xato\n", "locked"), (MASTER + "\n", "ready")):
        core.settings = core.directory = None
        if text:
            path.write_text(text)
        core.start()
        assert core.state() == state


def test_secrets_not_in_audit(blank):
    create(blank)
    opened(blank)
    text = open(core.audit.path).read()
    assert "birinchi sozlash" in text and MASTER not in text and core.setup_code not in text


# --- Sinov rejimi: keytab'siz, oddiy AD akkaunt bilan ---

PW = "Parol-Test-123"
READ_ONLY = FULL | {"auth": "password", "service_user": "oddiy", "panel_host": "", "admin_group": ""}


def create_read_only(c, **kw):
    return create(c, **({"values": READ_ONLY, "keytab": None, "service_password": PW} | kw))


def test_read_only_mode(blank):
    assert create_read_only(blank).json() == {"state": "ready"}
    assert PW not in open(core.vault.path).read() and PW not in open(core.audit.path).read()
    c, r = login("oddiy")
    assert r.status_code == 200 and r.json()["read_only"] and r.json()["managed_ous"] == []
    tree = {i["name"]: i for i in c.get("/api/tree").json()["items"]}
    assert [i["name"] for i in tree["Xodimlar"]["children"]] == ["Buxgalteriya", "IT"] and not tree["Xodimlar"]["managed"]
    ali = c.get("/api/search", params={"q": "vali"}).json()["items"][0]["dn"]
    assert "Sinov rejimi" in c.get("/api/object", params={"dn": ali}).json()["blocked_reason"]
    assert login("bek")[1].status_code == 403  # admin guruhida bo'lsa ham
    assert login("oddiy", "xato-parol")[1].status_code == 401


def test_read_only_mode_never_writes(blank):
    """Domain Admin akkaunti bilan ulansa ham panel hech narsani o'zgartirmaydi."""
    assert create_read_only(blank, values=READ_ONLY | {"service_user": "TEST\\domadm"}).status_code == 200
    c, r = login("domadm")
    assert r.status_code == 200, r.text
    dn = c.get("/api/search", params={"q": "vali"}).json()["items"][0]["dn"]
    ou = "OU=IT,OU=Xodimlar,DC=test,DC=local"
    assert c.post("/api/users/disable", json={"dn": dn}).status_code == 403
    assert c.post("/api/users", json={"ou": ou, "first_name": "X", "login": "rejim-test", "password": PW}).status_code == 403
    assert c.post("/api/apps", json={"name": "Ilova", "scopes": ["users:read"], "ous": [ou]}).status_code == 403
    assert not c.get("/api/object", params={"dn": dn}).json()["disabled"]


def test_read_only_restart_and_switch(blank):
    create_read_only(blank)
    core.settings = core.directory = None
    r = opened(blank)
    assert r.json()["was_locked"] and PW not in r.text and login("oddiy")[1].status_code == 200
    opened(blank)
    assert blank.post("/api/setup/save", json={"values": READ_ONLY | {"idle_minutes": 10}}).status_code == 200  # parol qoladi
    assert login("oddiy")[1].status_code == 200
    opened(blank)
    assert "Keytab" in blank.post("/api/setup/save", json={"values": FULL}).json()["error"]
    assert blank.post("/api/setup/save", json={"values": FULL, "keytab": K64}).status_code == 200
    assert core.vault.load(MASTER)["password"] == "" and login()[1].status_code == 200


def test_read_only_ticket_is_renewed(blank):
    from app import kerberos
    create_read_only(blank)
    assert login("oddiy")[1].status_code == 200
    before = os.environ["KRB5CCNAME"]
    assert login("oddiy")[1].status_code == 200 and os.environ["KRB5CCNAME"] == before
    kerberos._ticket["until"] = 0.0
    assert login("oddiy")[1].status_code == 200 and os.environ["KRB5CCNAME"] != before


def test_read_only_stale_password_is_tried_once(blank, monkeypatch):
    """Parol AD da almashsa, panel eskisi bilan qayta-qayta urinib akkauntni bloklamasin."""
    from app import kerberos
    tries, real = [], kerberos._acquire
    monkeypatch.setattr(kerberos, "_acquire", lambda *a: (tries.append(1), real(*a))[1])
    assert create_read_only(blank, service_password="eski-parol", force=True).status_code == 200
    for _ in range(3):
        r = login("oddiy")[1]
        assert r.status_code == 503 and "yangi parolni kiriting" in r.json()["error"]
    assert len(tries) == 1
    opened(blank)
    assert blank.post("/api/setup/save", json={"values": READ_ONLY, "service_password": PW}).status_code == 200
    assert login("oddiy")[1].status_code == 200


@pytest.mark.parametrize("change,text", [
    ({"service_password": "xato-parol"}, "login yoki parol noto'g'ri"), ({"service_password": None}, "parolini kiriting"),
    ({"values": READ_ONLY | {"service_user": "yoqbunday"}}, "login topilmadi"),
    ({"values": READ_ONLY | {"service_user": ""}}, "login kiriting"),
    ({"values": READ_ONLY | {"dc_hosts": ["yoq.test.local"]}}, "88-portni tekshiring")])
def test_read_only_refused(blank, change, text):
    r = create_read_only(blank, **change)
    assert r.status_code == 400 and text in r.json()["error"], r.text
    assert core.state() == "setup"


def test_old_vault_gets_totp_key(blank):
    """v1.3 gacha saqlangan faylda TOTP kaliti yo'q: ochilganda qo'shiladi va keyin o'zgarmaydi."""
    core.vault.save(MASTER, {"values": VALUES, "keytab": K64})
    assert opened(blank).status_code == 200
    key = core.totp.key
    opened(blank)
    assert blank.post("/api/setup/save", json={"values": FULL}).status_code == 200
    core.settings = core.directory = None
    core.totp.key = b""
    assert opened(blank).status_code == 200 and core.totp.key == key
