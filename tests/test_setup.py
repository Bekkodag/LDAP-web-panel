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
    ({"values": FULL | {"panel_host": "boshqa.test.local"}}, "Panel manzili keytab'ga mos emas"),
    ({"values": FULL | {"admin_group": "Yoq-Guruh"}}, "guruhi topilmadi"),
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
