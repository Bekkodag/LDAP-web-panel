import os

if os.environ.get("ADPANEL_LIVE_TEST") == "1":
    from app import core

    VALUES = {"domain": "test.local", "dc_hosts": ["dc01.test.local"], "panel_host": "panel.test.local",
              "admin_group": "AD-Panel-Admins", "managed_ous": ["OU=Xodimlar,DC=test,DC=local"]}
    with open(os.environ["KEYTAB_FILE"], "rb") as f:
        KEYTAB = f.read()
    core.activate(VALUES, KEYTAB)
