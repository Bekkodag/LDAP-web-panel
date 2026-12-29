# AD web panel and API

[O'zbekcha](README.md)

Self-hosted middleware for Active Directory. Administrators get a web panel, developers get a REST API, and nobody needs RDP to the domain controller or LDAP code in their application.

```
Browser ------------ HTTPS ------------+
                                       +--> Panel --Kerberos-encrypted LDAP--> Active Directory
Your systems --- HTTPS + API key ------+
```

![Panel](docs/img/panel.png)

- **No LDAPS needed.** The panel uses LDAP on port 389, encrypted by Kerberos (128 bits or more). No certificate or restart on the DC.
- **Panel:** sign in with AD, browse the OU tree, search, create, disable and enable users, audit log. The interface is in Uzbek.
- **API:** users, passwords, groups and sign-in checks. Each application has its own key, scopes, OUs, allowed IPs and expiry date.
- **Limited by design:** a delegated service account instead of Domain Admin. Administrators and system accounts cannot be changed.

> Tested against a Samba AD domain. It has not been run against a real Windows Server DC yet, so start with a separate test OU.

## Install

You need a Linux server with Docker Compose that can reach the DC on ports 53, 88 and 389, has its clock in sync, and has a DNS name such as `panel.domain.local`.

1. On the DC, read `scripts/setup-ad.ps1`, then run it as a Domain Admin. It creates the admin group, the service account, its OU rights and a keytab. `-EnableApi` adds the rights to edit profiles, unlock accounts and change group members.

   ```powershell
   .\setup-ad.ps1 -PanelHost panel.domain.local -EnableApi `
     -ManagedOU "OU=Staff,DC=domain,DC=local" -ServiceOU "OU=Service,DC=domain,DC=local" -AdminUser alice
   ```

2. On the Linux server:

   ```bash
   git clone https://github.com/Bekkodag/LDAP-web-panel.git && cd LDAP-web-panel
   cp .env.example .env                  # then edit it
   cp /tmp/adpanel.keytab secrets/       # the file copied from the DC
   sudo chown 10001 secrets/adpanel.keytab && sudo chmod 400 secrets/adpanel.keytab
   docker compose up -d --build
   ```

3. Put `tls.crt` and `tls.key` in `secrets/` (owner `10001`). Without them the panel makes a self-signed certificate, which is fine only for a trial.

The keytab is as sensitive as a password. Never commit or email it.

## Use the API

In the panel choose **API**, then **Yangi ilova** (new application), and copy the key.

```bash
curl https://panel.domain.local/api/v1/users?q=ali -H "Authorization: Bearer $AD_API_KEY"
```

Interactive reference: `https://panel.domain.local/docs`. OpenAPI file: `/api/v1/openapi.json`. Examples: [Python](examples/client.py), [Node.js](examples/client.mjs). Call the API from your backend only.

## Develop

`tests/samba/setup.sh` builds a throwaway Samba domain for the tests, see [docs/TEST.md](docs/TEST.md). Report security problems as described in [SECURITY.md](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
