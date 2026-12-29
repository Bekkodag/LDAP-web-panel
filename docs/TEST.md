# Sinovlar

Panel 2026-12-29 da Samba AD test domeniga (`test.local`, Samba 4.19) qarshi sinalgan.

| Nima | Natija |
|---|---|
| API testlari (`tests/test_live.py`) | 38 ta, hammasi o'tdi |
| Docker image, `docker-compose.yml` dagi cheklovlar bilan | Ishladi |
| Brauzerda: kirish, daraxt, yaratish, disable, qidiruv, jurnal | Ishladi |
| Tarmoq yozuvi (88 va 389-port) | Parol, login va atributlar ochiq holda topilmadi |

## Hali sinalmagan

- Haqiqiy Windows Server DC
- `scripts/setup-ad.ps1`: faqat sintaksisi tekshirilgan. Test domenda huquqlar va keytab Samba vositalari bilan yaratilgan
- Bir nechta DC va bir necha ming obyektli OU

Shuning uchun birinchi ishga tushirish alohida test OU da bo'lsin.

## Testlarni takrorlash

**Ishchi domenda ishlatmang:** testlar user yaratadi. Test domenda quyidagilar kerak:

- `OU=IT,OU=Xodimlar`, `OU=Buxgalteriya,OU=Xodimlar`, `OU=Servis`, `OU=Boshqa`
- Paroli `Parol-Test-123` bo'lgan userlar. IT da: `bek` (Bek Admin), `oddiy` (Oddiy User), `nested` (Nested Admin), `domadm` (Domen Admini). Buxgalteriya da: `ali` (Ali Valiyev). Boshqa da: `chet` (Chet User)
- `AD-Panel-Admins` a'zolari: `bek` va `IT-Bolim` guruhi. `IT-Bolim` a'zosi: `nested`. `domadm` boshqa guruh orqali Domain Admins da
- `OU=Servis` da `svc-adpanel` (nomi Panel Servis), huquqlari faqat `OU=Xodimlar` da

```bash
pip install -r requirements-dev.txt
export AD_DOMAIN=test.local DC_HOSTS=dc01.test.local PANEL_HOST=panel.test.local
export MANAGED_OUS="OU=Xodimlar,DC=test,DC=local"
export KEYTAB_FILE=./adpanel.keytab AUDIT_FILE=/tmp/audit.log
ADPANEL_LIVE_TEST=1 python -m pytest
```
