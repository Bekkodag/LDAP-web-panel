# Sinovlar

Panel 2026-12-29 da Samba AD test domeniga (`test.local`, Samba 4.19) qarshi sinalgan. GitHub Actions ham har bir o'zgarishda shu testlarni ishga tushiradi.

| Nima | Natija |
|---|---|
| Panel va API testlari (`tests/`) | 117 ta, hammasi o'tdi |
| Docker image, `docker-compose.yml` dagi cheklovlar bilan | Ishladi |
| Brauzerda: kirish, daraxt, yaratish, disable, qidiruv, jurnal | Ishladi |
| Tarmoq yozuvi (88 va 389-port) | Parol, login va atributlar ochiq holda topilmadi |

## Hali sinalmagan

- `scripts/setup-ad.ps1` ning kuzatuvchilar guruhi va `-GrantOnly` qismlari: faqat o'qib tekshirilgan
- Windows Server DC da: avtomatik testlar. Panel bitta haqiqiy domenda qo'lda sozlangan, keytab va kirish ishlagan
- Bir nechta DC va bir necha ming obyektli OU

Shuning uchun birinchi ishga tushirish alohida test OU da bo'lsin.

## Testlarni takrorlash

**Ishchi domenda ishlatmang:** testlar user yaratadi va AD da lockout hosil qiladi. Skript alohida Ubuntu 24.04 mashinasida bir martalik Samba domenini quradi:

```bash
sudo apt install samba samba-ad-dc samba-ad-provision winbind ldb-tools python3-samba \
  gcc libldap-dev libsasl2-dev libkrb5-dev libsasl2-modules-gssapi-mit
sudo systemctl stop smbd nmbd winbind samba-ad-dc
sudo bash tests/samba/setup.sh /tmp/addc
pip install -r requirements-dev.txt
source /tmp/addc/env.sh
python -m pytest
```
