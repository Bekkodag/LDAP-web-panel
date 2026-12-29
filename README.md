# AD web-panel va API

[English](README.en.md)

Active Directory va boshqa tizimlar orasidagi middleware. Administratorlar uchun web-panel, dasturchilar uchun REST API: DC ga RDP bilan kirish ham, tizimda LDAP kodi yozish ham kerak emas.

```
Brauzer ------------- HTTPS -----------+
                                       +--> Panel --Kerberos bilan shifrlangan LDAP--> Active Directory
Sizning tizimlaringiz --HTTPS + API kalit--+
```

![Panel](docs/img/panel.png)

- **Panel:** AD login bilan kirish, OU daraxti, qidiruv, user yaratish, disable va enable, jurnal
- **API:** userlar, parollar, guruhlar va login tekshirish. Har bir tizimga alohida kalit, huquq, OU, IP va muddat beriladi

> Samba AD test domenida sinalgan. Haqiqiy Windows Server DC da hali sinalmagan, shuning uchun alohida test OU bilan boshlang.

Panel DC ga 389-portda ulanadi, ulanishni Kerberos shifrlaydi (kamida 128 bit). DC ga sertifikat o'rnatish yoki uni restart qilish kerak emas.

- Dasturchilar uchun: [docs/API.md](docs/API.md)
- Tuzilishi va xavfsizlik: [docs/ARXITEKTURA.md](docs/ARXITEKTURA.md)
- Sinovlar: [docs/TEST.md](docs/TEST.md)

## Kerak bo'ladi

- Docker Compose o'rnatilgan Linux server
- Shu serverdan DC ga ochiq portlar: 53, 88 (TCP va UDP) va 389 (TCP)
- Server vaqti DC bilan mos (NTP), farq 5 daqiqadan kam
- Server DC nomini topa oladi: `getent hosts dc01.domain.local`
- Panel nomi (`panel.domain.local`) uchun DNS da A yozuv, panel serveriga qaragan

Quyida `domain.local`, `dc01`, `panel` va OU nomlari o'rniga o'zingiznikini yozing.

## 1. AD ni tayyorlash (DC da)

`scripts/setup-ad.ps1` faylini DC ga ko'chiring. Avval o'qib chiqing, keyin administrator PowerShell oynasida ishga tushiring:

```powershell
.\setup-ad.ps1 -PanelHost panel.domain.local `
  -ManagedOU "OU=Xodimlar,DC=domain,DC=local" `
  -ServiceOU "OU=Servis,DC=domain,DC=local" `
  -AdminUser bek
```

Skript to'rtta ish qiladi:

1. `AD-Panel-Admins` guruhini yaratadi va `-AdminUser` dagi userni qo'shadi.
2. `svc-adpanel` servis akkauntini yaratadi.
3. Unga faqat `-ManagedOU` ichida user yaratish, parol o'rnatish va enable/disable huquqini beradi. O'chirish huquqi berilmaydi.
4. `adpanel.keytab` faylini yaratadi. Akkaunt paroli tasodifiy, uni hech kim bilmaydi.

API orqali user ma'lumotlari va guruhlarni o'zgartirish kerak bo'lsa, buyruqqa `-EnableApi` qo'shing.

Birinchi marta ishchi OU emas, alohida test OU bilan boshlang. OU larni keyin qo'shish uchun skriptni to'liq ro'yxat bilan qayta ishga tushiring: `-ManagedOU "OU=A,...","OU=B,..."`. Har safar yangi keytab yaratiladi, eskisi ishlamay qoladi.

## 2. Panelni ishga tushirish (Linux serverda)

```bash
git clone https://github.com/Bekkodag/LDAP-web-panel.git && cd LDAP-web-panel
cp .env.example .env          # keyin .env ni tahrirlang
cp /tmp/adpanel.keytab secrets/   # DC dan ko'chirilgan fayl
sudo chown 10001 secrets/adpanel.keytab
sudo chmod 400 secrets/adpanel.keytab
docker compose up -d --build
docker compose logs -f panel
```

Keytab parol bilan teng. Uni email yoki chat orqali yubormang, DC dagi nusxasini o'chiring.

Keyin `https://panel.domain.local` ni oching.

### HTTPS sertifikati

Sertifikat berilmasa, panel o'zi self-signed sertifikat yaratadi va brauzer ogohlantiradi. Bu faqat sinov uchun. Doimiy ishda `secrets/tls.crt` va `secrets/tls.key` ni qo'ying (egasi `10001`), keyin `docker compose restart`.

## 3. Tekshirish

1. Panelga kiring va daraxt AD dagidek ekanini ko'ring.
2. Test OU da user yarating va u bilan domendagi kompyuterga kiring.
3. Shu userni disable qiling: qayta kira olmasligi kerak.
4. **Jurnal** da uchala amal ham turganini tekshiring.

## Kundalik ish

| Amal | Qayerda |
|---|---|
| User yaratish | Daraxtdan OU ni tanlang, **Yangi user** |
| Disable yoki enable | User nomini bosing, pastdagi tugma |
| User topish | Yuqoridagi qidiruv, butun domen bo'yicha |
| Kim nima qilgani | **Jurnal** (oxirgi 200 ta) |
| Boshqa tizimni ulash | **API**, **Yangi ilova** ([docs/API.md](docs/API.md)) |
| Panelga odam qo'shish | AD da `AD-Panel-Admins` guruhiga qo'shing |

Daraxtda kulrang OU larni faqat ko'rish mumkin, ular `MANAGED_OUS` ga kirmagan.

API ilovalari va audit log `data` volume da saqlanadi, uni zaxiralang. To'liq audit logni faylga olish: `docker compose cp panel:/data/audit.log .`

## Ishlamasa

Sabab deyarli doim `docker compose logs panel` da ko'rinadi.

| Belgi | Sabab va yechim |
|---|---|
| `Keytab o'qilmadi` | Fayl yo'q yoki egasi `10001` emas |
| `Server not found in Kerberos database` | `DC_HOSTS` DC ning haqiqiy FQDN i emas |
| `Clock skew` yoki "vaqti mos emas" | NTP ni sozlang |
| `Client ... not found in Kerberos database` | `PANEL_HOST` skriptdagi `-PanelHost` dan farq qiladi |
| `Preauthentication failed` yoki "keytab mos emas" | Skript qayta ishlatilgan: yangi keytab ni ko'chirib, panelni restart qiling |
| `Cannot contact any KDC` | DC ga 88-port yopiq yoki DNS ishlamayapti |
| "servis akkauntga bu OU da huquq berilmagan" | OU `.env` da bor, lekin skript uni bilmaydi |
| "guruhiga a'zo emassiz" | Userni `AD-Panel-Admins` ga qo'shing |

## Litsenziya

[Apache License 2.0](LICENSE)
