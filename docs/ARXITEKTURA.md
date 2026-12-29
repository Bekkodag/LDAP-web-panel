# Tuzilishi va xavfsizlik

```
Brauzer ---------HTTPS 443---------> Panel (Docker) --Kerberos 88--> DC
Boshqa tizimlar --HTTPS + API kalit-->               --LDAP 389, Kerberos bilan shifrlangan--> DC
```

## Fayllar

| Fayl | Vazifasi |
|---|---|
| `app/config.py` | Sozlamalar modeli va ularni tekshirish |
| `app/vault.py` | Sozlamalar va keytab uchun shifrlangan fayl |
| `app/setup.py`, `app/check.py` | `/setup` sahifasi, saqlashdan oldin AD ni sinash |
| `app/serve.py`, `app/tls.py` | Ishga tushirish va HTTPS sertifikati |
| `app/kerberos.py` | User parolini Kerberos orqali tekshiradi |
| `app/directory.py` | AD bilan ishlash: daraxt, qidiruv, yaratish, disable, ruxsatlar |
| `app/sessions.py` | Sessiyalar va login urinishlari cheklovi |
| `app/totp.py` | Ikkinchi bosqich kodi (TOTP), sirlar shifrlangan |
| `app/audit.py` | Audit log |
| `app/main.py` | Panel uchun HTTP so'rovlar, ilovalarni boshqarish |
| `app/api.py` | Dasturchilar uchun REST API, `/api/v1` |
| `app/apps.py` | API ilovalari va kalitlari (SQLite) |
| `app/core.py` | Panel va API uchun umumiy qism: login tekshirish, jurnal bilan bajarish |
| `app/errors.py` | Xato kodlari |
| `app/static/` | Web interfeys |
| `scripts/setup-ad.ps1` | AD ni bir martalik tayyorlash |

## Qanday ishlaydi

**Sozlamalar.** `/data/settings.enc` da shifrlangan holda turadi. Argon2id (64 MB, 3 marta, 4 oqim) master-paroldan 256 bitli kalit yasaydi, AES-256-GCM shu kalit bilan shifrlaydi va faylga tegilganini ham sezadi. Argon2 ning o'zi bir tomonlama xesh, sozlamalarni esa qayta o'qish kerak, shuning uchun u kalit yasashda ishlatiladi. Ochilgan keytab faqat xotiradagi `/tmp` da turadi.

Uch holat bor: sozlanmagan (server logidagi kod kerak), qulflangan (master-parol kerak) va ishlayapti. Ishlamayotgan holatda API `503 not_ready` qaytaradi.

**Sinov rejimi.** Keytab o'rniga oddiy AD akkaunt va parol bilan ham ulanish mumkin. Keytab bo'lmagani uchun panel boshqa userning ticketini tekshira olmaydi, shu sabab unga faqat sozlamadagi akkaunt kiradi. Boshqariladigan OU lar ro'yxati bo'sh bo'ladi va har qanday o'zgartirish rad etiladi.

**Kirish.** Panel userni AD dan topadi va parolini Kerberos orqali tekshiradi. Parol DC ga yuborilmaydi. Olingan ticket panelning o'z keytab'i bilan ochiladi, shuning uchun soxta KDC panelni alday olmaydi. Keyin roli aniqlanadi: sozlamada tanlangan OU, guruh (ichma-ich va asosiy guruh ham) yoki userlar bo'yicha. Tanlanganlar `objectGUID` bilan saqlanadi, AD da ko'chirilsa yoki nomi o'zgarsa ham topiladi.

**AD amallari.** Hamma o'qish va yozish `svc-adpanel` nomidan bajariladi. DC loglarida ham shu akkaunt ko'rinadi, amalni qaysi odam qilgani panelning audit logida turadi.

**User yaratish.** Parol domen siyosatiga ko'ra tekshiriladi, user disabled holatda yaratiladi, parol o'rnatiladi, keyin yoqiladi. AD parolni baribir rad etsa, user yoqilmaydi. Servis akkauntda o'chirish huquqi yo'q, shuning uchun disabled user AD da qolishi mumkin va panel buni aytadi.

**Disable va enable.** `userAccountControl` ning faqat ACCOUNTDISABLE biti o'zgaradi. Qiymat shu orada boshqa joydan o'zgargan bo'lsa, amal rad etiladi.

**API.** Har bir so'rovda kalit, IP, so'rovlar chegarasi va huquq (scope) tekshiriladi. User `objectGUID` bo'yicha topiladi va ilovaning OU laridan tashqarida bo'lsa, "topilmadi" qaytadi. Keyin panelning o'zi ishlatadigan qoidalar qo'llanadi.

## Himoya

- Shifrlash 128 bitdan past bo'lsa, panel AD bilan ishlamaydi.
- Yozish faqat sozlamadagi OU lar ichida. Buni panel ham, AD huquqlari ham cheklaydi.
- Tizim akkauntlari (`krbtgt`, Administrator), administratorlar, servis akkaunt va o'z akkauntingiz o'zgartirilmaydi.
- Har bir o'zgartirishda superadmin guruhi a'zoligi qayta tekshiriladi, ko'rishda esa rol har daqiqada AD dan yangilanadi.
- TOTP kodi faqat parol to'g'ri bo'lgach so'raladi, bir marta o'tadi va 15 daqiqada 5 xatodan keyin yopiladi. Sirlar AES-256-GCM bilan shifrlangan, kaliti `settings.enc` ichida.
- Audit logga avval "boshlandi", keyin natija yoziladi. Logga yozib bo'lmasa, amal bajarilmaydi. Parollar yozilmaydi.
- 15 daqiqada bitta login uchun 4 ta urinish. Buni AD dagi lockout chegarasidan kichik qilib qo'ying.
- API kaliti 256 bit tasodifiy, faqat SHA-256 xeshi saqlanadi. Almashtirilgan yoki o'chirilgan kalit shu zahoti ishlamay qoladi.
- API ilovasi panel administratorlariga tegmaydi: aks holda ularning parolini almashtirib, panelga kirib olishi mumkin edi. Administrator huquqi yoki panelga kirish beradigan guruhlar ham yopiq, superadminlar OU sida ilova user yarata olmaydi.
- Sessiya 30 daqiqa harakatsizlikdan yoki 8 soatdan keyin tugaydi, panel restart bo'lsa yoki sozlamalar o'zgarsa ham.
- Master-parolni 15 daqiqada bitta IP dan 5 marta xato kiritish mumkin. Uni bilgan odam panelni to'liq boshqaradi: admin guruhini ham o'zgartira oladi.
- Konteyner root emas va fayl tizimi faqat o'qish uchun.

## Cheklovlar

- Bitta domen. Forest dagi boshqa domenlar qo'llanmaydi.
- Userni o'chirish, ko'chirish va loginini o'zgartirish yo'q. Parol va guruhlar faqat API orqali.
- Parol yozmasdan kirish (SSO) yo'q.
- Bitta konteyner: sessiyalar xotirada turadi.
