# Tuzilishi va xavfsizlik

```
Brauzer ---------HTTPS 443---------> Panel (Docker) --Kerberos 88--> DC
Boshqa tizimlar --HTTPS + API kalit-->               --LDAP 389, Kerberos bilan shifrlangan--> DC
```

## Fayllar

| Fayl | Vazifasi |
|---|---|
| `app/config.py` | `.env` sozlamalarini o'qiydi va tekshiradi |
| `app/kerberos.py` | User parolini Kerberos orqali tekshiradi |
| `app/directory.py` | AD bilan ishlash: daraxt, qidiruv, yaratish, disable, ruxsatlar |
| `app/sessions.py` | Sessiyalar va login urinishlari cheklovi |
| `app/audit.py` | Audit log |
| `app/main.py` | Panel uchun HTTP so'rovlar, ilovalarni boshqarish |
| `app/api.py` | Dasturchilar uchun REST API, `/api/v1` |
| `app/apps.py` | API ilovalari va kalitlari (SQLite) |
| `app/core.py` | Panel va API uchun umumiy qism: login tekshirish, jurnal bilan bajarish |
| `app/errors.py` | Xato kodlari |
| `app/static/` | Web interfeys |
| `scripts/setup-ad.ps1` | AD ni bir martalik tayyorlash |

## Qanday ishlaydi

**Kirish.** Panel userni AD dan topadi va parolini Kerberos orqali tekshiradi. Parol DC ga yuborilmaydi. Olingan ticket panelning o'z keytab'i bilan ochiladi, shuning uchun soxta KDC panelni alday olmaydi. Keyin `AD-Panel-Admins` a'zoligi tekshiriladi, guruh ichidagi guruhlar ham hisobga olinadi.

**AD amallari.** Hamma o'qish va yozish `svc-adpanel` nomidan bajariladi. DC loglarida ham shu akkaunt ko'rinadi, amalni qaysi odam qilgani panelning audit logida turadi.

**User yaratish.** Parol domen siyosatiga ko'ra tekshiriladi, user disabled holatda yaratiladi, parol o'rnatiladi, keyin yoqiladi. AD parolni baribir rad etsa, user yoqilmaydi. Servis akkauntda o'chirish huquqi yo'q, shuning uchun disabled user AD da qolishi mumkin va panel buni aytadi.

**Disable va enable.** `userAccountControl` ning faqat ACCOUNTDISABLE biti o'zgaradi. Qiymat shu orada boshqa joydan o'zgargan bo'lsa, amal rad etiladi.

**API.** Har bir so'rovda kalit, IP, so'rovlar chegarasi va huquq (scope) tekshiriladi. User `objectGUID` bo'yicha topiladi va ilovaning OU laridan tashqarida bo'lsa, "topilmadi" qaytadi. Keyin panelning o'zi ishlatadigan qoidalar qo'llanadi.

## Himoya

- Shifrlash 128 bitdan past bo'lsa, panel AD bilan ishlamaydi.
- Yozish faqat `MANAGED_OUS` ichida. Buni panel ham, AD huquqlari ham cheklaydi.
- Tizim akkauntlari (`krbtgt`, Administrator), administratorlar, servis akkaunt va o'z akkauntingiz o'zgartirilmaydi.
- Har bir o'zgartirishda guruh a'zoligi qayta tekshiriladi.
- Audit logga avval "boshlandi", keyin natija yoziladi. Logga yozib bo'lmasa, amal bajarilmaydi. Parollar yozilmaydi.
- 15 daqiqada bitta login uchun 4 ta urinish. Buni AD dagi lockout chegarasidan kichik qilib qo'ying.
- API kaliti 256 bit tasodifiy, faqat SHA-256 xeshi saqlanadi. Almashtirilgan yoki o'chirilgan kalit shu zahoti ishlamay qoladi.
- API ilovasi panel administratorlariga tegmaydi: aks holda ularning parolini almashtirib, panelga kirib olishi mumkin edi. Administrator huquqi beradigan guruhlar ham yopiq.
- Sessiya 30 daqiqa harakatsizlikdan yoki 8 soatdan keyin tugaydi, panel restart bo'lsa ham.
- Konteyner root emas va fayl tizimi faqat o'qish uchun.

## Cheklovlar

- Bitta domen. Forest dagi boshqa domenlar qo'llanmaydi.
- Userni o'chirish, ko'chirish va loginini o'zgartirish yo'q. Parol va guruhlar faqat API orqali.
- Parol yozmasdan kirish (SSO) yo'q.
- Bitta konteyner: sessiyalar xotirada turadi.
