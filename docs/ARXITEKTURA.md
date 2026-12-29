# Tuzilishi va xavfsizlik

```
Brauzer --HTTPS 443--> Panel (Docker) --Kerberos 88--> DC
                                      --LDAP 389, Kerberos bilan shifrlangan--> DC
```

## Fayllar

| Fayl | Vazifasi |
|---|---|
| `app/config.py` | `.env` sozlamalarini o'qiydi va tekshiradi |
| `app/kerberos.py` | User parolini Kerberos orqali tekshiradi |
| `app/directory.py` | AD bilan ishlash: daraxt, qidiruv, yaratish, disable, ruxsatlar |
| `app/sessions.py` | Sessiyalar va login urinishlari cheklovi |
| `app/audit.py` | Audit log |
| `app/main.py` | HTTP API |
| `app/static/` | Web interfeys |
| `scripts/setup-ad.ps1` | AD ni bir martalik tayyorlash |

## Qanday ishlaydi

**Kirish.** Panel userni AD dan topadi va parolini Kerberos orqali tekshiradi. Parol DC ga yuborilmaydi. Olingan ticket panelning o'z keytab'i bilan ochiladi, shuning uchun soxta KDC panelni alday olmaydi. Keyin `AD-Panel-Admins` a'zoligi tekshiriladi, guruh ichidagi guruhlar ham hisobga olinadi.

**AD amallari.** Hamma o'qish va yozish `svc-adpanel` nomidan bajariladi. DC loglarida ham shu akkaunt ko'rinadi, amalni qaysi odam qilgani panelning audit logida turadi.

**User yaratish.** Parol domen siyosatiga ko'ra tekshiriladi, user disabled holatda yaratiladi, parol o'rnatiladi, keyin yoqiladi. AD parolni baribir rad etsa, user yoqilmaydi. Servis akkauntda o'chirish huquqi yo'q, shuning uchun disabled user AD da qolishi mumkin va panel buni aytadi.

**Disable va enable.** `userAccountControl` ning faqat ACCOUNTDISABLE biti o'zgaradi. Qiymat shu orada boshqa joydan o'zgargan bo'lsa, amal rad etiladi.

## Himoya

- Shifrlash 128 bitdan past bo'lsa, panel AD bilan ishlamaydi.
- Yozish faqat `MANAGED_OUS` ichida. Buni panel ham, AD huquqlari ham cheklaydi.
- Tizim akkauntlari (`krbtgt`, Administrator), administratorlar, servis akkaunt va o'z akkauntingiz o'zgartirilmaydi.
- Har bir o'zgartirishda guruh a'zoligi qayta tekshiriladi.
- Audit logga avval "boshlandi", keyin natija yoziladi. Logga yozib bo'lmasa, amal bajarilmaydi. Parollar yozilmaydi.
- 15 daqiqada bitta login uchun 4 ta urinish. Buni AD dagi lockout chegarasidan kichik qilib qo'ying.
- Sessiya 30 daqiqa harakatsizlikdan yoki 8 soatdan keyin tugaydi, panel restart bo'lsa ham.
- Konteyner root emas va fayl tizimi faqat o'qish uchun.

## Cheklovlar

- Bitta domen. Forest dagi boshqa domenlar qo'llanmaydi.
- Parolni reset qilish, userni o'chirish yoki ko'chirish va guruhga qo'shish yo'q.
- Parol yozmasdan kirish (SSO) yo'q.
- Bitta konteyner: sessiyalar xotirada turadi.
