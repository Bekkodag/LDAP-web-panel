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

> Avtomatik testlar Samba AD domenida ishlaydi. Windows Server DC da hozircha kam sinalgan, shuning uchun alohida test OU bilan boshlang.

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

## Tez sinash: faqat ko'rish

AD ni tayyorlamasdan panelni ko'rib chiqish mumkin. 2-bo'limdagidek ishga tushiring va sozlash sahifasida **AD login va parol** usulini tanlang: domen, DC nomi, istalgan domen akkaunti va uning paroli yetadi.

- Panel AD daraxtini, user va guruhlarni ko'rsatadi, qidiradi. AD da hech narsani o'zgartirmaydi, akkaunt Domain Admin bo'lsa ham
- Panelga faqat shu akkaunt kiradi, API ishlamaydi
- Parol master-parol bilan shifrlangan holda saqlanadi. Administrator emas, oddiy user akkauntini ishlating

To'liq rejimga o'tish: 1-bo'limni bajaring, keyin **Sozlamalar** da **Servis akkaunt va keytab** ni tanlang.

## 1. AD ni tayyorlash (DC da)

`scripts/setup-ad.ps1` faylini DC ga ko'chiring. Avval o'qib chiqing, keyin administrator PowerShell oynasida ishga tushiring:

```powershell
.\setup-ad.ps1 -PanelHost panel.domain.local `
  -ManagedOU "OU=Xodimlar,DC=domain,DC=local" `
  -ServiceOU "OU=Servis,DC=domain,DC=local" `
  -AdminUser bek
```

Skript to'rtta ish qiladi:

1. `AD-Panel-Admins` (superadminlar) va `AD-Panel-Viewers` (kuzatuvchilar) guruhlarini yaratadi, `-AdminUser` va `-ViewerUser` dagi userlarni qo'shadi.
2. `svc-adpanel` servis akkauntini yaratadi.
3. Unga faqat `-ManagedOU` ichida user yaratish, parol o'rnatish va enable/disable huquqini beradi. O'chirish huquqi berilmaydi.
4. `adpanel.keytab` faylini yaratadi. Akkaunt paroli tasodifiy, uni hech kim bilmaydi.

API orqali user ma'lumotlari va guruhlarni o'zgartirish kerak bo'lsa, buyruqqa `-EnableApi` qo'shing.

Birinchi marta ishchi OU emas, alohida test OU bilan boshlang.

**OU ni keyin qo'shish.** Skriptni `-GrantOnly` bilan ishga tushiring, u faqat huquq beradi, keytab o'zgarmaydi. Keyin OU ni panelning **Sozlamalar** sahifasida belgilang:

```powershell
.\setup-ad.ps1 -GrantOnly -EnableApi -ManagedOU "OU=Buxgalteriya,DC=domain,DC=local"
```

`-GrantOnly` siz qayta ishga tushirilsa, yangi keytab yaratiladi va eskisi ishlamay qoladi.

## 2. Panelni ishga tushirish (Linux serverda)

```bash
git clone https://github.com/Bekkodag/LDAP-web-panel.git && cd LDAP-web-panel
docker compose up -d --build
docker compose logs panel       # sozlash kodi shu yerda
```

`.env` fayli yo'q, hamma narsa brauzerda kiritiladi. `https://panel.domain.local` ni oching, sozlash sahifasi o'zi chiqadi:

1. Logdagi **sozlash kodini** yozing. U panelni sizdan oldin birov sozlab qo'yishidan saqlaydi.
2. Domen, DC nomi va panel manzilini kiriting, `adpanel.keytab` faylini yuklang. Superadminlar, kuzatuvchilar va OU larni **AD dan tanlash** tugmasi bilan daraxtdan belgilang.
3. **Master-parol** o'ylab toping (kamida 12 belgi) va parol menejerida saqlang.
4. **Tekshirish va saqlash** ni bosing. Panel avval AD ga ulanib ko'radi va xato bo'lsa, sababini aytadi.

Keytab parol bilan teng. Uni email yoki chat orqali yubormang, yuklab bo'lgach nusxalarini o'chiring.

### Master-parol

Sozlamalar va keytab diskda shifrlangan holda turadi: master-paroldan Argon2id kalit yasaydi, AES-256-GCM shu kalit bilan shifrlaydi. Master-parolning o'zi saqlanmaydi.

- **Server qayta ishga tushsa**, panel va API qulflanadi. `/setup` da master-parolni kiritsangiz, ochiladi.
- **O'zi ochilsin desangiz**, parolni `secrets/master-password` fayliga yozing (egasi `10001`, huquqi `400`). Qulay, lekin serverga to'liq kira olgan odam sozlamalarni ham ocha oladi.
- **Parol yo'qolsa**, tiklab bo'lmaydi. `docker compose exec panel rm /data/settings.enc` va `docker compose restart` dan keyin qaytadan sozlaysiz. API kalitlari va jurnal saqlanib qoladi.

Sozlamalarni keyin o'zgartirish: panelda **Sozlamalar** tugmasi. AD ga ulanib bo'lmay qolsa ham ishlaydi.

### HTTPS sertifikati

Sertifikat berilmasa, panel o'zi self-signed sertifikat yaratadi va brauzer ogohlantiradi. Bu faqat sinov uchun. Doimiy ishda `secrets/tls.crt` va `secrets/tls.key` ni qo'ying (egasi `10001`), keyin `docker compose restart`.

## 3. Tekshirish

1. Panelga kiring va daraxt AD dagidek ekanini ko'ring.
2. Test OU da user yarating va u bilan domendagi kompyuterga kiring.
3. Shu userni disable qiling: qayta kira olmasligi kerak.
4. **Jurnal** da uchala amal ham turganini tekshiring.

## Rollar va TOTP

Panelga kim kirishini **Sozlamalar** da AD daraxtidan tanlaysiz: OU, guruh yoki alohida user. Guruh tanlansa, ichma-ich guruhlar ham, OU tanlansa, ichidagi OU lar ham hisobga olinadi. Boshida `AD-Panel-Admins` va `AD-Panel-Viewers` guruhlari belgilangan. OU ga user qo'sha oladigan har kim panelga ham odam kirita oladi, shuning uchun superadminlarni guruh yoki user bo'yicha tanlang.

| | Superadmin | Kuzatuvchi |
|---|---|---|
| Daraxt, qidiruv, user ma'lumoti, jurnal | Ha | Ha |
| User yaratish, disable, enable | Ha | Yo'q |
| API ilovalari, kirish huquqi ro'yxati | Ha | Yo'q |

Ruxsati olingan odam panelda ko'pi bilan bir daqiqa qoladi. Sozlamalar sahifasi rolga emas, master-parolga bog'liq.

**TOTP** (telefondagi 6 xonali kod) ixtiyoriy. **Sozlamalar** da uni superadminlarga yoki hammaga majburiy qilish mumkin. Telefon yo'qolsa, boshqa superadmin **Kirish huquqi** da **TOTP ni tiklash** ni bosadi. Boshqa superadmin bo'lmasa, serverda: `docker compose exec panel python -m app.totp reset LOGIN`

## Kundalik ish

| Amal | Qayerda |
|---|---|
| Butun daraxtni ko'rish | Daraxt ustidagi **Hammasini ochish**. `System` kabi papkalar uchun **Tizim papkalari ham** |
| User yaratish | Daraxtdan OU ni tanlang, **Yangi user** |
| Disable yoki enable | User nomini bosing, pastdagi tugma |
| User topish | Yuqoridagi qidiruv, butun domen bo'yicha |
| Kim nima qilgani | **Jurnal** (oxirgi 200 ta) |
| Boshqa tizimni ulash | **API**, **Yangi ilova** ([docs/API.md](docs/API.md)) |
| Panelga odam qo'shish | Tanlangan guruhga AD da qo'shing yoki **Sozlamalar** da userni belgilang. Ro'yxat: **Kirish huquqi** |
| TOTP yoqish | **TOTP** tugmasi, har kim o'zi uchun |

Daraxtda kulrang OU larni faqat ko'rish mumkin, ular sozlamalardagi OU lar ro'yxatiga kirmagan.

API ilovalari va audit log `data` volume da saqlanadi, uni zaxiralang. To'liq audit logni faylga olish: `docker compose cp panel:/data/audit.log .`

## Ishlamasa

Sabab deyarli doim `docker compose logs panel` da ko'rinadi.

| Belgi | Sabab va yechim |
|---|---|
| Sozlash sahifasi "Panel qulflangan" deydi | Server qayta ishga tushgan: master-parolni kiriting |
| `Server not found in Kerberos database` | Sozlamadagi DC nomi uning haqiqiy to'liq nomi emas |
| `Clock skew` yoki "vaqti mos emas" | NTP ni sozlang |
| `Client ... not found in Kerberos database` | Keytab boshqa domen yoki o'chirilgan akkaunt uchun yaratilgan |
| `Preauthentication failed` yoki "keytab mos emas" | Skript qayta ishlatilgan: yangi keytab ni **Sozlamalar** da yuklang |
| `Cannot contact any KDC` | DC ga 88-port yopiq yoki DNS ishlamayapti |
| "servis akkauntga bu OU da huquq berilmagan" | OU sozlamada bor, lekin skript unga huquq bermagan |
| "kirish ruxsati yo'q" | Userni **Sozlamalar** da superadmin yoki kuzatuvchi qilib belgilang |
| "bu OU larda huquq berilmagan" | DC da skriptni shu OU bilan, `-GrantOnly` qo'shib ishga tushiring |
| TOTP kodi doim noto'g'ri | Telefon va server vaqtini tekshiring |

## Litsenziya

[Apache License 2.0](LICENSE)
