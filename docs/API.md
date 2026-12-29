# API: o'z tizimingizni AD ga ulash

Panel sizning tizimingiz va Active Directory orasida turadi. Tizimingiz LDAP yoki Kerberos bilan ishlamaydi, faqat oddiy HTTPS so'rov yuboradi.

```
HR tizimi, CRM, sayt ... --HTTPS + API kalit--> Panel --Kerberos + LDAP--> Active Directory
```

To'liq va interaktiv hujjat panelning o'zida: `https://panel.domain.local/docs`. OpenAPI fayli `/api/v1/openapi.json` da, undan istalgan til uchun klient kodi yaratsa bo'ladi.

## 1. Kalit olish

Panel administratori: **API** tugmasi → **Yangi ilova**. Har bir tizim uchun alohida ilova oching va faqat kerakli huquqlarni bering.

| Huquq | Nimaga ruxsat beradi |
|---|---|
| `users:read` | Userlar va OU larni ko'rish |
| `users:create` | User yaratish |
| `users:update` | Ism, email, lavozim va boshqa ma'lumotlarni o'zgartirish |
| `users:status` | Disable va enable |
| `users:password` | Parolni almashtirish, blokdan chiqarish |
| `groups:read` | Guruhlar va a'zolarini ko'rish |
| `groups:write` | Guruhga qo'shish va chiqarish |
| `auth:verify` | User login-parolini tekshirish |

Ilova faqat o'ziga berilgan OU lar ichini ko'radi. Qo'shimcha ravishda IP manzil va muddat bilan cheklash mumkin. Kalit bir marta ko'rsatiladi, panelda faqat xeshi saqlanadi.

**Kalitni faqat backend da saqlang.** Uni brauzer, mobil ilova yoki git ga qo'ymang.

`users:update` va `groups:write` ishlashi uchun `setup-ad.ps1` `-EnableApi` bilan ishga tushirilgan bo'lishi kerak. Blokdan chiqarish ham shuni talab qiladi.

## 2. Birinchi so'rov

```bash
curl https://panel.domain.local/api/v1/whoami -H "Authorization: Bearer $AD_API_KEY"
```

Tayyor misollar: [Python](../examples/client.py), [Node.js](../examples/client.mjs).

## 3. Amallar

Manzillar `/api/v1` dan boshlanadi.

| So'rov | Vazifasi | Huquq |
|---|---|---|
| `GET /whoami` | Kalitni tekshirish | istalgan |
| `GET /password-policy` | Domen parol siyosati | istalgan |
| `GET /ous` | Ishlatish mumkin bo'lgan OU lar | `users:read` |
| `GET /users` | Ro'yxat va qidiruv | `users:read` |
| `GET /users/{id}` | Bitta user | `users:read` |
| `POST /users` | Yaratish | `users:create` |
| `PATCH /users/{id}` | Ma'lumotlarini o'zgartirish | `users:update` |
| `POST /users/{id}/disable`, `/enable` | O'chirib qo'yish, yoqish | `users:status` |
| `PUT /users/{id}/password` | Yangi parol | `users:password` |
| `POST /users/{id}/unlock` | Lockout dan chiqarish | `users:password` |
| `GET /users/{id}/groups` | Userning guruhlari, `?nested=true` bilan ichma-ich ham | `groups:read` |
| `GET /groups`, `/groups/{id}`, `/groups/{id}/members` | Guruhlar va a'zolari | `groups:read` |
| `PUT`, `DELETE /groups/{id}/members/{user_id}` | Qo'shish, chiqarish | `groups:write` |
| `POST /auth/verify` | Login-parolni tekshirish | `auth:verify` |

### User yaratish

```bash
curl -X POST https://panel.domain.local/api/v1/users \
  -H "Authorization: Bearer $AD_API_KEY" -H "Content-Type: application/json" \
  -d '{"login": "a.valiyev", "first_name": "Ali", "last_name": "Valiyev",
       "password": "Vaqtincha-Kuz!27", "ou": "OU=IT,OU=Xodimlar,DC=domain,DC=local"}'
```

Javob `201` va user ma'lumoti. **`id` ni o'z bazangizda saqlang:** u hech qachon o'zgarmaydi. `dn` esa user ko'chirilsa o'zgaradi.

### Xodim ishdan ketdi

```bash
curl -X POST https://panel.domain.local/api/v1/users/$ID/disable -H "Authorization: Bearer $AD_API_KEY"
```

### Userlarni AD paroli bilan kiritish

```bash
curl -X POST https://panel.domain.local/api/v1/auth/verify \
  -H "Authorization: Bearer $AD_API_KEY" -H "Content-Type: application/json" \
  -d '{"login": "a.valiyev", "password": "..."}'
```

Parol noto'g'ri bo'lsa ham javob `200`, natija `valid` da:

```json
{"valid": false, "reason": "invalid_credentials", "user": null}
```

`reason` yana `account_disabled_or_locked` yoki `password_expired` bo'lishi mumkin. Bu holatlarda parolning to'g'ri-noto'g'riligi aytilmaydi.

### Sahifalash va sinxronlash

`GET /users` bir so'rovda ko'pi bilan 200 ta user beradi (`limit`). `next_cursor` `null` bo'lguncha uni `cursor` qilib yuboring.

Faqat o'zgarganlarni olish: `GET /users?changed_since=2027-01-15T00:00:00Z`. Oldingi so'rov vaqtidan bir necha daqiqa oldinroq vaqtni bering, chunki DC lar orasida replikatsiya kechikadi. O'chirilgan yoki boshqa OU ga ko'chirilgan userlar bu ro'yxatda chiqmaydi, ularni topish uchun vaqti-vaqti bilan to'liq ro'yxatni solishtiring.

## 4. Xatolar

```json
{"error": {"code": "login_taken", "message": "This login is already in use."}}
```

Kodda `message` emas, `code` ni tekshiring.

| Status | `code` | Nima qilish kerak |
|---|---|---|
| 400 | `invalid_request` | `fields` dagi maydonlarni tuzating |
| 400 | `password_policy` | Kuchliroq parol bering |
| 400 | `invalid_login`, `invalid_name`, `invalid_dn` | Qiymatni tuzating |
| 400 | `partially_created` | AD userni oxirigacha sozlatmadi. Disabled user qolgan bo'lishi mumkin, panel jurnalini ko'ring |
| 401 | `unauthorized` | Kalit noto'g'ri, muddati tugagan yoki o'chirilgan |
| 403 | `insufficient_scope`, `ou_not_allowed`, `ip_not_allowed` | Administratordan ruxsat so'rang |
| 403 | `protected_object` | Administrator user yoki guruh, API orqali o'zgartirilmaydi |
| 403 | `directory_denied` | Servis akkauntga AD da huquq berilmagan |
| 404 | `not_found` | Yo'q yoki ilovaning OU laridan tashqarida |
| 409 | `login_taken`, `name_taken`, `conflict` | Boshqa qiymat bering yoki qayta o'qing |
| 429 | `rate_limited`, `too_many_attempts` | `Retry-After` sekund kuting |
| 502 | `directory_error` | AD rad etdi, panel logini ko'ring |
| 503 | `directory_unavailable` | Keyinroq qayta urining |
| 503 | `not_ready` | Panel qulflangan, administrator master-parolni kiritishi kerak |

`disable`, `enable`, `unlock` va guruhga qo'shish-chiqarishni takrorlash xavfsiz. `POST /users` javobi yetib kelmasa, avval `GET /users?login=...` bilan tekshiring.

## 5. API nima qila olmaydi

- Domen administratorlari va panel administratorlarini o'zgartirish, administrator huquqi beradigan guruhlarga odam qo'shish
- Userni butunlay o'chirish: o'rniga disable qiling
- Login (sAMAccountName) yoki CN ni o'zgartirish, userni boshqa OU ga ko'chirish

Har bir o'zgartirish panel jurnaliga `app:<ilova nomi>` bilan yoziladi.
