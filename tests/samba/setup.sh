#!/bin/bash
# Bir martalik Samba AD test domeni (test.local). Faqat CI yoki alohida test mashinasida, root sifatida.
#   sudo bash tests/samba/setup.sh /tmp/addc
# Kerak: apt install samba samba-ad-dc samba-ad-provision winbind ldb-tools
set -euo pipefail
dir=${1:?"Papka ko'rsating: setup.sh /tmp/addc"}
repo=$(cd "$(dirname "$0")/../.." && pwd)
[ -e "$dir" ] && { echo "$dir allaqachon bor"; exit 1; }
mkdir -p "$dir"
cd "$dir"

# samba moduli Ubuntu'ning o'z Python'ida turadi (24.04 da 3.12)
py=/usr/bin/python3.12
[ -x "$py" ] || py=/usr/bin/python3
tool() { "$py" -W ignore /usr/bin/samba-tool "$@"; }
base=DC=test,DC=local
password='Parol-Test-123'

[ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.orig
grep -q dc01.test.local /etc/hosts || echo "127.0.0.1 dc01.test.local panel.test.local" >> /etc/hosts
tool domain provision --realm=TEST.LOCAL --domain=TEST --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="$(head -c 24 /dev/urandom | base64)aA1" --host-name=dc01 --host-ip=127.0.0.1 --targetdir="$dir/dom" > provision.log 2>&1
db=(-H "$dir/dom/private/sam.ldb" -s "$dir/dom/etc/smb.conf")

for ou in OU=Xodimlar OU=IT,OU=Xodimlar OU=Buxgalteriya,OU=Xodimlar OU=Servis OU=Boshqa; do
    tool ou add "$ou,$base" "${db[@]}"
done
user() { tool user add "$1" "$password" "${db[@]}" --userou="$2" --given-name="$3" --surname="$4" >/dev/null; }
user bek    OU=IT,OU=Xodimlar Bek Admin
user oddiy  OU=IT,OU=Xodimlar Oddiy User
user nested OU=IT,OU=Xodimlar Nested Admin
user domadm OU=IT,OU=Xodimlar Domen Admini
user ali    OU=Buxgalteriya,OU=Xodimlar Ali Valiyev
user chet   OU=Boshqa Chet User
user svc-adpanel OU=Servis Panel Servis
tool group add AD-Panel-Admins "${db[@]}"
tool group add IT-Bolim "${db[@]}"
tool group add ichki-admin "${db[@]}"
# OU ichidagi guruhlar: oddiy, uning ustidagi, va admin huquqi beradigan ikkitasi
for group in VPN Masofaviy Yashirin-Admin Yashirin-Panel; do
    tool group add "$group" --groupou=OU=IT,OU=Xodimlar "${db[@]}"
done
tool group addmembers AD-Panel-Admins bek,IT-Bolim,Yashirin-Panel "${db[@]}"
tool group addmembers IT-Bolim nested "${db[@]}"
tool group addmembers ichki-admin domadm "${db[@]}"
tool group addmembers "Domain Admins" ichki-admin,Yashirin-Admin "${db[@]}"
tool group addmembers Masofaviy VPN "${db[@]}"

# setup-ad.ps1 -EnableApi beradigan huquqlarning o'zi
tool user setexpiry svc-adpanel --noexpiry "${db[@]}"
tool spn add HTTP/panel.test.local svc-adpanel "${db[@]}"
for spn in ldap/dc01.test.local ldap/DC01; do tool spn add "$spn" 'DC01$' "${db[@]}" || true; done
ldbmodify -H "$dir/dom/private/sam.ldb" <<LDIF
dn: CN=Panel Servis,OU=Servis,$base
changetype: modify
replace: userPrincipalName
userPrincipalName: HTTP/panel.test.local@TEST.LOCAL
-
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 16
LDIF
tool user setpassword svc-adpanel --newpassword="$(head -c 24 /dev/urandom | base64)aA1" "${db[@]}"
sid=$(tool user show svc-adpanel --attributes=objectSid "${db[@]}" | awk '/^objectSid/{print $2}')
u=bf967aba-0de6-11d0-a285-00aa003049e2
g=bf967a9c-0de6-11d0-a285-00aa003049e2
sddl="(OA;CI;CC;$u;;$sid)(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;$u;$sid)"
guid_of() { "$py" - "$dir" "$1" <<'PY'
import sys, uuid
from samba.samdb import SamDB
from samba.param import LoadParm
from samba.auth import system_session
lp = LoadParm(); lp.load(sys.argv[1] + "/dom/etc/smb.conf")
db = SamDB(sys.argv[1] + "/dom/private/sam.ldb", session_info=system_session(), lp=lp)
r = db.search(db.get_schema_basedn(), expression=f"(lDAPDisplayName={sys.argv[2]})", attrs=["schemaIDGUID"])
print(uuid.UUID(bytes_le=bytes(r[0]["schemaIDGUID"][0])))
PY
}
for attr in userAccountControl pwdLastSet givenName sn displayName mail title department telephoneNumber description lockoutTime; do
    sddl+="(OA;CIIO;WP;$(guid_of $attr);$u;$sid)"
done
sddl+="(OA;CIIO;WP;$(guid_of member);$g;$sid)"
tool dsacl set "${db[@]}" --objectdn="OU=Xodimlar,$base" --sddl="$sddl" >/dev/null
tool domain passwordsettings set --account-lockout-threshold=6 "${db[@]}" >/dev/null

tool domain exportkeytab "$dir/adpanel.keytab" --principal=HTTP/panel.test.local -s "$dir/dom/etc/smb.conf"
chmod 644 "$dir/adpanel.keytab"  # test kaliti, sir emas
cat > "$dir/env.sh" <<ENV
export AD_DOMAIN=test.local DC_HOSTS=dc01.test.local PANEL_HOST=panel.test.local
export MANAGED_OUS="OU=Xodimlar,DC=test,DC=local" KEYTAB_FILE=$dir/adpanel.keytab
export AUDIT_FILE=/tmp/adpanel-test/audit.log APPS_FILE=/tmp/adpanel-test/apps.db ADPANEL_LIVE_TEST=1
ENV
samba -s "$dir/dom/etc/smb.conf" -D
for _ in $(seq 30); do
    (exec 3<>/dev/tcp/127.0.0.1/389 && exec 3<>/dev/tcp/127.0.0.1/88) 2>/dev/null && { echo "Tayyor: source $dir/env.sh, keyin python -m pytest ($repo)"; exit 0; }
    sleep 1
done
echo "Samba ishga tushmadi"; exit 1
