#!/bin/sh
# HTTPS sertifikati berilmagan bo'lsa, vaqtincha self-signed sertifikat yaratadi.
set -eu
crt=/run/adpanel/tls.crt
key=/run/adpanel/tls.key
if [ ! -f "$crt" ] || [ ! -f "$key" ]; then
    crt=/data/selfsigned.crt
    key=/data/selfsigned.key
    if [ ! -f "$crt" ] || [ ! -f "$key" ]; then
        echo "tls.crt/tls.key topilmadi: ${PANEL_HOST} uchun self-signed sertifikat yaratilmoqda"
        (umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=${PANEL_HOST}" \
            -addext "subjectAltName=DNS:${PANEL_HOST}" -keyout "$key" -out "$crt" 2>/dev/null)
    fi
fi
# Sessiyalar xotirada turadi, shuning uchun faqat bitta worker ishlatiladi.
exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8443 --workers 1 \
    --ssl-certfile "$crt" --ssl-keyfile "$key" --no-server-header --no-proxy-headers
