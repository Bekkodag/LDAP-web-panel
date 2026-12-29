FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates gcc python3-dev python3-venv libldap-dev libsasl2-dev libkrb5-dev
COPY requirements.txt .
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    python3 libldap2 libsasl2-2 libsasl2-modules-gssapi-mit libgssapi-krb5-2 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --no-create-home adpanel \
 && mkdir /data && chown adpanel /data
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv
COPY entrypoint.sh ./
COPY app ./app
USER adpanel
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "import ssl,urllib.request as u; u.urlopen('https://127.0.0.1:8443/healthz', context=ssl._create_unverified_context(), timeout=4)"]
CMD ["sh", "entrypoint.sh"]
