"""Python misoli. Qo'shimcha kutubxona kerak emas.

    export AD_API_URL=https://panel.domain.local AD_API_KEY=adp_...
    python examples/client.py
Panel self-signed sertifikatda bo'lsa: export AD_API_CA=/yol/selfsigned.crt
"""
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code = status, code


class AdClient:
    def __init__(self, url: str, key: str, ca_file: str | None = None):
        self.url, self.key = url.rstrip("/") + "/api/v1", key
        self.ssl = ssl.create_default_context(cafile=ca_file)

    def call(self, method: str, path: str, body: dict | None = None, **params):
        query = "?" + urllib.parse.urlencode(params) if params else ""
        request = urllib.request.Request(
            self.url + path + query, method=method, data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, context=self.ssl, timeout=30) as response:
                data = response.read()
                return json.loads(data) if data else None
        except urllib.error.HTTPError as exc:
            error = json.loads(exc.read())["error"]
            raise ApiError(exc.code, error["code"], error["message"]) from None

    def users(self, **filters):
        """Hamma sahifani ketma-ket o'qiydi."""
        while True:
            page = self.call("GET", "/users", limit=200, **filters)
            yield from page["items"]
            if not page["next_cursor"]:
                return
            filters["cursor"] = page["next_cursor"]


if __name__ == "__main__":
    ad = AdClient(os.environ["AD_API_URL"], os.environ["AD_API_KEY"], os.environ.get("AD_API_CA"))
    me = ad.call("GET", "/whoami")
    print(f"{me['name']}: {', '.join(me['scopes'])}")
    for user in ad.users(enabled="true"):
        print(user["id"], user["login"], user["display_name"])
