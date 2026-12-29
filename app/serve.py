"""Panelni HTTPS da ishga tushiradi: python -m app.serve"""
import uvicorn

from . import core, tls

if __name__ == "__main__":
    core.start()
    crt, key = tls.paths(core.DATA_DIR)
    # Sessiyalar va ochilgan sozlamalar xotirada turadi, shuning uchun faqat bitta jarayon ishlaydi
    config = uvicorn.Config("app.main:app", host="0.0.0.0", port=8443, workers=1, ssl_certfile=crt, ssl_keyfile=key,
                            server_header=False, proxy_headers=False)
    config.load()
    tls.context = config.ssl
    uvicorn.Server(config).run()
