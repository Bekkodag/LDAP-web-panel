// Node.js 18+ misoli. Qo'shimcha paket kerak emas.
//   export AD_API_URL=https://panel.domain.local AD_API_KEY=adp_...
//   node examples/client.mjs
// Panel self-signed sertifikatda bo'lsa: export NODE_EXTRA_CA_CERTS=/yol/selfsigned.crt
import { pathToFileURL } from "node:url";

export class AdClient {
  constructor(url, key) {
    this.url = url.replace(/\/$/, "") + "/api/v1";
    this.key = key;
  }

  async call(method, path, { body, params } = {}) {
    const query = params ? "?" + new URLSearchParams(params) : "";
    const response = await fetch(this.url + path + query, {
      method,
      headers: { Authorization: `Bearer ${this.key}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 204) return null;
    const data = await response.json();
    if (!response.ok) throw Object.assign(new Error(data.error.message), { status: response.status, code: data.error.code });
    return data;
  }

  // Hamma sahifani ketma-ket o'qiydi
  async *users(filters = {}) {
    let cursor;
    do {
      const page = await this.call("GET", "/users", { params: { limit: 200, ...filters, ...(cursor && { cursor }) } });
      yield* page.items;
      cursor = page.next_cursor;
    } while (cursor);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const ad = new AdClient(process.env.AD_API_URL, process.env.AD_API_KEY);
  const me = await ad.call("GET", "/whoami");
  console.log(`${me.name}: ${me.scopes.join(", ")}`);
  for await (const user of ad.users({ enabled: true })) console.log(user.id, user.login, user.display_name);
}
