"use strict";
// AD dan kelgan matn faqat textContent orqali chiqariladi (XSS bo'lmasin).
const $ = (id) => document.getElementById(id);
const KINDS = { user: "User", group: "Guruh", computer: "Kompyuter", contact: "Kontakt", ou: "OU", container: "Konteyner" };
let me = null;
let place = null; // { dn, name, managed } yoki { query }
let loadId = 0;
let policy = { min_length: 12, complex: true };

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": me ? me.csrf : "" },
    body: JSON.stringify(body),
  };
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("Panel serveri javob bermayapti.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && me) showLogin(data.error);
    throw new Error(data.error || `Xato: ${response.status}`);
  }
  return data;
}

const query = (path, params) => api(`${path}?${new URLSearchParams(params)}`);

function setError(root, message) {
  const box = root.querySelector(".error");
  box.textContent = message || "";
  box.hidden = !message;
}

function notice(message, bad = false) {
  $("notice").textContent = message || "";
  $("notice").hidden = !message;
  $("notice").classList.toggle("bad", bad);
}

async function busy(button, work) {
  button.disabled = true;
  try { await work(); } finally { button.disabled = false; }
}

const two = (n) => String(n).padStart(2, "0");
function date(iso) {
  if (!iso) return null;
  const d = new Date(iso);
  return `${two(d.getDate())}.${two(d.getMonth() + 1)}.${d.getFullYear()} ${two(d.getHours())}:${two(d.getMinutes())}`;
}

// --- Kirish ---

function showLogin(message) {
  me = null;
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  $("rows").replaceChildren();
  $("tree").replaceChildren();
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-form").reset();
  askCode(false);
  setError($("login-form"), message);
}

function askCode(on) {
  $("code-field").hidden = !on;
  $("login-form").code.required = on;
}

function showApp(session) {
  me = session;
  if (me.needs_totp) {
    openTotp();
    return;
  }
  const boss = me.role === "superadmin";
  $("users-open").hidden = !boss || me.read_only;
  $("settings-link").hidden = !boss;
  $("login").hidden = true;
  $("app").hidden = false;
  $("domain").textContent = me.domain;
  $("who").textContent = `${me.display_name}, ${boss ? "superadmin" : "kuzatuvchi"}`;
  $("upn").textContent = "@" + me.upn_suffix;
  $("read-only").hidden = !me.read_only;
  $("apps-open").hidden = !boss || me.read_only;
  loadTree();
}

$("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.target;
  setError(form, "");
  busy(form.querySelector("button"), async () => {
    try {
      const session = await api("/api/login", { username: form.username.value, password: form.password.value, code: form.code.value });
      if (session.code_required) {
        askCode(true);
        form.code.focus();
        return;
      }
      form.reset();
      askCode(false);
      showApp(session);
    } catch (error) {
      form.code.value = "";
      if ($("code-field").hidden) form.password.value = "";
      else form.code.focus();
      setError(form, error.message);
    }
  });
});

$("logout").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch { /* sessiya baribir yopiladi */ }
  showLogin("");
});

// --- Daraxt ---

function treeNode(item) {
  const branch = el("ul", { hidden: true }, ...item.children.map(treeNode));
  const twist = el("button", { className: "twist", textContent: item.children.length ? "▸" : "", ariaLabel: `${item.name}: ochish`, ariaExpanded: "false" });
  const name = el("button", { className: "name" + (item.managed || item.kind === "domain" ? "" : " plain"), textContent: item.name, title: item.dn });
  const node = el("li", {}, el("div", { className: "node" }, twist, name), branch);
  if (!item.children.length) twist.tabIndex = -1;

  node.toggle = (open) => {
    if (!item.children.length) return;
    branch.hidden = !open;
    twist.textContent = open ? "▾" : "▸";
    twist.ariaExpanded = String(open);
  };
  node.select = () => {
    document.querySelectorAll(".tree [aria-current]").forEach((b) => b.removeAttribute("aria-current"));
    name.setAttribute("aria-current", "true");
    place = item;
    notice("");
    load();
  };
  twist.addEventListener("click", () => node.toggle(branch.hidden));
  name.addEventListener("click", () => { node.select(); node.toggle(true); });
  return node;
}

async function loadTree() {
  const system = $("tree-system").checked;
  $("tree").replaceChildren(el("li", { className: "muted", textContent: "Yuklanmoqda…" }));
  const root = { dn: me.base_dn, name: me.domain, managed: false, kind: "domain", children: [] };
  let problem = "";
  try {
    const data = await query("/api/tree", { system });
    root.children = data.items;
    if (data.truncated) problem = "Daraxt juda katta, bir qismi ko'rsatilmadi.";
  } catch (error) {
    problem = error.message;
  }
  if (!me) return;
  const node = treeNode(root);
  $("tree").replaceChildren(node);
  node.toggle(true);
  node.select();
  if (problem) notice(problem, true);
}

const toggleAll = (open) => document.querySelectorAll("#tree li").forEach((node) => node.toggle && node.toggle(open));
$("tree-open").addEventListener("click", () => toggleAll(true));
$("tree-close").addEventListener("click", () => { toggleAll(false); $("tree").firstElementChild.toggle(true); });
$("tree-system").addEventListener("change", loadTree);

// --- Ro'yxat ---

function status(item) {
  if (item.disabled === null) return "";
  return el("span", { className: item.disabled ? "off" : "on", textContent: item.disabled ? "Disabled" : "Faol" });
}

function row(item) {
  const open = el("button", { className: "link", textContent: item.name });
  open.addEventListener("click", () => openDetails(item.dn));
  return el("tr", {}, el("td", {}, open), el("td", { textContent: item.login || "" }),
    el("td", { textContent: KINDS[item.kind] || item.kind }), el("td", {}, status(item)),
    el("td", { textContent: item.description || "" }));
}

async function load() {
  const id = ++loadId;
  const here = place;
  $("title").textContent = here.query ? `Qidiruv: ${here.query}` : here.name;
  $("path").textContent = here.query ? "Butun domen bo'yicha" : here.dn;
  $("new-user").hidden = !here.managed || me.role !== "superadmin";
  $("rows").replaceChildren();
  $("empty").textContent = "Yuklanmoqda…";
  $("empty").hidden = false;
  try {
    const data = here.query ? await query("/api/search", { q: here.query }) : await query("/api/objects", { dn: here.dn });
    if (id !== loadId) return;
    $("rows").replaceChildren(...data.items.map(row));
    $("empty").hidden = data.items.length > 0 && !data.truncated;
    $("empty").textContent = data.truncated ? "Ro'yxat to'liq emas. Aniqroq qidiring."
      : here.query ? "Hech narsa topilmadi." : "Bu yerda user, guruh yoki kompyuter yo'q.";
  } catch (error) {
    if (id !== loadId) return;
    $("empty").hidden = true;
    notice(error.message, true);
  }
}

$("search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const text = $("search").value.trim();
  if (text.length < 2) return;
  document.querySelectorAll(".tree [aria-current]").forEach((b) => b.removeAttribute("aria-current"));
  place = { query: text };
  notice("");
  load();
});

// --- Obyekt ma'lumoti, disable va enable ---

function linkList(title, items) {
  const list = el("ul");
  for (const item of items) {
    const open = el("button", { className: "link", textContent: item.name, title: item.dn });
    open.addEventListener("click", () => openDetails(item.dn));
    list.append(el("li", {}, open));
  }
  return el("div", { className: "links" }, el("strong", { textContent: title }), list);
}

const firstName = (dn) => {
  const part = dn.match(/^[^=]+=((?:\\.|[^,\\])*)/);
  return part ? part[1].replace(/\\([^0-9A-Fa-f])/g, "$1") : dn;
};

async function openDetails(dn) {
  let item;
  try {
    item = await query("/api/object", { dn });
  } catch (error) {
    notice(error.message, true);
    return;
  }
  const dialog = $("details");
  setError(dialog, "");
  $("details-title").textContent = item.name;
  const state = item.disabled === null ? null : (item.disabled ? "Disabled" : "Faol") + (item.locked ? ", bloklangan (lockout)" : "");
  const fields = [["Turi", KINDS[item.kind] || item.kind], ["Holati", state], ["Login", item.login], ["UPN", item.upn],
    ["Email", item.mail], ["Lavozim", item.title], ["Bo'lim", item.department], ["Telefon", item.phone],
    ["Izoh", item.description], ["Yaratilgan", date(item.created)], ["Oxirgi kirish (taxminan)", date(item.last_logon)],
    ["Parol o'rnatilgan", date(item.password_set)], ["Joyi", item.dn]];
  $("details-list").replaceChildren(...fields.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })]));
  const links = [];
  if (item.groups.length) links.push(linkList("Guruhlari", item.groups.map((g) => ({ dn: g, name: firstName(g) }))));
  if (item.members.length) links.push(linkList(item.members_truncated ? "A'zolari (birinchi 500 ta)" : "A'zolari", item.members));
  $("details-links").replaceChildren(...links);

  const button = $("toggle-user");
  const allowed = item.kind === "user" && !item.blocked_reason && me.role === "superadmin";
  button.hidden = !allowed;
  button.textContent = item.disabled ? "Yoqish (enable)" : "Disable qilish";
  button.className = item.disabled ? "primary" : "danger";
  button.onclick = () => askToggle(item);
  $("details-reason").textContent = item.blocked_reason || "";
  $("details-reason").hidden = !item.blocked_reason;
  if (!dialog.open) dialog.showModal();
}

function askToggle(item) {
  const action = item.disabled ? "enable" : "disable";
  const dialog = $("confirm");
  const yes = $("confirm-yes");
  $("confirm-title").textContent = item.disabled ? "User yoqilsinmi?" : "User disable qilinsinmi?";
  $("confirm-text").textContent = `${item.name} (${item.login}) ` +
    (item.disabled ? "yana domenga kira oladi." : "domenga kira olmaydi. Keyin qayta yoqish mumkin.");
  yes.textContent = item.disabled ? "Yoqish" : "Disable qilish";
  yes.className = item.disabled ? "primary" : "danger";
  yes.onclick = () => busy(yes, async () => {
    try {
      await api(`/api/users/${action}`, { dn: item.dn });
      dialog.close();
      $("details").close();
      notice(`${item.name}: ${item.disabled ? "yoqildi" : "disable qilindi"}.`);
      load();
    } catch (error) {
      dialog.close();
      setError($("details"), error.message);
    }
  });
  dialog.showModal();
}

// --- Yangi user ---

function randomPassword(length) {
  const sets = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!#%+-=?@"];
  const pick = (text) => {
    const limit = 256 - (256 % text.length);
    const byte = new Uint8Array(1);
    do crypto.getRandomValues(byte); while (byte[0] >= limit);
    return text[byte[0] % text.length];
  };
  for (;;) {
    const value = Array.from({ length }, () => pick(sets.join(""))).join("");
    if (sets.every((set) => [...value].some((c) => set.includes(c)))) return value;
  }
}

$("generate").addEventListener("click", () => {
  $("create-form").password.value = randomPassword(Math.max(16, policy.min_length));
});

$("new-user").addEventListener("click", async () => {
  const form = $("create-form");
  form.reset();
  setError(form, "");
  form.dataset.ou = place.dn;
  $("create-ou").textContent = place.dn;
  $("policy").textContent = "";
  $("create").showModal();
  try {
    policy = await api("/api/password-policy");
    $("policy").textContent = `Kamida ${policy.min_length} belgi` +
      (policy.complex ? ", katta-kichik harf, raqam va belgidan kamida 3 turi." : ".") +
      " Parolni hozir nusxalab oling, keyin ko'rsatilmaydi.";
  } catch (error) {
    setError(form, error.message);
  }
});

$("create-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.target;
  setError(form, "");
  busy(form.querySelector(".actions .primary"), async () => {
    const body = { ou: form.dataset.ou, must_change: form.must_change.checked };
    for (const name of ["first_name", "last_name", "login", "password", "mail", "title", "department", "description"]) {
      body[name] = form.elements[name].value;
    }
    try {
      const user = await api("/api/users", body);
      form.reset();
      $("create").close();
      notice(`${user.name} (${user.login}) yaratildi va yoqildi.`);
      load();
    } catch (error) {
      setError(form, error.message);
    }
  });
});

// --- Jurnal ---

$("audit-open").addEventListener("click", async () => {
  try {
    const records = await api("/api/audit");
    $("audit-rows").replaceChildren(...records.map((r) => el("tr", {},
      el("td", { textContent: date(r.time) }), el("td", { textContent: r.actor }), el("td", { textContent: r.action }),
      el("td", { textContent: r.target }), el("td", { textContent: r.detail ? `${r.result}: ${r.detail}` : r.result }))));
    $("audit").showModal();
  } catch (error) {
    notice(error.message, true);
  }
});

// --- API ilovalari ---

let scopes = {};

function showKey(title, key) {
  $("key-box").hidden = !key;
  $("key-title").textContent = title;
  $("key-value").value = key;
}

async function loadApps() {
  const data = await api("/api/apps");
  scopes = data.scopes;
  $("apps-rows").replaceChildren(...data.items.map((a) => {
    const actions = el("td");
    if (!a.revoked) {
      const rotate = el("button", { textContent: "Kalitni almashtirish" });
      const revoke = el("button", { textContent: "O'chirish", className: "danger" });
      rotate.onclick = () => askApp(a, "rotate");
      revoke.onclick = () => askApp(a, "revoke");
      actions.append(rotate, revoke);
    }
    const state = a.revoked ? "O'chirilgan" : !a.active ? "Muddati tugagan" : a.expires_at ? date(a.expires_at) : "Muddatsiz";
    return el("tr", {}, el("td", { textContent: a.name }), el("td", { textContent: a.scopes.join(", ") }),
      el("td", { textContent: a.ous.join("; ") }), el("td", { textContent: state, className: a.active ? "" : "off" }),
      el("td", { textContent: date(a.last_used_at) || "Hali yo'q" }), actions);
  }));
  $("apps-empty").hidden = data.items.length > 0;
}

$("apps-open").addEventListener("click", async () => {
  showKey("", "");
  setError($("apps"), "");
  try {
    await loadApps();
    $("apps").showModal();
  } catch (error) {
    notice(error.message, true);
  }
});

$("apps").addEventListener("close", () => showKey("", ""));

$("key-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("key-value").value);
    $("key-copy").textContent = "Nusxalandi";
    setTimeout(() => { $("key-copy").textContent = "Nusxalash"; }, 2000);
  } catch {
    $("key-value").select();
  }
});

// Belgilangan OU ichidagilar ham kiradi, shuning uchun ular alohida tanlanmaydi.
function pickNode(item) {
  const children = item.children.map(pickNode).filter(Boolean);
  if (!item.managed && !children.length) return null;
  const branch = el("ul", {}, ...children);
  if (!item.managed) return el("li", {}, el("span", { className: "muted", textContent: item.name, title: item.dn }), branch);
  const box = el("input", { type: "checkbox", value: item.dn });
  box.addEventListener("change", () => {
    branch.querySelectorAll("input").forEach((b) => { b.checked = b.disabled = box.checked; });
  });
  return el("li", {}, el("label", { className: "check", title: item.dn }, box, item.name), branch);
}

async function loadPicker() {
  const list = $("app-ous");
  list.replaceChildren(el("li", { className: "muted", textContent: "Yuklanmoqda…" }));
  try {
    const nodes = (await query("/api/tree", { system: true })).items.map(pickNode).filter(Boolean);
    list.replaceChildren(...nodes);
    if (!nodes.length) list.replaceChildren(el("li", { className: "muted", textContent: "Panel boshqaradigan OU yo'q. Uni Sozlamalar da qo'shing." }));
  } catch (error) {
    list.replaceChildren();
    setError($("app-form"), error.message);
  }
}

$("app-new").addEventListener("click", () => {
  const form = $("app-form");
  form.reset();
  setError(form, "");
  loadPicker();
  $("app-scopes").replaceChildren(...Object.entries(scopes).map(([name, text]) => el("label", { className: "check", title: name },
    el("input", { type: "checkbox", name: "scope", value: name, checked: name === "users:read" }), text)));
  $("app-create").showModal();
});

$("app-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.target;
  const lines = (text, by) => text.split(by).map((v) => v.trim()).filter(Boolean);
  const chosen = [...form.querySelectorAll("[name=scope]:checked")].map((c) => c.value);
  const ous = [...$("app-ous").querySelectorAll("input:checked:not(:disabled)")].map((c) => c.value);
  const missing = !chosen.length ? "Kamida bitta huquq tanlang." : !ous.length ? "Kamida bitta OU ni belgilang." : "";
  setError(form, missing);
  if (missing) return;
  busy(form.querySelector(".actions .primary"), async () => {
    try {
      const made = await api("/api/apps", {
        name: form.elements.name.value, scopes: chosen, ous,
        networks: lines(form.networks.value, ","), expires_days: form.expires.value ? Number(form.expires.value) : null,
      });
      $("app-create").close();
      showKey(`${made.app.name} kaliti.`, made.key);
      await loadApps();
    } catch (error) {
      setError(form, error.message);
    }
  });
});

function askApp(a, action) {
  const rotate = action === "rotate";
  const yes = $("confirm-yes");
  $("confirm-title").textContent = rotate ? "Kalit almashtirilsinmi?" : "Ilova o'chirilsinmi?";
  $("confirm-text").textContent = `${a.name}: hozirgi kalit shu zahoti ishlamay qoladi.` + (rotate ? "" : " Buni qaytarib bo'lmaydi.");
  yes.textContent = rotate ? "Almashtirish" : "O'chirish";
  yes.className = rotate ? "primary" : "danger";
  yes.onclick = () => busy(yes, async () => {
    setError($("apps"), "");
    try {
      const result = await api(`/api/apps/${a.id}/${action}`, {});
      showKey(`${a.name} ning yangi kaliti.`, result.key || "");
      await loadApps();
    } catch (error) {
      setError($("apps"), error.message);
    }
    $("confirm").close();
  });
  $("confirm").showModal();
}

// --- Panelga kira oladiganlar ---

async function loadUsers() {
  const data = await api("/api/panel-users");
  const from = (role) => data.access.filter((a) => a.role === role).map((a) => `${a.name} (${KINDS[a.kind]})`).join(", ") || "yo'q";
  $("users-help").textContent = `Superadmin: ${from("superadmin")}. Kuzatuvchi: ${from("viewer")}. O'zgartirish: Sozlamalar.`;
  $("users-rows").replaceChildren(...data.items.map((u) => {
    const actions = el("td");
    if (u.totp && u.login !== me.username) {
      const reset = el("button", { textContent: "TOTP ni tiklash" });
      reset.onclick = () => askTotpReset(u);
      actions.append(reset);
    }
    return el("tr", {}, el("td", { textContent: u.name }), el("td", { textContent: u.login }),
      el("td", { textContent: u.role === "superadmin" ? "Superadmin" : "Kuzatuvchi" }), el("td", {}, status(u)),
      el("td", { textContent: u.totp ? "Yoqilgan" : "Yo'q" }), actions);
  }));
}

function askTotpReset(user) {
  const yes = $("confirm-yes");
  $("confirm-title").textContent = "TOTP tiklansinmi?";
  $("confirm-text").textContent = `${user.name} keyingi safar faqat parol bilan kiradi va TOTP ni qaytadan yoqishi mumkin.`;
  yes.textContent = "Tiklash";
  yes.className = "danger";
  yes.onclick = () => busy(yes, async () => {
    setError($("users"), "");
    try {
      await api("/api/panel-users/totp-reset", { dn: user.dn });
      await loadUsers();
    } catch (error) {
      setError($("users"), error.message);
    }
    $("confirm").close();
  });
  $("confirm").showModal();
}

$("users-open").addEventListener("click", async () => {
  setError($("users"), "");
  try {
    await loadUsers();
    $("users").showModal();
  } catch (error) {
    notice(error.message, true);
  }
});

// --- TOTP ---

function drawQr(rows) {
  const canvas = $("totp-qr");
  const cell = 6;
  const quiet = 4;
  canvas.width = canvas.height = (rows.length + 2 * quiet) * cell;
  const pen = canvas.getContext("2d");
  pen.fillStyle = "#fff";
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.fillStyle = "#000";
  rows.forEach((row, y) => [...row].forEach((bit, x) => {
    if (bit === "1") pen.fillRect((x + quiet) * cell, (y + quiet) * cell, cell, cell);
  }));
}

async function openTotp() {
  const form = $("totp-form");
  const forced = me.needs_totp;
  const on = me.totp_enabled;
  form.reset();
  setError(form, "");
  $("totp-title").textContent = on ? "TOTP yoqilgan" : "TOTP ni yoqish";
  $("totp-text").textContent = !on
    ? (forced ? "Panelga kirish uchun TOTP majburiy. " : "") + "Google Authenticator yoki shunga o'xshash ilovada QR kodni skaner qiling, keyin undagi kodni kiriting."
    : me.totp_required ? "Sozlamalarda TOTP majburiy qilingan, uni o'chirib bo'lmaydi."
      : "Har kirishda paroldan keyin kod so'raladi. O'chirish uchun hozirgi kodni kiriting.";
  $("totp-new").hidden = on;
  form.querySelector("label").hidden = form.code.disabled = on && me.totp_required;
  $("totp-submit").hidden = on && me.totp_required;
  $("totp-submit").textContent = on ? "TOTP ni o'chirish" : "Yoqish";
  $("totp-submit").className = on ? "danger" : "primary";
  $("totp-close").hidden = forced;
  $("totp-logout").hidden = !forced;
  try {
    if (!on) {
      const data = await api("/api/totp/start", {});
      drawQr(data.qr);
      $("totp-secret").textContent = data.secret.match(/.{1,4}/g).join(" ");
    }
    if (!$("totp").open) $("totp").showModal();
  } catch (error) {
    if (forced) showLogin(error.message);
    else notice(error.message, true);
  }
}

$("totp-open").addEventListener("click", openTotp);
$("totp").addEventListener("cancel", (event) => { if (me && me.needs_totp) event.preventDefault(); });
$("totp").addEventListener("close", () => {
  $("totp-secret").textContent = "";
  $("totp-qr").width = 0;
});
$("totp-logout").addEventListener("click", () => $("logout").click());
$("totp-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.target;
  setError(form, "");
  busy($("totp-submit"), async () => {
    const forced = me.needs_totp;
    const on = me.totp_enabled;
    try {
      me = await api(on ? "/api/totp/disable" : "/api/totp/enable", { code: form.code.value });
      $("totp").close();
      if (forced) showApp(me);
      notice(on ? "TOTP o'chirildi." : "TOTP yoqildi. Keyingi kirishda paroldan keyin kod so'raladi.");
    } catch (error) {
      form.code.value = "";
      setError(form, error.message);
    }
  });
});

document.querySelectorAll("[data-close]").forEach((button) =>
  button.addEventListener("click", () => button.closest("dialog").close()));

// Yaratish oynasi yopilganda parol sahifada qolmasin.
$("create").addEventListener("close", () => $("create-form").reset());

fetch("/api/me").then(async (r) => {
  if (r.status === 503) location.replace("/setup"); // sozlanmagan yoki qulflangan
  else if (r.ok) showApp(await r.json());
  else showLogin("");
}).catch(() => showLogin("Panel serveri javob bermayapti."));
