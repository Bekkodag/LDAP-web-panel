"use strict";
const $ = (id) => document.getElementById(id);
const openForm = $("open-form");
const form = $("settings-form");
const LISTS = ["dc_hosts"];
const KINDS = { ou: "OU", container: "Papka", group: "Guruh", user: "User" };
const TITLES = { admins: "Superadminlarni tanlang", viewers: "Kuzatuvchilarni tanlang", managed_ous: "Panel boshqaradigan OU larni tanlang" };
// Tanlanganlar: { guid, kind, name, dn }. Nomi bilan berilgan guruhda (setup-ad.ps1 yaratgani) guid yo'q.
const chosen = { admins: [], viewers: [], managed_ous: [] };
const NUMBERS = ["idle_minutes", "max_hours", "login_attempts", "api_rate"];
const TEXTS = ["domain", "panel_host", "upn_suffix", "service_user", "totp"];
let token = null; // null bo'lsa, birinchi sozlash

function setError(root, message) {
  const box = root.querySelector(".error");
  box.textContent = message || "";
  box.hidden = !message;
}

async function api(path, body) {
  let response;
  try {
    response = await fetch(path, body && {
      method: "POST", headers: { "Content-Type": "application/json", "X-Setup-Token": token || "" }, body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Panel serveri javob bermayapti.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Xato: ${response.status}`);
  return data;
}

async function busy(root, text, work) {
  const button = root.querySelector("button.primary");
  const label = button.textContent;
  button.disabled = true;
  button.textContent = text;
  setError(root, "");
  try {
    await work();
  } catch (error) {
    setError(root, error.message);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

const firstName = (dn) => {
  const part = dn.match(/^[^=]+=((?:\\.|[^,\\])*)/);
  return part ? part[1].replace(/\\([^0-9A-Fa-f])/g, "$1") : dn;
};

// Bitta obyektmi: guid, DN yoki (nomi bilan berilgan guruhda) login bo'yicha
function same(a, b) {
  if (a.guid && b.guid) return a.guid === b.guid;
  if (a.dn && b.dn) return a.dn.toLowerCase() === b.dn.toLowerCase();
  const names = (x) => [x.login, x.name].filter(Boolean).map((n) => n.toLowerCase());
  return a.kind === "group" && b.kind === "group" && names(a).some((n) => names(b).includes(n));
}

function showChips(field) {
  const items = chosen[field].map((item) => {
    const remove = el("button", { type: "button", textContent: "✕", ariaLabel: `${item.name}: olib tashlash` });
    remove.addEventListener("click", () => {
      chosen[field] = chosen[field].filter((c) => c !== item);
      showChips(field);
    });
    return el("li", { title: item.dn }, el("span", { className: "muted", textContent: KINDS[item.kind] }), ` ${item.name} `, remove);
  });
  $(`chips-${field}`).replaceChildren(...(items.length ? items : [el("li", { className: "muted", textContent: "Tanlanmagan" })]));
}

// --- Tanlash oynasi ---

let picking = null; // { field, picked }

async function browse(extra) {
  const keytab = form.keytab.files[0] ? await fileBase64(form.keytab.files[0]) : null;
  return api("/api/setup/browse", {
    code: form.code.value, keytab, service_password: form.service_password.value || null,
    values: {
      auth: form.elements.auth.value, domain: form.domain.value, service_user: form.service_user.value,
      dc_hosts: form.dc_hosts.value.split("\n").map((v) => v.trim()).filter(Boolean),
    },
    ...extra,
  });
}

function countPicked() {
  const names = picking.picked.map((p) => p.name).join(", ");
  $("picker-count").textContent = names ? `Tanlandi: ${names}` : "Hali hech narsa tanlanmadi.";
}

function pickBox(item) {
  const box = el("input", { type: "checkbox", checked: picking.picked.some((p) => same(p, item)) });
  box.item = item;
  box.addEventListener("change", () => {
    picking.picked = picking.picked.filter((p) => !same(p, item));
    if (box.checked) picking.picked.push({ guid: item.guid, kind: item.kind, name: item.name, dn: item.dn });
    // bitta obyekt qidiruvda ham, daraxtda ham ko'rinishi mumkin
    $("picker").querySelectorAll("input[type=checkbox]").forEach((b) => { if (same(b.item, item)) b.checked = box.checked; });
    coverChildren();
    countPicked();
  });
  const login = item.login && item.login !== item.name ? ` (${item.login})` : "";
  return el("label", { className: "check", title: item.dn }, box, item.name + login,
    el("small", { className: "muted", textContent: KINDS[item.kind] + (item.disabled ? ", disabled" : "") }));
}

// OU tanlansa, uning ichidagilar ham kiradi: ular alohida tanlanmaydi.
function coverChildren() {
  $("picker-tree").querySelectorAll("input[type=checkbox]").forEach((b) => {
    let above = b.closest("li").parentElement.closest("li");
    let covered = false;
    while (above) {
      const box = above.querySelector(":scope > .node input");
      covered = covered || Boolean(box && box.checked && !box.disabled);
      above = above.parentElement.closest("li");
    }
    b.disabled = covered;
    if (covered) b.checked = true;
    else b.checked = picking.picked.some((p) => same(p, b.item));
  });
}

function pickerNode(item) {
  const people = picking.field !== "managed_ous";
  const branch = el("ul", { hidden: true }, ...item.children.map(pickerNode));
  const canOpen = people || item.children.length > 0;
  const twist = el("button", { type: "button", className: "twist", textContent: canOpen ? "▸" : "", disabled: !canOpen, ariaLabel: `${item.name}: ochish`, ariaExpanded: "false" });
  let loaded = !people;
  twist.addEventListener("click", async () => {
    const open = branch.hidden;
    branch.hidden = !open;
    twist.textContent = open ? "▾" : "▸";
    twist.ariaExpanded = String(open);
    if (!open || loaded) return;
    loaded = true;
    const wait = el("li", { className: "muted", textContent: "Yuklanmoqda…" });
    branch.append(wait);
    try {
      const data = await browse({ dn: item.dn });
      wait.replaceWith(...data.items.map((i) => el("li", {}, pickLeaf(i))));
      if (data.truncated) branch.append(el("li", { className: "muted", textContent: "Ro'yxat to'liq emas, qidiruvdan foydalaning." }));
      if (!branch.children.length) branch.append(el("li", { className: "muted", textContent: "Bo'sh" }));
      coverChildren();
    } catch (error) {
      loaded = false;
      wait.textContent = error.message;
      wait.className = "error";
    }
  });
  return el("li", {}, el("div", { className: "node" }, twist, pickBox(item)), branch);
}

const pickLeaf = (item) => el("div", { className: "node leaf" }, pickBox(item));

document.querySelectorAll("[data-pick]").forEach((button) => button.addEventListener("click", async () => {
  const field = button.dataset.pick;
  setError(form, "");
  if (!form.domain.value.trim() || !form.dc_hosts.value.trim()) {
    setError(form, "Avval AD domeni va DC nomini kiriting.");
    return;
  }
  const label = button.textContent;
  button.disabled = true;
  button.textContent = "AD ga ulanmoqda…";
  try {
    const data = await browse({});
    picking = { field, picked: [...chosen[field]] };
    $("picker-title").textContent = TITLES[field];
    $("picker-search").hidden = field === "managed_ous";
    $("picker-search").reset();
    $("picker-found").replaceChildren();
    $("picker-status").textContent = field === "managed_ous" ? "Ichidagi OU lar ham kiradi." : "User va guruhlarni ko'rish uchun OU ni oching yoki qidiring.";
    $("picker-tree").replaceChildren(...data.items.map(pickerNode));
    coverChildren();
    countPicked();
    $("picker").showModal();
  } catch (error) {
    setError(form, error.message);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}));

$("picker-search").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  button.disabled = true;
  try {
    const data = await browse({ text: event.target.elements.text.value.trim() });
    $("picker-found").replaceChildren(...data.items.map((i) => el("li", {}, pickLeaf(i))));
    $("picker-status").textContent = !data.items.length ? "Hech narsa topilmadi." : data.truncated ? "Ro'yxat to'liq emas, aniqroq qidiring." : `Topildi: ${data.items.length}`;
  } catch (error) {
    $("picker-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("picker-ok").addEventListener("click", () => {
  // tanlangan OU ichidagi OU lar ortiqcha
  const inside = (a, b) => a.dn && b.dn && a !== b && ["ou", "container"].includes(b.kind) && a.dn.toLowerCase().endsWith("," + b.dn.toLowerCase());
  chosen[picking.field] = picking.picked.filter((a) => !picking.picked.some((b) => inside(a, b)));
  showChips(picking.field);
  $("picker").close();
});
for (const id of ["picker-close", "picker-cancel"]) $(id).addEventListener("click", () => $("picker").close());

function showAuth() {
  const auth = form.elements.auth.value;
  const first = token === null;
  form.querySelectorAll("[data-auth]").forEach((part) => { part.hidden = part.dataset.auth !== auth; });
  const byKeytab = auth === "keytab";
  form.panel_host.required = byKeytab;
  form.keytab.required = first && byKeytab;
  form.service_user.required = !byKeytab;
  form.service_password.required = first && !byKeytab;
  if (first) {
    $("settings-text").textContent = byKeytab
      ? "Avval DC da setup-ad.ps1 ni ishga tushiring, u yaratgan keytab faylini shu yerga yuklaysiz."
      : "DC da hech narsa tayyorlash shart emas: AD daraxtini ko'rish uchun oddiy domen akkaunti yetadi.";
  }
}

form.querySelectorAll("[name=auth]").forEach((radio) => radio.addEventListener("change", showAuth));

function showSettings(values) {
  const first = token === null;
  openForm.hidden = true;
  form.hidden = false;
  $("settings-title").textContent = first ? "Birinchi sozlash" : "Sozlamalar";
  $("settings-text").textContent = "Saqlangach, panelga kirganlar qayta login qiladi.";
  $("code-field").hidden = !first;
  form.code.required = first;
  form.elements.auth.value = values.auth || "keytab";
  $("password-hint").textContent = first ? "Master-parol bilan shifrlab saqlanadi." : "Bo'sh qoldirsangiz, hozirgisi qoladi.";
  $("keytab-hint").textContent = first ? "setup-ad.ps1 yaratgan adpanel.keytab." : "Bo'sh qoldirsangiz, hozirgisi qoladi.";
  $("master-legend").textContent = first ? "Master-parol" : "Master-parolni almashtirish";
  form.master.required = first;
  $("master-hint").textContent = first
    ? "Kamida 12 belgi. Hamma sozlama va keytab shu parol bilan shifrlanadi. Uni yo'qotsangiz, tiklab bo'lmaydi: panelni qaytadan sozlaysiz."
    : "Almashtirmasangiz, bo'sh qoldiring.";
  $("settings-back").hidden = first;
  for (const name of LISTS) form.elements[name].value = values[name].join("\n");
  for (const name of [...TEXTS, ...NUMBERS]) form.elements[name].value = values[name] ?? "";
  const named = (name) => (name ? [{ guid: "", kind: "group", name, dn: "" }] : []);
  chosen.admins = [...named(values.admin_group), ...(values.admins || [])];
  chosen.viewers = [...named(values.viewer_group), ...(values.viewers || [])];
  chosen.managed_ous = values.managed_ous.map((dn) => ({ guid: "", kind: "ou", name: firstName(dn), dn }));
  Object.keys(chosen).forEach(showChips);
  showAuth();
}

async function fileBase64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length > 100000) throw new Error("Bu keytab fayli emas: juda katta.");
  return btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (form.master.value !== form.master2.value) return setError(form, "Master-parollar bir xil emas.");
  busy(form, "AD bilan tekshirilmoqda…", async () => {
    const values = { auth: form.elements.auth.value };
    for (const name of LISTS) values[name] = form.elements[name].value.split("\n").map((v) => v.trim()).filter(Boolean);
    const byName = (field) => (chosen[field].find((c) => !c.guid) || { name: "" }).name;
    values.admin_group = byName("admins");
    values.viewer_group = byName("viewers");
    values.admins = chosen.admins.filter((c) => c.guid);
    values.viewers = chosen.viewers.filter((c) => c.guid);
    values.managed_ous = chosen.managed_ous.map((c) => c.dn);
    for (const name of TEXTS) values[name] = form.elements[name].value.trim();
    for (const name of NUMBERS) values[name] = Number(form.elements[name].value);
    const servicePassword = form.service_password.value || null;
    const keytab = form.keytab.files[0] ? await fileBase64(form.keytab.files[0]) : null;
    const force = form.force.checked;
    try {
      if (token === null) {
        await api("/api/setup/create", { code: form.code.value, master_password: form.master.value, values, keytab, service_password: servicePassword, force });
      } else {
        await api("/api/setup/save", { values, keytab, service_password: servicePassword, new_master_password: form.master.value || null, force });
      }
    } catch (error) {
      $("force-field").hidden = !error.message.startsWith("AD bilan tekshiruv");
      throw error;
    }
    form.reset();
    location.href = "/";
  });
  return undefined;
});

openForm.addEventListener("submit", (event) => {
  event.preventDefault();
  busy(openForm, "Ochilmoqda…", async () => {
    const password = openForm.master.value;
    openForm.master.value = "";
    const data = await api("/api/setup/open", { master_password: password });
    if (data.was_locked) {
      location.href = "/";
      return;
    }
    token = data.token;
    showSettings(data.values);
  });
});

api("/api/setup/state").then(({ state, defaults }) => {
  if (state === "setup") return showSettings(defaults);
  const locked = state === "locked";
  $("open-title").textContent = locked ? "Panel qulflangan" : "Sozlamalar";
  $("open-text").textContent = locked
    ? "Server qayta ishga tushgan. Panel va API master-parol kiritilgach ishlaydi."
    : "Sozlamalarni ko'rish va o'zgartirish uchun master-parolni kiriting.";
  $("open-back").hidden = locked;
  openForm.hidden = false;
  openForm.master.focus();
  return undefined;
}).catch((error) => {
  $("open-title").textContent = "Sozlamalar";
  openForm.hidden = false;
  setError(openForm, error.message);
});
