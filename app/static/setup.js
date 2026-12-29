"use strict";
const $ = (id) => document.getElementById(id);
const openForm = $("open-form");
const form = $("settings-form");
const LISTS = ["dc_hosts", "managed_ous"];
const NUMBERS = ["idle_minutes", "max_hours", "login_attempts", "api_rate"];
const TEXTS = ["domain", "panel_host", "admin_group", "upn_suffix", "service_user", "viewer_group", "totp"];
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

function showAuth() {
  const auth = form.elements.auth.value;
  const first = token === null;
  form.querySelectorAll("[data-auth]").forEach((part) => { part.hidden = part.dataset.auth !== auth; });
  const byKeytab = auth === "keytab";
  form.panel_host.required = form.admin_group.required = byKeytab;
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
