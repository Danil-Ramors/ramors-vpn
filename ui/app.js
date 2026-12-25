const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

const tauriCore = window.__TAURI__?.core;
const tauriEvent = window.__TAURI__?.event;
const tauriWindow = window.__TAURI__?.window;

const invoke = (cmd, args = {}) => {
  if (!tauriCore) return Promise.reject(new Error("Tauri API недоступен"));
  return tauriCore.invoke(cmd, args);
};

const appState = {
  version: "1.1.0",
  config: {
    server: "ramors-vpn.duckdns.org:8443",
    desk_url: "https://desk.ramors.ru",
    admin_panel_url: "https://vpn.ramors.ru",
    dns_server: "192.168.31.55",
    dns_domains: ["ramors.ru", "metsukidev.ru"],
    notice: "",
  },
  configSource: "Встроенный",
  prefs: {
    theme: "dark",
    last_group: "team",
    last_user_team: "",
    last_user_admins: "",
    remember_password: true,
    minimize_to_tray: true,
    custom_server: "",
    custom_dns: "",
  },
  status: {
    state: "disconnected",
    vpn_ip: "",
    server: "",
    group: "team",
    username: "",
    tunnel: "OpenConnect · Wintun",
    dns_server: "192.168.31.55",
    dns_applied: false,
    connected_at: null,
    last_error: "",
  },
  timerHandle: null,
};

function esc(v) {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function showToast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.style.borderColor = isErr ? "rgba(220,90,90,0.5)" : "rgba(198,188,176,0.45)";
  t.classList.remove("hidden");
  clearTimeout(showToast._tm);
  showToast._tm = setTimeout(() => t.classList.add("hidden"), 2800);
}

function activeServer() {
  return (appState.prefs.custom_server || "").trim() || appState.config.server;
}

function activeDns() {
  return (appState.prefs.custom_dns || "").trim() || appState.config.dns_server || "192.168.31.55";
}

function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  appState.prefs.theme = t;
  document.documentElement.setAttribute("data-theme", t);
  $$("#theme-seg .g-btn").forEach((b) => b.classList.toggle("active", b.dataset.themeVal === t));
}

function switchTab(tabId) {
  $$("#sb-nav .nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabId));
  $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabId}`));
}

function formatDuration(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const r = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${r}`;
}

function appendLogLine(line) {
  const box = $("#log-box");
  const div = document.createElement("div");
  div.className = "log-line";
  if (/error|fail|ошибк|предупрежд|denied|invalid/i.test(line)) div.classList.add("log-err");
  else if (/connected|применён|nrpt|ok|dtls/i.test(line)) div.classList.add("log-ok");
  div.textContent = line;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

async function selectGroup(grp) {
  const g = grp === "admins" ? "admins" : "team";
  appState.prefs.last_group = g;
  $$("#group-seg .g-btn").forEach((b) => b.classList.toggle("active", b.dataset.group === g));
  $("#sb-open-admin").classList.toggle("hidden", g !== "admins");
  $("#btn-open-admin").classList.toggle("hidden", g !== "admins");
  $("#mc-group").textContent = g;

  const savedUser = g === "admins" ? appState.prefs.last_user_admins : appState.prefs.last_user_team;
  $("#inp-user").value = savedUser || "";
  $("#inp-pass").value = "";
  if (savedUser) {
    try {
      const pw = await invoke("load_saved_password", { group: g, username: savedUser });
      if (pw) $("#inp-pass").value = pw;
    } catch (_) {}
  }
  updateFooter();
}

function updateFooter() {
  const grp = appState.prefs.last_group || "team";
  const usr = $("#inp-user").value.trim() || "не указан";
  $("#foot-left").textContent = `Пользователь: ${usr} (${grp}) · Конфиг: ${appState.configSource}`;
  $("#foot-right").textContent = `RAMORS VPN · v${appState.version}`;
  $("#sb-version").textContent = `v${appState.version}`;
}

function renderStatus() {
  const st = appState.status;
  const orb = $("#btn-power");
  const pill = $("#status-pill");
  const pillTxt = $("#status-pill-text");
  const errBox = $("#error-box");

  orb.classList.remove("is-connected", "is-connecting");
  pill.classList.remove("pill-on", "pill-wait", "pill-err", "pill-off");

  const isConn = st.state === "connected";
  const isBusy = st.state === "connecting" || st.state === "disconnecting";

  $("#creds-form").classList.toggle("hidden", isConn);
  $("#connected-actions").classList.toggle("hidden", !isConn);
  $$("#group-seg .g-btn").forEach((b) => { b.disabled = isConn || isBusy; });

  if (isConn) {
    orb.classList.add("is-connected");
    pill.classList.add("pill-on");
    pillTxt.textContent = "ПОДКЛЮЧЕНО";
    $("#hero-title").textContent = "Защищённое соединение активно";
    $("#strip-info").textContent = `VPN IP: ${st.vpn_ip || "выдан"} · ${st.server || activeServer()}`;
    $("#ca-ip").textContent = st.vpn_ip || "—";
    const dnsFailed = !st.dns_applied && !!st.last_error;
    $("#ca-dns").textContent = st.dns_applied ? `${st.dns_server} (NRPT OK)` : (dnsFailed ? "Не применён" : "Применяю NRPT...");
    $("#mc-dns-status").textContent = st.dns_applied ? "NRPT активен" : (dnsFailed ? "Ошибка" : "Настройка...");
    $("#mc-dns-status").className = st.dns_applied ? "mc-val ok" : "mc-val";
  } else if (isBusy) {
    orb.classList.add("is-connecting");
    pill.classList.add("pill-wait");
    pillTxt.textContent = st.state === "connecting" ? "ПОДКЛЮЧЕНИЕ" : "ОТКЛЮЧЕНИЕ";
    $("#hero-title").textContent = st.state === "connecting" ? "Установка туннеля..." : "Завершение сессии...";
    $("#hero-sub").textContent = activeServer();
    $("#strip-info").textContent = activeServer();
    $("#mc-dns-status").textContent = "Ожидание";
    $("#mc-dns-status").className = "mc-val";
  } else if (st.state === "error") {
    pill.classList.add("pill-err");
    pillTxt.textContent = "ОШИБКА";
    $("#hero-title").textContent = "Не удалось подключиться";
    $("#hero-sub").textContent = "Проверьте данные или откройте журнал";
    $("#strip-info").textContent = activeServer();
    $("#mc-dns-status").textContent = "Отключён";
    $("#mc-dns-status").className = "mc-val";
  } else {
    pill.classList.add("pill-off");
    pillTxt.textContent = "ОТКЛЮЧЕНО";
    $("#hero-title").textContent = "Готов к подключению";
    $("#hero-sub").textContent = "Нажмите на щит для запуска туннеля";
    $("#strip-info").textContent = activeServer();
    $("#mc-dns-status").textContent = "Ожидание";
    $("#mc-dns-status").className = "mc-val";
  }

  $("#proto-badge").textContent = st.tunnel || "OpenConnect · Wintun";
  $("#mc-server").textContent = st.server || activeServer();
  $("#mc-proto").textContent = st.tunnel || "OpenConnect";
  $("#mc-dns-ip").textContent = st.dns_server || activeDns();
  $("#mc-dns-zone").textContent = (appState.config.dns_domains || ["ramors.ru", "metsukidev.ru"]).map((d) => `*.${d}`).join(", ");

  if (st.last_error) {
    errBox.textContent = st.last_error;
    errBox.classList.remove("hidden");
  } else {
    errBox.classList.add("hidden");
  }

  // Session timer
  clearInterval(appState.timerHandle);
  if (isConn && st.connected_at) {
    const tick = () => {
      const elapsed = Math.floor(Date.now() / 1000) - st.connected_at;
      const fmt = formatDuration(elapsed);
      $("#hero-sub").textContent = `В сети: ${fmt} · Группа: ${st.group || appState.prefs.last_group}`;
      $("#ca-timer").textContent = fmt;
    };
    tick();
    appState.timerHandle = setInterval(tick, 1000);
  }
  updateFooter();
}

async function handlePowerClick() {
  const s = appState.status.state;
  if (s === "connected" || s === "connecting") {
    await invoke("vpn_disconnect").catch((e) => showToast(String(e), true));
    return;
  }

  const group = appState.prefs.last_group || "team";
  const username = $("#inp-user").value.trim();
  const password = $("#inp-pass").value;
  const otp = $("#inp-otp").value.trim();
  const remember = $("#chk-remember").checked;

  if (!username || !password) {
    showToast("Введите логин и пароль VPN", true);
    $("#inp-user").focus();
    return;
  }

  // Persist prefs & password in Windows Credential Manager
  if (group === "admins") appState.prefs.last_user_admins = username;
  else appState.prefs.last_user_team = username;
  appState.prefs.remember_password = remember;

  await invoke("save_user_prefs", { prefs: appState.prefs }).catch(() => {});
  await invoke("save_saved_password", {
    group,
    username,
    password: remember ? password : "",
  }).catch(() => {});

  try {
    await invoke("vpn_connect", {
      req: {
        server: activeServer(),
        group,
        username,
        password,
        otp: otp || null,
        dns_server: activeDns(),
      },
    });
  } catch (e) {
    showToast(String(e), true);
  }
}

async function runDiagnostics() {
  const btn = $("#btn-run-diag");
  btn.disabled = true;
  btn.textContent = "Проверка...";
  try {
    const r = await invoke("diagnose_dns", { dnsOverride: activeDns(), host: "desk.ramors.ru" });
    const rows = [
      ["#dg-adapter", r.adapter_ok, r.adapter_info],
      ["#dg-nrpt", r.nrpt_ok, r.nrpt_info],
      ["#dg-direct", r.direct_dns_ok, r.direct_dns_info],
      ["#dg-system", r.system_dns_ok, r.system_dns_info],
      ["#dg-tcp", r.desk_tcp_ok, r.desk_tcp_info],
    ];
    for (const [sel, ok, text] of rows) {
      const el = $(sel);
      el.textContent = text;
      const dot = el.closest(".diag-row")?.querySelector(".d-dot");
      if (dot) dot.className = `d-dot ${ok ? "ok" : "err"}`;
    }
    const labels = {
      "#dg-adapter": "адаптер туннеля",
      "#dg-nrpt": "правила NRPT",
      "#dg-direct": "DNS-сервер (напрямую)",
      "#dg-system": "системный DNS",
      "#dg-tcp": "доска (TCP 80)",
    };
    const failed = rows.filter(([, ok]) => !ok).map(([sel]) => labels[sel]);
    if (r.system_dns_ok && r.desk_tcp_ok) {
      showToast("DNS и доска работают!");
    } else {
      const hint = r.adapter_ok ? "" : " — VPN подключён?";
      showToast(`Не прошло: ${failed.join(", ")}${hint}. Подробности ниже`, true);
    }
  } catch (e) {
    showToast(String(e), true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Запустить проверку";
  }
}

async function reapplyDnsNow() {
  try {
    const msg = await invoke("reapply_dns", { dnsOverride: activeDns() });
    showToast("DNS / NRPT применён и кэш очищен");
    appendLogLine(`[UI] ${msg}`);
  } catch (e) {
    showToast(String(e), true);
  }
}

async function repairNetworkNow() {
  const btn = $("#btn-repair-net");
  btn.disabled = true;
  try {
    const msg = await invoke("repair_network");
    showToast("Сеть очищена — можно подключаться заново");
    appendLogLine(`[UI] ${msg}`);
  } catch (e) {
    showToast(String(e), true);
  } finally {
    btn.disabled = false;
  }
}

async function checkUpdates(silent = true) {
  try {
    const upd = await invoke("check_app_update");
    if (upd.available) {
      $("#update-text").textContent = `Доступна новая версия RAMORS VPN v${upd.version}`;
      $("#update-bar").classList.remove("hidden");
      $("#upd-status").textContent = `Найдена версия v${upd.version}`;
    } else if (!silent) {
      $("#upd-status").textContent = `Установлена актуальная версия v${appState.version}`;
      showToast("У вас последняя версия");
    }
  } catch (e) {
    if (!silent) showToast(`Проверка обновлений: ${e}`, true);
  }
}

async function boot() {
  // Titlebar controls
  $("#win-min").addEventListener("click", () => tauriWindow?.getCurrentWindow()?.minimize());
  $("#win-close").addEventListener("click", () => tauriWindow?.getCurrentWindow()?.close());

  // Navigation
  $("#sb-nav").addEventListener("click", (e) => {
    const b = e.target.closest("[data-tab]");
    if (b) switchTab(b.dataset.tab);
  });

  // Group switch
  $("#group-seg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-group]");
    if (b && !b.disabled) selectGroup(b.dataset.group);
  });

  // Theme switch
  $("#theme-seg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-theme-val]");
    if (b) applyTheme(b.dataset.themeVal);
  });

  // Password eye & 2FA toggle
  $("#btn-eye").addEventListener("click", () => {
    const inp = $("#inp-pass");
    inp.type = inp.type === "password" ? "text" : "password";
  });
  $("#btn-toggle-otp").addEventListener("click", () => {
    $("#otp-row").classList.toggle("hidden");
  });

  // Main actions
  $("#btn-power").addEventListener("click", handlePowerClick);
  $("#inp-pass").addEventListener("keydown", (e) => {
    if (e.key === "Enter") handlePowerClick();
  });

  // External links
  const openDesk = () => invoke("open_external_url", { url: appState.config.desk_url }).catch((e) => showToast(String(e), true));
  const openAdmin = () => invoke("open_external_url", { url: appState.config.admin_panel_url }).catch((e) => showToast(String(e), true));
  $("#sb-open-desk").addEventListener("click", openDesk);
  $("#btn-open-desk").addEventListener("click", openDesk);
  $("#sb-open-admin").addEventListener("click", openAdmin);
  $("#btn-open-admin").addEventListener("click", openAdmin);

  // Quick & Diagnostic actions
  $("#btn-quick-dns").addEventListener("click", reapplyDnsNow);
  $("#btn-reapply-dns").addEventListener("click", reapplyDnsNow);
  $("#btn-repair-net").addEventListener("click", repairNetworkNow);
  $("#btn-quick-diag").addEventListener("click", () => {
    switchTab("diag");
    runDiagnostics();
  });
  $("#btn-run-diag").addEventListener("click", runDiagnostics);

  // Logs
  $("#btn-copy-logs").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("#log-box").innerText);
      showToast("Журнал скопирован");
    } catch (_) {}
  });
  $("#btn-clear-logs").addEventListener("click", async () => {
    await invoke("clear_logs").catch(() => {});
    $("#log-box").innerHTML = "";
  });

  // Settings save
  $("#btn-save-settings").addEventListener("click", async () => {
    appState.prefs.minimize_to_tray = $("#set-tray").checked;
    appState.prefs.custom_server = $("#set-server").value.trim();
    appState.prefs.custom_dns = $("#set-dns").value.trim();
    try {
      await invoke("save_user_prefs", { prefs: appState.prefs });
      renderStatus();
      showToast("Настройки сохранены");
    } catch (e) {
      showToast(String(e), true);
    }
  });

  // Updater
  $("#btn-check-update").addEventListener("click", () => checkUpdates(false));
  $("#btn-install-update").addEventListener("click", async () => {
    const btn = $("#btn-install-update");
    btn.disabled = true;
    btn.textContent = "Загрузка...";
    try {
      await invoke("install_app_update");
    } catch (e) {
      showToast(`Ошибка обновления: ${e}`, true);
      btn.disabled = false;
      btn.textContent = "Обновить";
    }
  });

  // Listen to backend events
  if (tauriEvent) {
    await tauriEvent.listen("vpn-log", (ev) => appendLogLine(String(ev.payload)));
    await tauriEvent.listen("vpn-state", (ev) => {
      appState.status = ev.payload;
      renderStatus();
    });
  }

  // Bootstrap from Rust backend
  try {
    const data = await invoke("get_bootstrap");
    appState.version = data.version || "1.1.0";
    appState.config = data.config || appState.config;
    appState.configSource = data.config_source || "Встроенный";
    appState.prefs = { ...appState.prefs, ...(data.prefs || {}) };
    appState.status = data.status || appState.status;

    applyTheme(appState.prefs.theme);
    $("#chk-remember").checked = !!appState.prefs.remember_password;
    $("#set-tray").checked = !!appState.prefs.minimize_to_tray;
    $("#set-server").value = appState.prefs.custom_server || "";
    $("#set-dns").value = appState.prefs.custom_dns || "";

    if (appState.config.notice && appState.config.notice.trim()) {
      $("#notice-bar").textContent = appState.config.notice.trim();
      $("#notice-bar").classList.remove("hidden");
    }

    $("#log-box").innerHTML = "";
    (data.logs || []).forEach(appendLogLine);

    await selectGroup(appState.prefs.last_group);
    renderStatus();
    checkUpdates(true);
  } catch (e) {
    renderStatus();
    appendLogLine(`[UI] ${e}`);
  }
}

window.addEventListener("DOMContentLoaded", boot);
