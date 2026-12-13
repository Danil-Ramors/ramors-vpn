const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { getCurrentWindow } = window.__TAURI__.window;

const appWindow = getCurrentWindow();

const state = {
  settings: null,
  vpnStatus: { state: "disconnected", ip: null, server: null, group: null, connected_at: null, error: null },
  selectedGroup: "team",
  effectiveServer: "ramors-vpn.duckdns.org:8443",
  effectiveDeskUrl: "http://desk.ramors.ru",
  appVersion: "1.0.0",
  timerHandle: null,
  logs: [],
};

const $ = (sel) => document.querySelector(sel);

function setTheme(theme) {
  const mode = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", mode);
  $("#icon-sun").classList.toggle("hidden", mode === "light");
  $("#icon-moon").classList.toggle("hidden", mode === "dark");
}

function showError(msg) {
  const box = $("#error-box");
  if (!msg) {
    box.classList.add("hidden");
    box.textContent = "";
  } else {
    box.textContent = msg;
    box.classList.remove("hidden");
  }
}

function formatDuration(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const r = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${r}`;
}

function updateTimer() {
  const st = state.vpnStatus;
  if (st.state === "connected" && st.connected_at) {
    const nowSec = Math.floor(Date.now() / 1000);
    $("#metric-timer").textContent = formatDuration(nowSec - st.connected_at);
  } else {
    $("#metric-timer").textContent = "00:00:00";
  }
}

function applyVpnStatus(st) {
  state.vpnStatus = st;
  const powerBtn = $("#btn-power");
  const title = $("#status-title");
  const dot = $("#brand-dot");
  const deskBtn = $("#btn-open-desk");

  powerBtn.className = `power-btn ${st.state}`;
  title.className = `status-title ${st.state}`;
  dot.className = `brand-dot ${st.state}`;
  deskBtn.classList.toggle("ready", st.state === "connected");

  if (st.state === "connected") {
    title.textContent = "Подключено";
    showError("");
  } else if (st.state === "connecting") {
    title.textContent = "Подключение...";
    showError("");
  } else if (st.state === "error") {
    title.textContent = "Ошибка";
    showError(st.error || "Ошибка подключения.");
  } else {
    title.textContent = "Отключено";
    showError("");
  }

  $("#status-sub").textContent = st.server || state.effectiveServer;
  $("#metric-ip").textContent = st.ip || "—";

  const inputsDisabled = st.state === "connecting" || st.state === "connected";
  $("#input-user").disabled = inputsDisabled;
  $("#input-pass").disabled = inputsDisabled;
  $("#input-otp").disabled = inputsDisabled;
  document.querySelectorAll("#group-tabs .seg-btn").forEach((b) => {
    b.disabled = inputsDisabled;
  });

  if (state.timerHandle) {
    clearInterval(state.timerHandle);
    state.timerHandle = null;
  }
  updateTimer();
  if (st.state === "connected") {
    state.timerHandle = setInterval(updateTimer, 1000);
  }
}

function selectGroup(group, loadPass = true) {
  state.selectedGroup = group;
  document.querySelectorAll("#group-tabs .seg-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.group === group);
  });
  $("#field-otp").classList.toggle("hidden", group !== "admins");

  if (loadPass && $("#chk-remember").checked) {
    const user = $("#input-user").value.trim();
    if (user) {
      invoke("get_saved_password", { group, username: user })
        .then((pwd) => {
          if (pwd) $("#input-pass").value = pwd;
        })
        .catch(() => {});
    }
  }
}

function renderGroupTabs(groups, activeGroup) {
  const list = Array.isArray(groups) && groups.length ? groups : ["team", "admins"];
  const wrap = $("#group-tabs");
  wrap.innerHTML = "";
  list.forEach((g) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "seg-btn";
    btn.dataset.group = g;
    btn.textContent = g === "team" ? "Team" : g === "admins" ? "Admins" : g;
    btn.addEventListener("click", () => selectGroup(g, true));
    wrap.appendChild(btn);
  });
  const chosen = list.includes(activeGroup) ? activeGroup : list[0];
  selectGroup(chosen, false);
}

function renderSettingsUI() {
  const s = state.settings;
  if (!s) return;
  $("#remote-server-val").textContent = s.cached_remote?.server || "—";
  $("#remote-desk-val").textContent = s.cached_remote?.desk_url || "—";
  $("#chk-custom-server").checked = !!s.use_custom_server;
  $("#custom-server-fields").classList.toggle("hidden", !s.use_custom_server);
  $("#input-custom-server").value = s.custom_server || "";
  $("#input-custom-desk").value = s.custom_desk_url || "";
  $("#input-custom-pin").value = s.custom_cert_pin || "";
  $("#chk-autoconnect").checked = !!s.auto_connect;
  $("#settings-update-status").textContent = `Установлена версия v${state.appVersion}`;
}

function renderNotice(notice) {
  const el = $("#banner-notice");
  if (notice && notice.trim()) {
    el.textContent = notice.trim();
    el.classList.remove("hidden");
  } else {
    el.classList.add("hidden");
  }
}

function renderLogs() {
  const box = $("#logs-box");
  if (!state.logs.length) {
    box.textContent = "Журнал пуст.";
    return;
  }
  box.textContent = state.logs.join("\n");
  box.scrollTop = box.scrollHeight;
}

async function handleToggleVpn() {
  if (state.vpnStatus.state === "connected" || state.vpnStatus.state === "connecting") {
    await invoke("disconnect_vpn");
    return;
  }

  const username = $("#input-user").value.trim();
  const password = $("#input-pass").value;
  const otp = $("#input-otp").value.trim();
  const remember = $("#chk-remember").checked;

  if (!username || !password) {
    showError("Введите логин и пароль.");
    return;
  }

  showError("");
  try {
    await invoke("connect_vpn", {
      group: state.selectedGroup,
      username,
      password,
      otp: otp || null,
      remember,
    });
  } catch (err) {
    showError(String(err));
  }
}

async function runUpdateCheck(manual = false) {
  if (manual) {
    $("#settings-update-status").textContent = "Проверка обновлений...";
  }
  try {
    const res = await invoke("check_update");
    if (res.available) {
      $("#update-text").textContent = `Доступна версия v${res.version}`;
      $("#banner-update").classList.remove("hidden");
      $("#settings-update-status").textContent = `Найдена новая версия v${res.version}`;
    } else if (manual) {
      $("#settings-update-status").textContent = `Установлена последняя версия (v${state.appVersion})`;
    }
  } catch (err) {
    if (manual) {
      $("#settings-update-status").textContent = `Не удалось проверить: ${err}`;
    }
  }
}

async function boot() {
  $("#btn-minimize").addEventListener("click", () => appWindow.minimize());
  $("#btn-close").addEventListener("click", () => appWindow.hide());

  $("#btn-theme").addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    setTheme(next);
    if (state.settings) {
      state.settings.theme = next;
      await invoke("update_settings", { settings: state.settings }).catch(() => {});
    }
  });

  $("#btn-settings").addEventListener("click", async () => {
    renderSettingsUI();
    state.logs = await invoke("get_vpn_logs").catch(() => []);
    renderLogs();
    $("#view-settings").classList.remove("hidden");
  });
  $("#btn-back").addEventListener("click", () => {
    $("#view-settings").classList.add("hidden");
  });

  $("#chk-custom-server").addEventListener("change", (e) => {
    $("#custom-server-fields").classList.toggle("hidden", !e.target.checked);
  });

  $("#btn-save-settings").addEventListener("click", async () => {
    if (!state.settings) return;
    state.settings.use_custom_server = $("#chk-custom-server").checked;
    state.settings.custom_server = $("#input-custom-server").value.trim();
    state.settings.custom_desk_url = $("#input-custom-desk").value.trim();
    state.settings.custom_cert_pin = $("#input-custom-pin").value.trim();
    state.settings.auto_connect = $("#chk-autoconnect").checked;

    try {
      state.settings = await invoke("update_settings", { settings: state.settings });
      state.effectiveServer =
        state.settings.use_custom_server && state.settings.custom_server
          ? state.settings.custom_server
          : state.settings.cached_remote.server;
      $("#status-sub").textContent = state.vpnStatus.server || state.effectiveServer;
      $("#view-settings").classList.add("hidden");
    } catch (err) {
      showError(String(err));
    }
  });

  $("#btn-refresh-config").addEventListener("click", async () => {
    const btn = $("#btn-refresh-config");
    btn.textContent = "...";
    try {
      const remote = await invoke("refresh_remote_config");
      state.settings.cached_remote = remote;
      renderSettingsUI();
      renderGroupTabs(remote.groups, state.selectedGroup);
      renderNotice(remote.notice);
      if (!state.settings.use_custom_server) {
        state.effectiveServer = remote.server;
        $("#status-sub").textContent = state.vpnStatus.server || state.effectiveServer;
      }
      $("#meta-config-status").textContent = "Конфиг: обновлён с GitHub";
    } catch (err) {
      $("#meta-config-status").textContent = "Конфиг: оффлайн (кэш)";
      showError(String(err));
    } finally {
      btn.textContent = "Обновить";
    }
  });

  $("#btn-power").addEventListener("click", handleToggleVpn);
  $("#vpn-form").addEventListener("submit", (e) => {
    e.preventDefault();
    handleToggleVpn();
  });

  $("#btn-toggle-pass").addEventListener("click", () => {
    const inp = $("#input-pass");
    inp.type = inp.type === "password" ? "text" : "password";
  });

  $("#input-user").addEventListener("blur", () => {
    if ($("#chk-remember").checked) {
      const user = $("#input-user").value.trim();
      if (user && !$("#input-pass").value) {
        invoke("get_saved_password", { group: state.selectedGroup, username: user })
          .then((pwd) => {
            if (pwd) $("#input-pass").value = pwd;
          })
          .catch(() => {});
      }
    }
  });

  $("#btn-open-desk").addEventListener("click", () => {
    invoke("open_desk").catch((err) => showError(String(err)));
  });

  $("#btn-copy-logs").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.logs.join("\n"));
      $("#btn-copy-logs").textContent = "Скопировано";
      setTimeout(() => ($("#btn-copy-logs").textContent = "Копировать"), 1500);
    } catch (_) {}
  });
  $("#btn-clear-logs").addEventListener("click", async () => {
    await invoke("clear_vpn_logs").catch(() => {});
    state.logs = [];
    renderLogs();
  });

  $("#btn-check-update").addEventListener("click", () => runUpdateCheck(true));
  $("#btn-install-update").addEventListener("click", async () => {
    const btn = $("#btn-install-update");
    btn.disabled = true;
    btn.textContent = "Загрузка...";
    try {
      await invoke("install_update");
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Обновить";
      showError(String(err));
    }
  });

  await listen("vpn-status", (event) => {
    applyVpnStatus(event.payload);
  });
  await listen("vpn-log", (event) => {
    state.logs.push(event.payload);
    if (state.logs.length > 300) state.logs.shift();
    if (!$("#view-settings").classList.contains("hidden")) {
      renderLogs();
    }
  });

  try {
    const data = await invoke("init_app");
    state.settings = data.settings;
    state.effectiveServer = data.effective_server;
    state.effectiveDeskUrl = data.effective_desk_url;
    state.appVersion = data.app_version;

    setTheme(data.settings.theme);
    $("#meta-version").textContent = `v${data.app_version}`;
    $("#meta-config-status").textContent = data.remote_synced
      ? "Конфиг: GitHub OK"
      : "Конфиг: локальный кэш";

    renderGroupTabs(data.settings.cached_remote?.groups, data.settings.selected_group);
    renderNotice(data.settings.cached_remote?.notice);

    $("#input-user").value = data.settings.last_username || "";
    $("#input-pass").value = data.saved_password || "";
    $("#chk-remember").checked = !!data.settings.remember_credentials;

    applyVpnStatus(data.vpn_status);

    setTimeout(() => runUpdateCheck(false), 2500);

    if (
      data.settings.auto_connect &&
      data.vpn_status.state === "disconnected" &&
      data.settings.last_username &&
      data.saved_password
    ) {
      handleToggleVpn();
    }
  } catch (err) {
    showError(`Ошибка инициализации: ${err}`);
  }
}

window.addEventListener("DOMContentLoaded", boot);
