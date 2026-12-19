"use strict";
/* hap-gateway admin UI. No framework, no inline script, and API data only ever reaches the page through
   text nodes and DOM properties (never parsed as HTML), so a hostile accessory name cannot inject markup.
   Authentication is the HttpOnly session cookie set by /v1/auth/login: no credential ever lives in script. */
(() => {
  const UNITS = { celsius: "°C", fahrenheit: "°F", percentage: "%", seconds: " s", arcdegrees: "°", lux: " lux" };
  const LABELS = {
    heating_cooling_target: { 0: "Off", 1: "Heat", 2: "Cool", 3: "Auto" },
    heating_cooling_current: { 0: "Off", 1: "Heating", 2: "Cooling" },
    temperature_units: { 0: "Celsius", 1: "Fahrenheit" },
    fan_state_current: { 0: "Inactive", 1: "Idle", 2: "Blowing" },
    fan_state_target: { 0: "Manual", 1: "Auto" },
  };
  const ROLE_HELP = { admin: "everything, including accounts and API keys", operator: "read and change values", viewer: "read only" };

  const state = {
    me: null, // who we are: { name, role, scopes, ... } from /v1/auth/me
    tab: "accessories",
    accessories: [],
    index: new Map(), // "pairing/aid/iid" -> characteristic object (shared with the rendered rows)
    cells: new Map(), // same key -> { valueEl, inputEl }
    open: new Set(),
    newKey: null, // a just-created API key, shown once until dismissed
    focusKey: false, // move the focus to the new-key banner on the next Access render
    filter: "",
    mode: (() => { try { return localStorage.getItem("hapgw.mode") === "inspector" ? "inspector" : "controls"; } catch { return "controls"; } })(),
    sig: null, // signature of what the view shows, so polling does not rebuild an unchanged page
    showAll: false,
    timer: null,
    eventsAbort: null,
  };

  const $ = (sel, root = document) => root.querySelector(sel);
  const can = (scope) => !!state.me && state.me.scopes.includes(scope);
  const TABS = [
    { id: "accessories", label: "Accessories", show: () => can("accessories:read"), load: () => loadAccessories() },
    { id: "pairings", label: "Pairings", show: () => can("pairings:read"), load: () => loadPairings(), poll: 5000 },
    { id: "network", label: "Network", show: () => can("pairings:read"), load: () => loadNetwork(), poll: 4000 },
    { id: "access", label: "Access", show: () => can("admin"), load: () => loadAccess() },
    { id: "account", label: "Account", show: () => true, load: () => renderAccount() },
  ];

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k in el) el[k] = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
    return el;
  }

  /** A message that stays long enough to read, can be dismissed, and is paused while the pointer or focus is on it. */
  function toast(message, bad = false) {
    const root = $("#toasts");
    let timer = null;
    const t = h("div", { class: "toast" + (bad ? " bad" : "") });
    const close = () => { clearTimeout(timer); t.remove(); };
    const arm = () => { clearTimeout(timer); timer = setTimeout(close, bad ? 12000 : 6000); };
    t.append(h("span", {}, message), h("button", { type: "button", "aria-label": "Dismiss", onclick: close }, "×"));
    for (const ev of ["mouseenter", "focusin"]) t.addEventListener(ev, () => clearTimeout(timer));
    for (const ev of ["mouseleave", "focusout"]) t.addEventListener(ev, arm);
    while (root.children.length >= 4) root.firstElementChild.remove();
    root.append(t);
    arm();
  }

  async function api(method, path, body, { quiet401 = false } = {}) {
    const res = await fetch(path, {
      method,
      // The custom header is what lets the server accept a cookie-authenticated request that changes state.
      headers: { "X-Requested-With": "hap-gateway", ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401 && !quiet401) {
      sessionEnded();
      throw new Error("unauthorized");
    }
    if (res.status === 204) return null;
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      const err = new Error(data?.error?.message ?? data?.detail?.[0]?.msg ?? `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  const isAuthError = (e) => e.message === "unauthorized";
  const fmtTime = (iso, never = "—") => (iso ? new Date(iso).toLocaleString() : never);

  // ----------------------------------------------------------------------------- formatting

  const humanize = (type) => (/^[0-9A-F]{8}-/i.test(type) ? type : type.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()));

  function formatValue(ch) {
    if (!ch.readable) return "write-only";
    const v = ch.value;
    if (v === null || v === undefined) return "—";
    if (ch.format === "tlv8" || ch.format === "data") return "(binary)";
    const label = LABELS[ch.type]?.[v];
    if (label) return `${label} (${v})`;
    if (ch.format === "bool") return v ? "on" : "off";
    if (typeof v === "number") return `${Number.isInteger(v) ? v : Math.round(v * 100) / 100}${UNITS[ch.unit] ?? (ch.unit ? " " + ch.unit : "")}`;
    return String(v);
  }

  const slug = (name) => name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "device";
  const key = (pairing, aid, iid) => `${pairing}/${aid}/${iid}`;

  // ----------------------------------------------------------------------------- sign in / out

  function showAuth(mode, message) {
    stopEverything();
    $("#app").hidden = true;
    $("#auth").hidden = false;
    $("#login-form").hidden = mode !== "login";
    $("#setup-form").hidden = mode !== "setup";
    for (const id of ["login-error", "setup-error"]) { $("#" + id).hidden = true; }
    for (const dlg of document.querySelectorAll("dialog")) dlg.close(); // a modal left open would sit on top of the sign-in form
    for (const input of document.querySelectorAll("#auth input[data-reveal]")) { // a revealed password must not stay revealed
      input.type = "password";
      input.parentNode.querySelector(".reveal").setAttribute("aria-pressed", "false");
    }
    if (message) {
      const err = $(mode === "setup" ? "#setup-error" : "#login-error");
      err.textContent = message;
      err.hidden = false;
    }
    $(mode === "setup" ? "#setup-token" : "#login-user").focus();
  }

  function sessionEnded() {
    state.me = null;
    showAuth("login", "Your session has ended. Sign in again.");
  }

  async function boot() {
    let status;
    try { status = await (await fetch("/v1/auth/status")).json(); } catch { return showAuth("login", "Could not reach the gateway."); }
    if (status.setup_required) return showAuth("setup");
    try {
      state.me = await api("GET", "/v1/auth/me", undefined, { quiet401: true });
    } catch {
      return showAuth("login");
    }
    showApp();
  }

  async function signOut() {
    try { await api("POST", "/v1/auth/logout", undefined, { quiet401: true }); } catch { /* signing out anyway */ }
    state.me = null;
    showAuth("login");
  }

  function stopEverything() {
    clearInterval(state.timer);
    state.timer = null;
    state.eventsAbort?.abort();
    state.eventsAbort = null;
    state.newKey = null;
    setLive(false);
  }

  function showApp() {
    $("#auth").hidden = true;
    $("#app").hidden = false;
    $("#whoami").textContent = `${state.me.name} · ${state.me.role ?? state.me.kind}`;
    const tabs = TABS.filter((t) => t.show());
    $("#tabs").replaceChildren(...tabs.map((t) => h("button", { role: "tab", id: "tab-" + t.id, "data-tab": t.id, "aria-controls": "view", tabindex: "-1", onclick: () => switchTab(t.id) }, t.label)));
    // The live indicator only means something to someone who receives the events.
    $("#live").hidden = !can("accessories:read");
    if (can("accessories:read")) startEvents();
    switchTab(tabs.some((t) => t.id === state.tab) ? state.tab : tabs[0].id);
  }

  // ----------------------------------------------------------------------------- live events

  function setLive(on) {
    const el = $("#live");
    el.classList.toggle("on", on);
    $("span", el).textContent = on ? "live" : "offline";
  }

  async function startEvents() {
    const abort = new AbortController();
    state.eventsAbort = abort;
    let first = true;
    while (!abort.signal.aborted) {
      try {
        const res = await fetch("/v1/events", { signal: abort.signal });
        if (res.status === 401) return sessionEnded();
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setLive(true);
        if (!first && state.tab === "accessories") loadAccessories(); // catch up on what we missed
        first = false;
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            handleEvent(buf.slice(0, i));
            buf = buf.slice(i + 2);
          }
        }
      } catch (e) {
        if (abort.signal.aborted) return;
      }
      setLive(false);
      await new Promise((r) => setTimeout(r, 3000));
    }
  }

  function handleEvent(block) {
    let name = "message";
    let data = "";
    for (const line of block.split("\n")) {
      if (line.startsWith("event:")) name = line.slice(6).trim();
      else if (line.startsWith("data:")) data += line.slice(5).trim();
    }
    if (name !== "characteristic" || !data) return;
    try {
      const e = JSON.parse(data);
      applyValue(e.pairing, e.aid, e.iid, e.value);
    } catch { /* ignore a malformed event */ }
  }

  function applyValue(pairing, aid, iid, value) {
    const k = key(pairing, aid, iid);
    const ch = state.index.get(k);
    if (!ch) return;
    ch.value = value;
    const cell = state.cells.get(k);
    if (!cell) return;
    const el = cell.valueEl; // absent in the Controls view for a control that shows the value by itself
    if (el?.isConnected) {
      el.textContent = formatValue(ch);
      el.classList.remove("flash");
      void el.offsetWidth; // restart the animation
      el.classList.add("flash");
    } else if (!cell.inputEl?.isConnected) return;
    const input = cell.inputEl;
    if (input && document.activeElement !== input) {
      if (input.type === "checkbox") input.checked = !!value;
      else input.value = value ?? "";
      cell.sync?.(value);
    }
  }

  // ----------------------------------------------------------------------------- tabs

  function switchTab(name) {
    state.tab = name;
    state.sig = null;
    clearInterval(state.timer);
    state.timer = null;
    const tab = TABS.find((t) => t.id === name);
    for (const b of document.querySelectorAll("#tabs button")) {
      const on = b.dataset.tab === name;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1; // one tab stop for the whole tab list; arrow keys move inside it
    }
    $("#view").setAttribute("aria-labelledby", "tab-" + name);
    document.title = `${tab.label} · hap-gateway`;
    tab.load();
    if (tab.poll) state.timer = setInterval(tab.load, tab.poll);
  }

  const view = () => $("#view");

  /** Run fn, then put the focus back on the element with the same data-fk if fn rebuilt it. */
  function keepFocus(fn) {
    const fk = document.activeElement?.dataset?.fk;
    fn();
    if (fk) view().querySelector(`[data-fk="${CSS.escape(fk)}"]`)?.focus();
  }

  /** Replace the view, unless it already shows exactly this (same sig): a poll must not rebuild what the user is on. */
  function paint(sig, nodes) {
    if (sig != null && sig === state.sig) return;
    state.sig = sig ?? null;
    keepFocus(() => view().replaceChildren(...nodes.filter(Boolean)));
  }

  const sectionTitle = (text) => h("h2", { class: "sr-only" }, text);

  /** Name each cell after its column, so a narrow screen can show the table as a list of labelled cards. */
  function labelled(table) {
    const heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent);
    for (const row of table.querySelectorAll("tbody tr")) {
      [...row.children].forEach((td, i) => { if (heads[i]) td.dataset.label = heads[i]; });
    }
    table.classList.add("stack");
    return table;
  }

  /** Wrap a tab loader: a failure is shown in the view (with Retry) only if that tab is still the one on screen. */
  const guard = (tab, fn) => {
    const run = async () => {
      try { await fn(); } catch (e) {
        if (isAuthError(e) || state.tab !== tab) return;
        paint(`err:${e.message}`, [h("div", { class: "empty" },
          h("p", { class: "error" }, `Could not load: ${e.message}`),
          h("button", { "data-fk": "retry", onclick: run }, "Retry"))]);
      }
    };
    return run;
  };

  // ----------------------------------------------------------------------------- dialogs

  /** Lock the controls that started an action while it runs (no double submit) and mark them busy for assistive technology. */
  async function busy(controls, fn) {
    const list = [controls].flat().filter(Boolean);
    const had = document.activeElement;
    for (const c of list) { c.disabled = true; c.setAttribute("aria-busy", "true"); }
    try {
      return await fn();
    } finally {
      for (const c of list) { c.disabled = false; c.removeAttribute("aria-busy"); }
      // Disabling a control drops the focus to <body>: give it back, unless the action moved it somewhere on purpose.
      if (list.includes(had) && had.isConnected && document.activeElement === document.body) had.focus();
    }
  }

  /** Copy to the clipboard. navigator.clipboard needs HTTPS or localhost, and the gateway is often reached over plain HTTP on a LAN. */
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch { /* insecure context, or refused */ }
    const area = h("textarea", { readOnly: true, value: text, class: "sr-only" });
    document.body.append(area);
    area.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { /* not supported */ }
    area.remove();
    return ok;
  }

  /** Put a Show/Hide toggle next to a password input, so a long password can be checked before it is saved. */
  function withReveal(input) {
    input.dataset.reveal = "1";
    const toggle = h("button", { type: "button", class: "reveal", "aria-pressed": "false", "aria-label": "Show password", onclick: () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.setAttribute("aria-pressed", String(show));
    } }, "Show");
    const wrap = h("div", { class: "pw" });
    if (input.parentNode) input.replaceWith(wrap);
    wrap.append(input, toggle);
    return wrap;
  }

  /** Modal yes/no question: unlike confirm() it is styled, readable in context and does not freeze the page. Resolves to true or false. */
  function confirmDialog({ title, message, confirmLabel = "Confirm", danger = false }) {
    return new Promise((resolve) => {
      const cancel = h("button", { type: "button", onclick: () => dialog.close("") }, "Cancel");
      const dialog = h("dialog", { "aria-labelledby": "dlg-title" },
        h("form", { method: "dialog", onsubmit: (ev) => { ev.preventDefault(); dialog.close("yes"); } },
          h("h2", { id: "dlg-title", class: "dlg-title" }, title),
          message.split("\n\n").map((p) => h("p", {}, p)),
          h("div", { class: "buttons" }, cancel, h("button", { type: "submit", class: danger ? "danger-fill" : "primary" }, confirmLabel))));
      dialog.addEventListener("close", () => { resolve(dialog.returnValue === "yes"); dialog.remove(); });
      dialog.addEventListener("click", (ev) => { if (ev.target === dialog) dialog.close(""); }); // a click on the backdrop cancels
      document.body.append(dialog);
      dialog.showModal();
      cancel.focus(); // the safe answer is the one under the focus
    });
  }

  /** Modal password prompt (a native prompt() would show the password in clear). Resolves to the text or null. */
  function askPassword(title) {
    return new Promise((resolve) => {
      const pw = h("input", { type: "password", autocomplete: "new-password", minLength: 10, required: true, id: "dlg-pw" });
      const again = h("input", { type: "password", autocomplete: "new-password", minLength: 10, required: true, id: "dlg-pw2" });
      const error = h("p", { class: "error", hidden: true, role: "alert" });
      const dialog = h("dialog", {},
        h("form", { method: "dialog", onsubmit: (ev) => {
          ev.preventDefault();
          if (pw.value !== again.value) { error.textContent = "The two passwords differ."; error.hidden = false; return; }
          dialog.close(pw.value);
        } },
          h("h2", { class: "dlg-title" }, title),
          h("label", { for: "dlg-pw" }, "New password (10 characters or more)"), withReveal(pw),
          h("label", { for: "dlg-pw2" }, "Repeat it"), withReveal(again), error,
          h("div", { class: "buttons" },
            h("button", { type: "button", onclick: () => dialog.close("") }, "Cancel"),
            h("button", { type: "submit", class: "primary" }, "Save"))));
      dialog.addEventListener("close", () => { resolve(dialog.returnValue || null); dialog.remove(); });
      document.body.append(dialog);
      dialog.showModal();
      pw.focus();
    });
  }

  // ----------------------------------------------------------------------------- network

  const loadNetwork = guard("network", async () => {
    const items = await api("GET", "/v1/discovery");
    if (state.tab !== "network") return;
    if (!items.length) {
      paint("empty", [sectionTitle("Network"), h("p", { class: "empty" }, "No HomeKit accessory announced on the network yet. If the gateway runs in a container, it needs host networking to see multicast DNS.")]);
      return;
    }
    const rows = items.map((d) => {
      let badge;
      let hint = null;
      let action = null;
      if (d.pairing) badge = h("span", { class: "badge ok" }, `Managed as ${d.pairing}`);
      else if (!d.paired_to_a_controller) {
        badge = h("span", { class: "badge warn" }, "Ready to pair");
        if (can("pairings:manage")) action = h("button", { class: "primary", "data-fk": "pair:" + d.device_id, onclick: () => openPairForm(d) }, "Pair…");
      } else {
        badge = h("span", { class: "badge off" }, "Paired to another controller");
        hint = h("div", { class: "muted hint" }, "Remove it from its current controller, or reset its HomeKit pairing, to pair it here.");
      }
      return h("tr", { id: "dev-" + d.device_id.replace(/[^0-9a-z]/g, "") },
        h("td", {}, h("b", {}, d.name), h("div", { class: "muted mono" }, d.device_id)),
        h("td", {}, d.category.replace(/_/g, " ")),
        h("td", { class: "mono" }, `${d.addresses.join(", ") || "?"}:${d.port}`),
        h("td", {}, badge, hint),
        h("td", { class: "pair-cell" }, action));
    });
    paint(JSON.stringify(items), [sectionTitle("Network"),
      labelled(h("table", {}, h("thead", {}, h("tr", {}, ["Accessory", "Category", "Address", "Status", ""].map((t) => h("th", {}, t)))), h("tbody", {}, rows)))]);
  });

  /** 12345678 -> 123-45-678, as the code is printed on the accessory. */
  const formatSetupCode = (text) => {
    const d = text.replace(/\D/g, "").slice(0, 8);
    return [d.slice(0, 3), d.slice(3, 5), d.slice(5)].filter(Boolean).join("-");
  };

  /** Pairing runs in a modal: it holds the page for up to 40 s, and a table cell is no place for a form. */
  function openPairForm(d) {
    let pending = false;
    const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "off", placeholder: "123-45-678", maxLength: 10,
      pattern: "[0-9]{3}-[0-9]{2}-[0-9]{3}", title: "8 digits, for instance 123-45-678", required: true, id: "pair-code", "aria-describedby": "pair-code-hint",
      oninput: () => { code.value = formatSetupCode(code.value); } });
    const alias = h("input", { type: "text", value: slug(d.name), pattern: "[a-z0-9][a-z0-9_\\-]{0,31}", required: true, id: "pair-alias", "aria-describedby": "pair-alias-hint" });
    const status = h("p", { class: "muted", role: "status" });
    const submit = h("button", { type: "submit", class: "primary" }, "Pair");
    const cancel = h("button", { type: "button", onclick: () => dialog.close() }, "Cancel");
    const dialog = h("dialog", { "aria-labelledby": "pair-title" },
      h("form", { onsubmit: async (ev) => {
        ev.preventDefault();
        pending = true;
        const started = Date.now();
        const tick = () => { status.textContent = `Pairing… ${Math.round((Date.now() - started) / 1000)} s (it can take up to 40 s)`; };
        tick();
        const timer = setInterval(tick, 1000);
        await busy([submit, cancel, code, alias], async () => {
          try {
            await api("POST", "/v1/pairings", { device_id: d.device_id, setup_code: code.value, alias: alias.value });
            toast(`Paired as “${alias.value}”.`);
            dialog.close();
            switchTab("pairings");
          } catch (e) {
            if (isAuthError(e)) return;
            toast(e.message, true);
            status.textContent = "";
          }
        });
        clearInterval(timer);
        pending = false;
      } },
        h("h2", { id: "pair-title", class: "dlg-title" }, `Pair “${d.name}”`),
        h("label", { for: "pair-code" }, "Setup code (8 digits)"), code,
        h("div", { id: "pair-code-hint", class: "muted hint" }, "Printed on the accessory, its box or its manual."),
        h("label", { for: "pair-alias" }, "Local name"), alias,
        h("div", { id: "pair-alias-hint", class: "muted hint" }, "How this accessory is called in the API: lower-case letters, digits, - and _."),
        status,
        h("div", { class: "buttons" }, cancel, submit)));
    dialog.addEventListener("cancel", (ev) => { if (pending) ev.preventDefault(); }); // Escape does not abandon a pairing in flight
    dialog.addEventListener("click", (ev) => { if (ev.target === dialog && !pending) dialog.close(); });
    dialog.addEventListener("close", () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    code.focus();
  }

  // ----------------------------------------------------------------------------- pairings

  const loadPairings = guard("pairings", async () => {
    const items = await api("GET", "/v1/pairings");
    if (state.tab !== "pairings") return;
    if (!items.length) {
      paint("empty", [sectionTitle("Pairings"), h("div", { class: "empty" },
        h("p", {}, "No pairing yet. Pair an accessory from the Network tab."),
        h("button", { class: "primary", onclick: () => switchTab("network") }, "Open the Network tab"))]);
      return;
    }
    paint(JSON.stringify(items), [sectionTitle("Pairings"), ...items.map((p) => h("div", { class: "card pairing-card" },
      h("div", {},
        h("b", {}, p.name || p.alias), " ",
        p.available ? h("span", { class: "badge ok" }, "connected") : h("span", { class: "badge bad" }, "unavailable"),
        h("dl", {},
          h("dt", {}, "Alias"), h("dd", { class: "mono" }, p.alias),
          h("dt", {}, "Device id"), h("dd", { class: "mono" }, p.device_id),
          h("dt", {}, "Model"), h("dd", {}, p.model || "—"),
          h("dt", {}, "Accessories"), h("dd", {}, String(p.accessory_count)),
          h("dt", {}, "Updated"), h("dd", {}, fmtTime(p.updated_at)),
          p.last_error ? [h("dt", {}, "Last error"), h("dd", { class: "error" }, p.last_error)] : null)),
      can("pairings:manage") ? h("button", { class: "danger", "data-fk": "remove:" + p.alias, onclick: (ev) => removePairing(p, ev.currentTarget) }, "Remove") : null))]);
  });

  async function removePairing(p, button) {
    const sure = await confirmDialog({
      title: `Remove “${p.alias}”?`,
      message: "The accessory is unpaired from this gateway and will accept a new controller.",
      confirmLabel: "Remove", danger: true,
    });
    if (!sure) return;
    const done = await busy(button, async () => {
      try {
        await api("DELETE", `/v1/pairings/${encodeURIComponent(p.alias)}`);
        toast(`Removed “${p.alias}”.`);
        return true;
      } catch (e) {
        if (isAuthError(e)) return false;
        const force = await confirmDialog({
          title: "Could not unpair the accessory",
          message: `${e.message}\n\nForget it locally anyway? The accessory would stay paired to keys nobody holds, and would need a manual HomeKit reset.`,
          confirmLabel: "Forget locally", danger: true,
        });
        if (!force) return false;
        try {
          await api("DELETE", `/v1/pairings/${encodeURIComponent(p.alias)}?force=true`);
          toast(`Forgot “${p.alias}” locally.`);
          return true;
        } catch (e2) { toast(e2.message, true); return false; }
      }
    });
    if (done) loadPairings();
  }

  // ----------------------------------------------------------------------------- accessories

  const loadAccessories = guard("accessories", async () => {
    const accessories = await api("GET", "/v1/accessories");
    state.accessories = accessories;
    state.index.clear();
    state.cells.clear();
    for (const acc of accessories) for (const svc of acc.services) for (const ch of svc.characteristics) state.index.set(key(acc.pairing, acc.aid, ch.iid), ch);
    if (state.tab === "accessories") renderAccessories();
  });

  let accView = null; // { list, redraw } while the accessories tab is on screen

  function renderAccessories() {
    // Already on screen: refresh the rows only, so the filter box (and what is typed in it) keeps the focus.
    if (accView && accView.list.isConnected) { keepFocus(accView.redraw); return; }
    accView = null;
    state.cells.clear();
    if (!state.accessories.length) {
      paint("empty", [sectionTitle("Accessories"), h("div", { class: "empty" },
        h("p", {}, can("pairings:read")
          ? "No accessory to show. Pair one from the Network tab, or wait while a pairing connects."
          : "No accessory to show."),
        can("pairings:read") ? h("button", { class: "primary", onclick: () => switchTab("network") }, "Open the Network tab") : null)]);
      return;
    }
    const search = h("input", { type: "search", placeholder: "Filter by accessory, service, characteristic or value…", value: state.filter, "aria-label": "Filter accessories and characteristics", oninput: (e) => { state.filter = e.target.value; redraw(); } });
    const all = h("input", { type: "checkbox", checked: state.showAll, onchange: (e) => { state.showAll = e.target.checked; redraw(); } });
    const list = h("div", {});
    const redraw = () => {
      state.cells.clear();
      const cards = state.accessories.map((a, i) => (state.mode === "controls" ? controlCardEl(a) : accessoryEl(a, i === 0))).filter(Boolean);
      list.replaceChildren(...(cards.length ? cards : [h("p", { class: "empty" }, "Nothing matches this filter.")]));
    };
    const modeButton = (id, label) => h("button", { type: "button", class: "seg", "aria-pressed": String(state.mode === id), "data-fk": "mode:" + id, onclick: () => {
      state.mode = id;
      try { localStorage.setItem("hapgw.mode", id); } catch { /* storage unavailable: the choice lasts until the page is closed */ }
      accView = null;
      renderAccessories();
    } }, label);
    paint(null, [sectionTitle("Accessories"), h("div", { class: "toolbar" }, search,
      h("div", { class: "seg-group", role: "group", "aria-label": "View" }, modeButton("controls", "Controls"), modeButton("inspector", "Inspector")),
      state.mode === "inspector" ? h("label", {}, all, "Show hidden and binary") : null), list]);
    redraw();
    accView = { list, redraw };
  }

  // The Controls view: what a person wants from a home app (switches, sliders, choices) without the protocol detail.
  const INFO_SERVICES = new Set(["accessory_information", "protocol_information"]);
  const INFO_CHARACTERISTICS = new Set(["name", "identify", "version", "manufacturer", "model", "serial_number", "firmware_revision", "hardware_revision", "accessory_flags", "product_data"]);
  const isVendorType = (type) => /^[0-9A-F]{8}-/i.test(type);

  function controlCardEl(acc) {
    const filter = state.filter.trim().toLowerCase();
    const terms = filter.split(/\s+/).filter(Boolean);
    const accText = [acc.name, acc.manufacturer, acc.model, acc.pairing].filter(Boolean).join(" ").toLowerCase();
    const sections = acc.services.filter((svc) => !INFO_SERVICES.has(svc.type)).map((svc) => {
      const rows = svc.characteristics
        .filter((ch) => !INFO_CHARACTERISTICS.has(ch.type) && !isVendorType(ch.type) && !ch.perms.includes("hd") && ch.format !== "tlv8" && ch.format !== "data")
        .filter((ch) => !terms.length || terms.every((t) => accText.includes(t) || `${humanize(svc.type)} ${humanize(ch.type)} ${formatValue(ch)}`.toLowerCase().includes(t)))
        .map((ch) => controlRowEl(acc, ch))
        .filter(Boolean);
      return rows.length ? h("div", { class: "ctl-service" }, h("h4", {}, humanize(svc.type)), rows) : null;
    }).filter(Boolean);
    if (!sections.length) return null;
    return h("section", { class: "card ctl-card" },
      h("div", { class: "ctl-head" },
        h("h3", {}, acc.name || `Accessory ${acc.aid}`),
        h("span", { class: "muted" }, [acc.manufacturer, acc.model].filter(Boolean).join(" · ")),
        acc.available ? null : h("span", { class: "badge bad" }, "unavailable — showing last known values")),
      sections);
  }

  function controlRowEl(acc, ch) {
    const k = key(acc.pairing, acc.aid, ch.iid);
    const cell = { valueEl: null, inputEl: null, key: k };
    const editable = ch.writable && can("accessories:write");
    if (!editable && !ch.readable) return null; // nothing to show and nothing to do
    state.cells.set(k, cell);
    state.index.set(k, ch);
    let control;
    if (editable) {
      control = editorEl(ch, cell, makeSend(acc, ch, cell), true);
    } else {
      cell.valueEl = h("span", { class: "val" }, formatValue(ch));
      control = h("div", { class: "edit" }, cell.valueEl);
    }
    const isChoice = !!(ch.valid_values || LABELS[ch.type]) || ch.format === "bool";
    const limits = !isChoice && ch.min !== undefined && ch.max !== undefined ? h("small", {}, `${ch.min}–${ch.max}${UNITS[ch.unit] ?? ""}`) : null;
    return h("div", { class: "ctl-row" }, h("div", { class: "ctl-label" }, humanize(ch.type), limits), control);
  }

  function accessoryEl(acc, openByDefault) {
    const id = `${acc.pairing}/${acc.aid}`;
    const filter = state.filter.trim().toLowerCase();
    // Every word typed must match the accessory (name, maker, model, pairing) or the characteristic (service, name, value).
    const terms = filter.split(/\s+/).filter(Boolean);
    const accText = [acc.name, acc.manufacturer, acc.model, acc.pairing].filter(Boolean).join(" ").toLowerCase();
    const services = acc.services.map((svc) => serviceEl(acc, svc, terms, accText)).filter(Boolean);
    if (!services.length) return null;
    const el = h("details", { class: "acc", open: state.open.has(id) || (openByDefault && !state.open.has("seen")) || !!filter },
      h("summary", {}, h("span", { class: "name" }, acc.name || `Accessory ${acc.aid}`),
        h("span", { class: "muted" }, [acc.manufacturer, acc.model].filter(Boolean).join(" · ")),
        h("span", { class: "muted mono" }, `${acc.pairing} · aid ${acc.aid}`),
        acc.available ? null : h("span", { class: "badge bad" }, "unavailable — showing last known values")),
      services);
    el.addEventListener("toggle", () => { state.open.add("seen"); el.open ? state.open.add(id) : state.open.delete(id); });
    return el;
  }

  function serviceEl(acc, svc, terms, accText) {
    const chars = svc.characteristics.filter((ch) => {
      const advanced = ch.perms.includes("hd") || ch.format === "tlv8" || ch.format === "data";
      if (advanced && !state.showAll) return false;
      if (!terms.length) return true;
      const charText = `${humanize(svc.type)} ${humanize(ch.type)} ${ch.type} ${svc.type} ${formatValue(ch)}`.toLowerCase();
      return terms.every((t) => accText.includes(t) || charText.includes(t));
    });
    if (!chars.length) return null;
    const id = `${acc.pairing}/${acc.aid}/${svc.iid}`;
    const el = h("details", { class: "svc", open: state.open.has(id) || (svc.primary && !state.open.has("seen")) || terms.length > 0 },
      h("summary", {}, h("b", {}, humanize(svc.type)), svc.primary ? " · primary" : ""),
      h("table", { class: "chars" }, h("tbody", {}, chars.map((ch) => rowEl(acc, ch)))));
    el.addEventListener("toggle", () => { state.open.add("seen"); el.open ? state.open.add(id) : state.open.delete(id); });
    return el;
  }

  /** The function that writes a value to one characteristic, locking `controls` while the request runs. */
  function makeSend(acc, ch, cell) {
    return (value, controls) => busy(controls, async () => {
      try {
        const updated = await api("PUT", `/v1/pairings/${encodeURIComponent(acc.pairing)}/accessories/${acc.aid}/characteristics/${ch.iid}`, { value });
        applyValue(acc.pairing, acc.aid, ch.iid, updated.value);
        toast(`${humanize(ch.type)} set.`);
      } catch (e) {
        if (isAuthError(e)) return;
        toast(`${humanize(ch.type)}: ${e.message}`, true);
        // put the control back to what the accessory has, even though the user is still focused in it
        const input = cell.inputEl;
        if (input && ch.readable) {
          if (input.type === "checkbox") input.checked = !!ch.value;
          else input.value = ch.value ?? "";
          cell.sync?.(ch.value);
        }
      }
    });
  }

  function rowEl(acc, ch) {
    const k = key(acc.pairing, acc.aid, ch.iid);
    const valueEl = h("span", { class: "val" }, formatValue(ch));
    const cell = { valueEl, inputEl: null, key: k };
    state.cells.set(k, cell);
    state.index.set(k, ch);
    const send = makeSend(acc, ch, cell);
    return h("tr", {},
      h("td", { class: "type" }, humanize(ch.type), h("small", {}, `iid ${ch.iid}${ch.min !== undefined ? ` · ${ch.min}–${ch.max}` : ""}`)),
      h("td", {}, valueEl),
      h("td", {}, editorEl(ch, cell, send)));
  }

  /** The control that edits one characteristic. `compact` is the Controls view: no value text next to the control
      (the control shows it), switches for booleans, a slider for percentages, labels without their numeric code. */
  function editorEl(ch, cell, send, compact = false) {
    if (!ch.writable || !can("accessories:write")) return h("div", { class: "edit" }, h("span", { class: "ro" }, ch.readable ? "read-only" : ""));
    if (ch.format === "tlv8" || ch.format === "data") return h("div", { class: "edit" }, h("span", { class: "ro" }, "binary"));
    if (ch.format === "bool") {
      if (!ch.readable) return h("div", { class: "edit" }, h("button", { onclick: (e) => send(true, e.currentTarget) }, "Trigger"));
      const box = h("input", { type: "checkbox", checked: !!ch.value, "aria-label": humanize(ch.type), "data-fk": "ch:" + cell.key,
        class: compact ? "switch" : null, role: compact ? "switch" : null, onchange: (e) => send(e.target.checked, e.target) });
      cell.inputEl = box;
      return h("div", { class: "edit" }, box);
    }
    // Enumerations: the accessory's valid-values, or (for characteristics whose meaning we know) the labelled values within range.
    const options = ch.valid_values ?? (LABELS[ch.type]
      ? Object.keys(LABELS[ch.type]).map(Number).filter((v) => (ch.min === undefined || v >= ch.min) && (ch.max === undefined || v <= ch.max))
      : null);
    if (options) {
      const select = h("select", { "aria-label": humanize(ch.type), "data-fk": "ch:" + cell.key },
        ch.readable ? null : h("option", { value: "" }, "Choose…"),
        options.map((v) => h("option", { value: String(v), selected: ch.readable && v === ch.value }, LABELS[ch.type]?.[v] ? (compact ? LABELS[ch.type][v] : `${LABELS[ch.type][v]} (${v})`) : String(v))));
      cell.inputEl = select;
      if (ch.readable) {
        select.onchange = () => send(Number(select.value), select);
        return h("div", { class: "edit" }, select);
      }
      return h("div", { class: "edit" }, select, h("button", { onclick: (e) => select.value !== "" && send(Number(select.value), [select, e.currentTarget]) }, "Send"));
    }
    if (compact && ch.unit === "percentage" && ch.readable && ch.min !== undefined && ch.max !== undefined) {
      // A slider sends when released (change), after a short pause so the arrow keys do not send one request per step.
      const out = h("output", { class: "val" }, formatValue(ch));
      const slider = h("input", { type: "range", min: ch.min, max: ch.max, step: ch.step ?? 1, value: ch.value ?? ch.min, "aria-label": humanize(ch.type), "data-fk": "ch:" + cell.key });
      let timer = null;
      slider.addEventListener("input", () => { out.textContent = `${slider.value}%`; });
      slider.addEventListener("change", () => { clearTimeout(timer); timer = setTimeout(() => send(Number(slider.value), slider), 300); });
      cell.inputEl = slider;
      cell.valueEl = out;
      cell.sync = (v) => { out.textContent = formatValue({ ...ch, value: v }); };
      return h("div", { class: "edit" }, slider, out);
    }
    const numeric = ch.format !== "string";
    const input = h("input", {
      type: numeric ? "number" : "text", "aria-label": humanize(ch.type), "data-fk": "ch:" + cell.key,
      min: ch.min, max: ch.max, step: ch.step ?? (numeric && ch.format !== "float" ? 1 : "any"),
      value: ch.readable && ch.value != null ? ch.value : "", placeholder: ch.readable ? "" : "write-only",
    });
    cell.inputEl = input;
    const set = h("button", { onclick: () => go() }, ch.readable ? "Set" : "Send");
    const go = () => { if (input.value === "") return; send(numeric ? Number(input.value) : input.value, [input, set]); };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    const unit = compact && UNITS[ch.unit] ? h("span", { class: "muted" }, UNITS[ch.unit].trim()) : null;
    return h("div", { class: "edit" }, input, unit, set);
  }

  // ----------------------------------------------------------------------------- access (admin)

  /** What each role may do, in plain text: a tooltip on an option is out of reach of touch and keyboard users. */
  function roleLegend() {
    return h("p", { class: "muted hint" }, "Roles: ",
      Object.entries(ROLE_HELP).flatMap(([r, text]) => [h("b", {}, r), ` — ${text}. `]));
  }

  const loadAccess = guard("access", async () => {
    const [users, keys, scopes, pairings] = await Promise.all([
      api("GET", "/v1/users"), api("GET", "/v1/keys"), api("GET", "/v1/auth/scopes"), api("GET", "/v1/pairings"),
    ]);
    if (state.tab !== "access") return;
    paint(null, [
      state.newKey ? newKeyBanner() : null,
      h("div", { class: "section-head" }, h("h2", {}, "Accounts")),
      usersTable(users),
      roleLegend(),
      addUserForm(scopes),
      h("div", { class: "section-head" }, h("h2", {}, "API keys")),
      h("p", { class: "muted" }, "For programs. A key carries only the scopes you give it, optionally for some pairings only, and can expire. The secret is shown once, at creation."),
      keysTable(keys),
      addKeyForm(scopes, pairings)]); // paint drops the nulls: replaceChildren(null) would insert the text "null"
    if (state.focusKey) {
      state.focusKey = false;
      const banner = $("[data-banner]", view());
      banner?.scrollIntoView({ block: "start" });
      banner?.focus();
    }
  });

  function usersTable(users) {
    const rows = users.map((u) => {
      const mine = u.id === state.me.user_id;
      const roleSel = h("select", { "aria-label": `Role of ${u.username}`, disabled: mine, onchange: async (e) => {
        await busy(e.target, async () => {
          try { await api("PATCH", `/v1/users/${u.id}`, { role: e.target.value }); toast(`${u.username} is now ${e.target.value}.`); }
          catch (err) { if (!isAuthError(err)) toast(err.message, true); }
        });
        loadAccess();
      } }, Object.keys(ROLE_HELP).map((r) => h("option", { value: r, selected: r === u.role }, r)));
      return h("tr", {},
        h("td", {}, h("b", {}, u.username), mine ? h("span", { class: "muted" }, " (you)") : null),
        h("td", {}, roleSel),
        h("td", {}, u.disabled ? h("span", { class: "badge bad" }, "disabled") : h("span", { class: "badge ok" }, "active")),
        h("td", { class: "nowrap" }, fmtTime(u.last_login_at, "never")),
        h("td", {}, h("div", { class: "row-actions" },
          h("button", { onclick: async (ev) => {
            const button = ev.currentTarget;
            const pw = await askPassword(`New password for ${u.username}`);
            if (!pw) return;
            await busy(button, async () => {
              try { await api("PATCH", `/v1/users/${u.id}`, { password: pw }); toast(`Password changed; ${u.username} was signed out.`); }
              catch (err) { if (!isAuthError(err)) toast(err.message, true); }
            });
          } }, "Reset password"),
          mine ? null : h("button", { onclick: async (ev) => {
            await busy(ev.currentTarget, async () => {
              try { await api("PATCH", `/v1/users/${u.id}`, { disabled: !u.disabled }); } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
            });
            loadAccess();
          } }, u.disabled ? "Enable" : "Disable"),
          mine ? null : h("button", { class: "danger", onclick: async (ev) => {
            const button = ev.currentTarget;
            if (!await confirmDialog({ title: `Delete “${u.username}”?`, message: "The account is removed. This cannot be undone.", confirmLabel: "Delete", danger: true })) return;
            await busy(button, async () => {
              try { await api("DELETE", `/v1/users/${u.id}`); toast(`Deleted ${u.username}.`); } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
            });
            loadAccess();
          } }, "Delete"))));
    });
    return labelled(h("table", {}, h("thead", {}, h("tr", {}, ["Username", "Role", "Status", "Last sign-in", ""].map((t) => h("th", { class: t === "Last sign-in" ? "nowrap" : null }, t)))), h("tbody", {}, rows)));
  }

  function addUserForm() {
    const name = h("input", { id: "nu-name", autocomplete: "off", autocapitalize: "none", required: true });
    const pw = h("input", { id: "nu-pw", type: "password", autocomplete: "new-password", minLength: 10, required: true });
    const role = h("select", { id: "nu-role" }, Object.keys(ROLE_HELP).map((r) => h("option", { value: r, selected: r === "operator" }, `${r} — ${ROLE_HELP[r]}`)));
    return h("form", { class: "card form-card", onsubmit: async (e) => {
      e.preventDefault();
      await busy(e.submitter, async () => {
        try {
          await api("POST", "/v1/users", { username: name.value, password: pw.value, role: role.value });
          toast(`Created ${name.value.trim().toLowerCase()}.`);
          loadAccess();
        } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
      });
    } },
      h("div", { class: "form-grid" },
        h("div", { class: "field" }, h("label", { for: "nu-name" }, "New account: username"), name),
        h("div", { class: "field" }, h("label", { for: "nu-pw" }, "Password (10+ characters)"), withReveal(pw)),
        h("div", { class: "field" }, h("label", { for: "nu-role" }, "Role"), role),
        h("div", { class: "field" }, h("button", { type: "submit", class: "primary" }, "Add account"))));
  }

  function keysTable(keys) {
    if (!keys.length) return h("p", { class: "empty" }, "No API key yet.");
    const rows = keys.map((k) => h("tr", {},
      h("td", {}, h("b", {}, k.name), h("div", { class: "muted mono" }, k.prefix)),
      h("td", {}, h("div", { class: "scopes" }, k.scopes.map((s) => h("span", { class: "badge neutral" }, s)))),
      h("td", {}, k.pairings ? k.pairings.join(", ") : h("span", { class: "muted" }, "all")),
      h("td", { class: "nowrap" }, h("div", {}, fmtTime(k.created_at)), h("div", { class: "muted" }, `by ${k.created_by}`)),
      h("td", { class: "nowrap" }, fmtTime(k.last_used_at, "never")),
      h("td", { class: "nowrap" }, fmtTime(k.expires_at, "never")),
      h("td", {}, h("span", { class: "badge " + (k.status === "active" ? "ok" : "bad") }, k.status)),
      h("td", {}, k.status === "revoked" ? null : h("button", { class: "danger", onclick: async (ev) => {
        const button = ev.currentTarget;
        if (!await confirmDialog({ title: `Revoke “${k.name}”?`, message: "Programs using this key stop working immediately.", confirmLabel: "Revoke", danger: true })) return;
        await busy(button, async () => {
          try { await api("DELETE", `/v1/keys/${k.id}`); toast(`Revoked ${k.name}.`); } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
        });
        loadAccess();
      } }, "Revoke"))));
    return labelled(h("table", {}, h("thead", {}, h("tr", {}, ["Key", "Scopes", "Pairings", "Created", "Last used", "Expires", "Status", ""].map((t) => h("th", { class: t === "Created" || t.endsWith("used") || t === "Expires" ? "nowrap" : null }, t)))), h("tbody", {}, rows)));
  }

  function addKeyForm(scopes, pairings) {
    const name = h("input", { id: "nk-name", placeholder: "e.g. my-script", required: true, maxLength: 64 });
    const scopeBoxes = scopes.scopes.map((s) => ({ s, box: h("input", { type: "checkbox", value: s.name, checked: s.name === "accessories:read" }) }));
    const allRadio = h("input", { type: "radio", name: "nk-restrict", value: "all", checked: true });
    const someRadio = h("input", { type: "radio", name: "nk-restrict", value: "some" });
    const aliasBoxes = pairings.map((p) => ({ p, box: h("input", { type: "checkbox", value: p.alias, disabled: true }) }));
    const expiry = h("select", { id: "nk-exp" },
      [["", "Never"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"]].map(([v, t]) => h("option", { value: v }, t)));

    const sync = () => {
      const manage = scopeBoxes.find((x) => x.s.name === "pairings:manage").box.checked;
      if (manage) allRadio.checked = true;
      someRadio.disabled = manage || !pairings.length;
      for (const a of aliasBoxes) a.box.disabled = !someRadio.checked;
    };
    for (const x of scopeBoxes) x.box.addEventListener("change", sync);
    allRadio.addEventListener("change", sync);
    someRadio.addEventListener("change", sync);
    sync();

    return h("form", { class: "card form-card", onsubmit: async (e) => {
      e.preventDefault();
      const chosen = scopeBoxes.filter((x) => x.box.checked).map((x) => x.s.name);
      if (!chosen.length) return toast("Give the key at least one scope.", true);
      let restricted = null;
      if (someRadio.checked) {
        restricted = aliasBoxes.filter((a) => a.box.checked).map((a) => a.p.alias);
        if (!restricted.length) return toast("Pick at least one pairing, or choose “All pairings”.", true);
      }
      await busy(e.submitter, async () => {
        try {
          const created = await api("POST", "/v1/keys", { name: name.value, scopes: chosen, pairings: restricted, expires_in_days: expiry.value ? Number(expiry.value) : null });
          state.newKey = created;
          state.focusKey = true; // the secret is shown once, at the top: bring it into view
          toast(`Key “${created.name}” created. Copy it now.`);
          loadAccess();
        } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
      });
    } },
      h("div", { class: "form-grid" },
        h("div", { class: "field wide" }, h("label", { for: "nk-name" }, "New API key: name"), name),
        h("div", { class: "field wide" }, h("label", {}, "Scopes"),
          h("div", { class: "checks" }, scopeBoxes.map((x) => h("label", {}, x.box, h("span", {}, x.s.name, " ", h("small", {}, `— ${x.s.description}`)))))),
        h("div", { class: "field wide" }, h("label", {}, "Pairings"),
          h("div", { class: "radios" }, h("label", {}, allRadio, "All pairings"), h("label", {}, someRadio, "Only these…")),
          pairings.length ? h("div", { class: "alias-list" }, aliasBoxes.map((a) => h("label", {}, a.box, a.p.alias))) : h("span", { class: "muted" }, "No pairing yet.")),
        h("div", { class: "field" }, h("label", { for: "nk-exp" }, "Expires"), expiry),
        h("div", { class: "field" }, h("button", { type: "submit", class: "primary" }, "Create key"))));
  }

  function newKeyBanner() {
    const k = state.newKey;
    const input = h("input", { readOnly: true, value: k.key, "aria-label": "The new API key" });
    input.addEventListener("focus", () => input.select());
    const copy = async () => {
      if (await copyText(k.key)) toast("Key copied.");
      else { input.select(); toast("Could not copy automatically: the key is selected, press Ctrl+C.", true); }
    };
    return h("div", { class: "card banner", role: "region", "aria-label": "New API key", "data-banner": "1", tabindex: "-1" },
      h("b", {}, `Key “${k.name}” created`),
      h("p", { class: "muted" }, "Copy it now: this is the only time it is shown. It cannot be retrieved later, only replaced."),
      h("div", { class: "secret" }, input, h("button", { onclick: copy }, "Copy")),
      h("button", { onclick: () => { state.newKey = null; loadAccess(); } }, "I have saved it"));
  }

  // ----------------------------------------------------------------------------- account

  function renderAccount() {
    const cur = h("input", { id: "ap-cur", type: "password", autocomplete: "current-password", required: true });
    const nw = h("input", { id: "ap-new", type: "password", autocomplete: "new-password", minLength: 10, required: true });
    const again = h("input", { id: "ap-again", type: "password", autocomplete: "new-password", minLength: 10, required: true });
    view().replaceChildren(
      h("div", { class: "card" },
        h("dl", { class: "kv" },
          h("dt", {}, "Signed in as"), h("dd", {}, h("b", {}, state.me.name)),
          h("dt", {}, "Role"), h("dd", {}, `${state.me.role} — ${ROLE_HELP[state.me.role] ?? ""}`),
          h("dt", {}, "Permissions"), h("dd", {}, h("div", { class: "scopes" }, state.me.scopes.map((s) => h("span", { class: "badge neutral" }, s))))),
        state.me.kind === "user" ? h("form", { onsubmit: async (e) => {
          e.preventDefault();
          if (nw.value !== again.value) return toast("The two new passwords differ.", true);
          await busy(e.submitter, async () => {
            try {
              await api("POST", "/v1/auth/password", { current_password: cur.value, new_password: nw.value });
              cur.value = nw.value = again.value = "";
              toast("Password changed. Your other sessions were signed out.");
            } catch (err) { if (!isAuthError(err)) toast(err.message, true); }
          });
        } },
          h("h2", {}, "Change password"),
          h("div", { class: "form-grid" },
            h("div", { class: "field" }, h("label", { for: "ap-cur" }, "Current password"), withReveal(cur)),
            h("div", { class: "field" }, h("label", { for: "ap-new" }, "New password (10+ characters)"), withReveal(nw)),
            h("div", { class: "field" }, h("label", { for: "ap-again" }, "Repeat the new password"), withReveal(again)),
            h("div", { class: "field" }, h("button", { type: "submit", class: "primary" }, "Change password")))) : null));
  }

  // ----------------------------------------------------------------------------- boot

  for (const input of document.querySelectorAll('#auth input[type="password"]')) withReveal(input);

  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await busy(e.submitter, async () => {
      try {
        await api("POST", "/v1/auth/login", { username: $("#login-user").value, password: $("#login-password").value }, { quiet401: true });
        $("#login-password").value = "";
        await boot();
      } catch (err) { showAuth("login", err.message); }
    });
  });

  $("#setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("#setup-password").value !== $("#setup-confirm").value) return showAuth("setup", "The two passwords differ.");
    await busy(e.submitter, async () => {
      try {
        await api("POST", "/v1/auth/setup", { token: $("#setup-token").value.trim(), username: $("#setup-user").value, password: $("#setup-password").value }, { quiet401: true });
        for (const id of ["setup-token", "setup-password", "setup-confirm"]) $("#" + id).value = "";
        await boot();
      } catch (err) { showAuth("setup", err.message); }
    });
  });

  $("#setup-copy").addEventListener("click", async () => {
    if (await copyText($("#setup-cmd").textContent)) toast("Command copied.");
    else toast("Could not copy: select the command and press Ctrl+C.", true);
  });

  // Tab list keyboard support: arrows, Home and End move focus between the tabs; Enter or Space opens the focused one.
  $("#tabs").addEventListener("keydown", (e) => {
    const tabs = [...document.querySelectorAll("#tabs button")];
    const i = tabs.indexOf(document.activeElement);
    const target = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (i < 0 || target === undefined) return;
    e.preventDefault();
    tabs[(target + tabs.length) % tabs.length].focus();
  });

  $("#logout").addEventListener("click", signOut);
  boot();
})();
