"use strict";
/* The page of dfsr-web. No framework and no build step. Everything from the
   directory gets into the page as text, never as HTML. */

const state = {
  lang: localStorage.getItem("lang")
    || (navigator.language.toLowerCase().startsWith("de") ? "de" : "en"),
  session: null, data: {}, errors: {}, history: [], tab: {}, drawer: false,
};
let timer = null;

// --- helpers ---------------------------------------------------------------

function t(key, ...values) {
  const found = TEXT[key];
  const text = found ? found[state.lang === "de" ? 1 : 0] : key;
  return text.replace(/\{(\d)\}/g, (_, i) => values[i] ?? "");
}

function h(tag, props, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else if (name === "value") element.value = value;
    else element.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== undefined && child !== null && child !== false) element.append(child);
  }
  return element;
}

const $ = (id) => document.getElementById(id);
const same = (a, b) => a.toLowerCase() === b.toLowerCase();

function time(seconds) {
  if (!seconds) return "–";
  const date = new Date(seconds * 1000);
  const today = date.toDateString() === new Date().toDateString();
  return date.toLocaleString(state.lang === "de" ? "de-CH" : "en-GB", today
    ? { timeStyle: "medium" } : { dateStyle: "medium", timeStyle: "short" });
}

function toast(text, bad) {
  if (!bad) document.querySelectorAll(".toast:not(.bad)").forEach((b) => b.remove());
  const box = h("div", { class: bad ? "toast bad" : "toast" }, text);
  $("toasts").append(box);
  setTimeout(() => box.remove(), bad ? 9000 : 4000);
}

// --- requests --------------------------------------------------------------

class Failure extends Error {
  constructor(code, detail) {
    super(t(TEXT["error." + code] ? "error." + code : "error.internal"));
    this.code = code;
    this.detail = detail || "";
  }
}

async function post(path, body) {
  let answer;
  try {
    const response = await fetch(path, {
      method: "POST", body: JSON.stringify(body),
      headers: { "Content-Type": "application/json", "X-Requested-With": "dfsr-web" },
    });
    answer = await response.json();
  } catch {
    throw new Failure("network");
  }
  if (answer.error) throw new Failure(answer.error, answer.text);
  return answer;
}

async function call(command, args) {
  try {
    return await post("/api/call", { command, arguments: args || {} });
  } catch (error) {
    if (error.code === "session" && state.session) leave(error.message);
    throw error;
  }
}

async function load(what, quiet) {
  const session = state.session;
  try {
    const answer = await call(what);
    if (state.session !== session) return;
    state.data[what] = answer.result;
    delete state.errors[what];
  } catch (error) {
    if (state.session !== session) return;
    state.errors[what] = error;
    if (!quiet) toast(error.message, true);
  }
  draw();
}

/* Change something, then read again what it belongs to. */
async function change(title, command, args) {
  const what = /namespace|server|target/.test(command) ? "namespaces" : "groups";
  const entry = { title, what, when: Date.now() / 1000, lines: [], failed: false };
  try {
    const answer = await call(command, args);
    entry.lines = answer.done || [];
    toast(t("done") + ": " + title);
  } catch (error) {
    entry.failed = true;
    entry.lines = [error.message, error.detail];
    throw error;
  } finally {
    if (state.session) {
      state.history.unshift(entry);
      await load(what, true);
    }
  }
}

// --- session ---------------------------------------------------------------

function leave(message) {
  clearInterval(timer);
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  sessionStorage.removeItem("session");
  Object.assign(state, { session: null, data: {}, errors: {}, history: [] });
  drawLogin(message);
}

function enter(session) {
  state.session = session;
  // Only names, so that a reload of the page can show them. The cookie is what
  // counts, and scripts cannot read it.
  sessionStorage.setItem("session", JSON.stringify(session));
  draw();
  for (const what of ["groups", "namespaces", "status"]) load(what, true);
  timer = setInterval(() => {
    if (route()[0] === "status" && !document.hidden && !openMenu) load("status", true);
  }, 5000);
}

function drawLogin(message) {
  const error = h("p", { class: "error", role: "alert" }, message || "");
  const user = h("input", { id: "user", autocomplete: "username", required: true,
    autocapitalize: "none", spellcheck: "false" });
  const password = h("input", { id: "password", type: "password", required: true,
    autocomplete: "current-password" });
  const button = h("button", { class: "main" }, t("login"));
  async function submit(event) {
    event.preventDefault();
    button.disabled = true;
    button.textContent = t("loginBusy");
    error.textContent = "";
    try {
      const answer = await post("/api/login", { user: user.value, password: password.value });
      enter(answer.result);
    } catch (e) {
      error.textContent = e.message;
      if (e.detail && e.code !== "login") error.append(h("small", {}, e.detail));
      password.value = "";
      button.disabled = false;
      button.textContent = t("login");
      password.focus();
    }
  }
  document.title = t("title");
  document.documentElement.lang = state.lang;
  $("app").replaceChildren(h("main", { class: "login" },
    h("form", { onsubmit: submit },
      h("img", { src: "icon.svg", alt: "", width: 48, height: 48 }),
      h("h1", {}, t("title")),
      h("label", { for: "user" }, t("user")), user,
      h("label", { for: "password" }, t("password")), password,
      error, button,
      h("p", { class: "help" }, t("loginHelp")),
      languageButton(() => drawLogin()))));
  user.focus();
}

function languageButton(redraw) {
  return h("button", { type: "button", class: "plain", lang: state.lang === "de" ? "en" : "de",
    onclick: () => {
      state.lang = state.lang === "de" ? "en" : "de";
      localStorage.setItem("lang", state.lang);
      redraw();
    } }, t("language"));
}

// --- navigation --------------------------------------------------------------

function route() {
  try {
    const parts = location.hash.slice(2).split("/").map(decodeURIComponent);
    return parts[0] ? parts : ["replication"];
  } catch {
    return ["replication"];
  }
}

const link = (...parts) => "#/" + parts.map(encodeURIComponent).join("/");

function tree(here) {
  function item(text, parts, level) {
    const current = parts.length === here.length && parts.every((p, i) => p === here[i]);
    return h("li", {}, h("a", { href: link(...parts), class: "level" + level,
      "aria-current": current ? "page" : undefined }, text));
  }
  return h("nav", { id: "tree", class: state.drawer ? "open" : "", "aria-label": t("menu") },
    h("ul", {},
      item(t("namespaces"), ["namespaces"], 0),
      (state.data.namespaces || []).map((n) => item(n.name, ["namespaces", n.name], 1)),
      item(t("replication"), ["replication"], 0),
      (state.data.groups || []).map((g) => item(g.name, ["replication", g.name], 1)),
      item(t("status"), ["status"], 0),
      item(t("history"), ["history"], 0)));
}

function draw() {
  if (!state.session) return;
  const here = route();
  const focus = document.activeElement?.id;
  closeMenu();
  const [view, name] = here;
  const content = view === "namespaces"
    ? (name === undefined ? namespacesView() : namespaceView(name))
    : view === "status" ? statusView()
      : view === "history" ? historyView()
        : name === undefined ? groupsView() : groupView(name);
  document.title = (name || t(TEXT[view] ? view : "replication")) + " – " + t("title");
  document.documentElement.lang = state.lang;
  const scroll = $("content")?.scrollTop;
  const before = $("content")?.dataset.route;
  $("app").replaceChildren(
    h("header", {},
      h("button", { id: "drawer", class: "plain", "aria-label": t("menu"),
        "aria-expanded": String(state.drawer), "aria-controls": "tree",
        onclick: () => { state.drawer = !state.drawer; draw(); } }, "☰"),
      h("img", { src: "icon.svg", alt: "", width: 24, height: 24 }),
      h("strong", {}, t("title")),
      h("span", { class: "domain", title: state.session.dc }, state.session.domain),
      h("span", { class: "space" }),
      h("span", { class: "who" }, state.session.user),
      languageButton(draw),
      h("button", { class: "plain", onclick: async () => {
        try { await post("/api/logout", {}); } catch { /* it ends anyway */ }
        leave();
      } }, t("logout"))),
    h("div", { class: "columns" }, tree(here),
      h("main", { id: "content", "data-route": location.hash, tabindex: "-1" }, content)));
  if (before === location.hash) $("content").scrollTop = scroll;
  if (focus) $(focus)?.focus();
}

// --- building blocks ---------------------------------------------------------

function page(title, help, actions, ...content) {
  return [h("div", { class: "head" }, h("h1", {}, title),
    h("div", { class: "toolbar" }, actions.filter(Boolean).map((a) => h("button", {
      class: a.danger ? "danger" : a.main ? "main" : "", onclick: a.run,
      title: a.title, "aria-label": a.title }, a.text)))),
  help && h("p", { class: "help" }, help), content];
}

function reload(what) {
  return { text: "↻", title: t("refresh"), run: () => load(what) };
}

/* What to show instead of a table that is not there yet. */
function pending(what) {
  const error = state.errors[what];
  if (error && !state.data[what]) {
    return h("p", { class: "error", role: "alert" }, error.message, h("small", {}, error.detail));
  }
  return state.data[what] === undefined ? h("p", { class: "empty" }, t("loading")) : null;
}

function tabs(key, list) {
  const current = list.find((x) => x.id === state.tab[key]) || list[0];
  function choose(id) {
    state.tab[key] = id;
    draw();
    $("tab-" + id)?.focus();
  }
  return [h("div", { role: "tablist", class: "tabs", onkeydown: (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (step) choose(list[(list.indexOf(current) + step + list.length) % list.length].id);
  } }, list.map((x) => h("button", { role: "tab", id: "tab-" + x.id,
    "aria-selected": String(x === current), "aria-controls": "panel",
    tabindex: x === current ? "0" : "-1", onclick: () => choose(x.id) },
  x.text, h("span", { class: "count" }, String(x.count))))),
  h("div", { role: "tabpanel", id: "panel", "aria-labelledby": "tab-" + current.id },
    current.content())];
}

/* rows: {cells, name, menu, sub}. The menu also opens with a right click. */
function table(columns, rows, empty) {
  if (!rows.length) return h("p", { class: "empty" }, empty);
  const menus = rows.some((r) => r.menu);
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col" }, c)),
      menus && h("th", { class: "more" }))),
    h("tbody", {}, rows.map((row) => h("tr", { class: row.sub ? "sub" : "",
      oncontextmenu: row.menu && ((event) => {
        if (getSelection().toString()) return;
        event.preventDefault();
        showMenu(row.menu, event.clientX, event.clientY);
      }) },
    row.cells.map((c, i) => h("td", { "data-label": columns[i] }, c)),
    menus && h("td", { class: "more" }, row.menu && h("button", {
      class: "plain", "aria-haspopup": "menu", "aria-label": t("actions", row.name),
      onclick: (event) => {
        const box = event.currentTarget.getBoundingClientRect();
        showMenu(row.menu, box.right, box.bottom, event.currentTarget);
      } }, "⋯")))))));
}

let openMenu = null;
function closeMenu(back) {
  if (!openMenu) return;
  const { element, button } = openMenu;
  openMenu = null;
  element.remove();
  if (back) button?.focus();
}

function showMenu(items, x, y, button) {
  closeMenu();
  const element = h("div", { role: "menu", class: "menu", onkeydown: (event) => {
    const all = [...element.children];
    const at = all.indexOf(document.activeElement);
    if (event.key === "ArrowDown") all[(at + 1) % all.length].focus();
    else if (event.key === "ArrowUp") all[(at - 1 + all.length) % all.length].focus();
    else if (event.key === "Escape" || event.key === "Tab") closeMenu(true);
    else return;
    event.preventDefault();
  } }, items.filter(Boolean).map((a) => h("button", { role: "menuitem", tabindex: "-1",
    class: a.danger ? "danger" : "", onclick: () => { closeMenu(true); a.run(); } }, a.text)));
  document.body.append(element);
  const box = element.getBoundingClientRect();
  element.style.left = Math.max(4, Math.min(x - (button ? box.width : 0),
    innerWidth - box.width - 4)) + "px";
  element.style.top = Math.max(4, Math.min(y, innerHeight - box.height - 4)) + "px";
  openMenu = { element, button };
  element.firstChild.focus();
}

const badge = (kind, text, title) => h("span", { class: "badge " + kind, title }, text);
const onOff = (on) => badge(on ? "good" : "off", t(on ? "enabled" : "disabled"));

// --- dialogs -----------------------------------------------------------------

let fields = 0;
/* {label, help, value, options, lines, type, required, hint} → {row, get} */
function field(f) {
  const id = "field" + ++fields;
  const common = { id, required: f.required, "aria-describedby": f.help && id + "h" };
  let input;
  if (f.options) {
    input = h("select", common, f.options.map((o) => h("option",
      { value: o.value ?? o, selected: (o.value ?? o) === f.value }, o.text ?? o)));
  } else if (f.lines) {
    input = h("textarea", { ...common, rows: f.lines, spellcheck: "false", value: f.value });
  } else {
    input = h("input", { ...common, type: f.type || "text", value: f.value ?? "",
      checked: f.type === "checkbox" && f.value, autocomplete: "off", spellcheck: "false",
      placeholder: f.hint, list: f.list, min: f.min, max: f.max });
  }
  if (f.type === "checkbox") {
    return { input, get: () => input.checked,
      row: h("div", { class: "field check" }, input, h("label", { for: id }, f.label)) };
  }
  return { input, get: () => input.value.trim(),
    row: h("div", { class: "field" },
      h("label", { for: id }, f.label,
        !f.required && !f.options && !f.plain && h("span", { class: "optional" }, t("optional"))),
      input, f.help && h("small", { id: id + "h" }, f.help)) };
}

function computerList() {
  if (!state.data.computers) {
    call("computers").then((answer) => {
      state.data.computers = answer.result;
      document.querySelectorAll("datalist").forEach((l) => l.replaceChildren(...options()));
    }, () => {});
  }
  const options = () => (state.data.computers || []).map(
    (c) => h("option", { value: c.name }, c.system));
  return h("datalist", { id: "computers" }, options());
}

const computerField = (label) => field({ label, required: true, list: "computers" });

/* body: elements; run: returns a promise; an error stays in the dialog. */
function dialog({ title, help, body = [], button, danger, run, onopen }) {
  const error = h("p", { class: "error", role: "alert" });
  const ok = h("button", { class: danger ? "danger main" : "main" }, button);
  const cancel = h("button", { type: "button", onclick: () => box.close() }, t("cancel"));
  let busy = false;
  const form = h("form", { onsubmit: async (event) => {
    event.preventDefault();
    if (busy) return;
    error.replaceChildren();
    busy = ok.disabled = cancel.disabled = true;
    ok.textContent = t("working");
    try {
      if (await run() !== false) box.close();
    } catch (e) {
      error.replaceChildren(e.message, h("small", {}, e.detail || ""));
      form.scrollIntoView({ block: "end" });
    } finally {
      busy = ok.disabled = cancel.disabled = false;
      ok.textContent = box.dataset.button || button;
    }
  } }, h("h2", { id: "dialog-title" }, title), help && h("p", {}, help), body, error,
  h("div", { class: "buttons" }, cancel, ok));
  const box = h("dialog", { "aria-labelledby": "dialog-title",
    oncancel: (event) => { if (busy) event.preventDefault(); },
    onclose: () => box.remove() }, form);
  document.body.append(box);
  box.showModal();
  (danger ? cancel : form.querySelector("input, select, textarea") || ok).focus();
  onopen?.({ box, form, ok, cancel, error });
  return box;
}

function confirmation(title, help, button, run, typed) {
  const input = typed && field({ label: t("typeName", typed), required: true });
  dialog({ title: title.replace(/ …$/, ""), help, button, danger: true,
    body: input ? [input.row] : [], run,
    onopen: ({ ok }) => {
      if (!input) return;
      ok.disabled = true;
      input.input.addEventListener("input", () => { ok.disabled = input.get() !== typed; });
      input.input.focus();
    } });
}

const plain = (text) => text.replace(/ …$/, "");

// --- namespaces ----------------------------------------------------------------

function namespacesView() {
  return page(t("namespaces"), t("namespacesHelp", state.session.domain),
    [{ text: t("newNamespace"), main: true, run: newNamespace }, reload("namespaces")],
    pending("namespaces") || table([t("name"), t("path"), t("servers"), t("folders")],
      state.data.namespaces.map((n) => ({ name: n.name, cells: [
        h("a", { href: link("namespaces", n.name) }, n.name), h("code", {}, n.path),
        n.problem ? badge("warn", "!", n.problem) : String(n.targets.length),
        n.problem ? "–" : String(n.folders.length)] })), t("noNamespaces")));
}

function newNamespace() {
  const name = field({ label: t("name"), required: true });
  const server = computerField(t("server"));
  const comment = field({ label: t("comment") });
  dialog({ title: plain(t("newNamespace")), help: t("newNamespaceHelp"), button: t("create"),
    body: [name.row, server.row, comment.row, computerList()],
    run: async () => {
      await change(plain(t("newNamespace")) + " " + name.get(), "create-namespace",
        { name: name.get(), host: server.get(), comment: comment.get() || null });
      location.hash = link("namespaces", name.get());
    } });
}

function namespaceView(name) {
  const waiting = pending("namespaces");
  if (waiting) return page(name, null, [], waiting);
  const n = state.data.namespaces.find((x) => same(x.name, name));
  if (!n) return namespacesView();
  const problem = n.problem && h("p", { class: "notice" },
    n.old ? t("oldNamespace") : n.problem);
  return page(n.path, n.comment, [
    !problem && { text: t("newFolder"), main: true, run: () => newFolder(n) },
    !problem && { text: t("addServer"), run: () => addServer(n) },
    !problem && { text: t("properties"), run: () => namespaceProperties(n, null, n) },
    !problem && { text: t("deleteNamespace"), danger: true, run: () => confirmation(
      t("deleteNamespace"), t("removeNamespaceHelp", n.path), t("del"),
      async () => {
        await change(plain(t("deleteNamespace")) + " " + n.name, "remove-namespace", { name: n.name });
        location.hash = link("namespaces");
      }, n.name) },
    reload("namespaces")],
  problem || tabs("namespace", [
    { id: "folders", text: t("folders"), count: n.folders.length, content: () => folderTable(n) },
    { id: "servers", text: t("servers"), count: n.targets.length, content: () => serverTable(n) },
  ]));
}

function targetPriority(x) {
  if (x.priority === "siteCostNormal" && !x.rank) return "–";
  return t(TEXT["priority." + x.priority] ? "priority." + x.priority : x.priority)
    + (x.rank ? " (" + x.rank + ")" : "");
}

function folderTable(n) {
  const rows = [];
  for (const f of n.folders) {
    const set = (online) => change(
      `${t(online ? "enable" : "disable")}: ${f.path}`, "set-namespace",
      { name: n.name, folder: f.folder, online });
    rows.push({ name: f.folder, cells: [h("strong", {}, f.folder), onOff(f.online), "",
      String(f.ttl) + " s", f.comment || ""], menu: [
      { text: t("addTarget"), run: () => addTarget(n, f) },
      { text: t("move"), run: () => moveFolder(n, f) },
      { text: t("properties"), run: () => namespaceProperties(n, f.folder, f) },
      { text: t(f.online ? "disable" : "enable"), run: () => attempt(set(!f.online)) },
      { text: t("del") + " …", danger: true, run: () => confirmation(
        t("del") + ": " + f.folder, t("removeFolderNsHelp", f.path), t("del"),
        () => change(t("del") + ": " + f.path, "remove-namespace-folder",
          { name: n.name, folder: f.folder })) }] });
    for (const x of f.targets) {
      const toggle = () => change(`${t(x.online ? "disable" : "enable")}: ${x.path}`,
        "set-target", { name: n.name, folder: f.folder, target: x.path, online: !x.online });
      rows.push({ sub: true, name: x.path, cells: [h("code", {}, x.path), onOff(x.online),
        targetPriority(x), "", ""], menu: [
        x.online ? { text: t("disable") + " …", run: () => confirmation(
          t("disable") + ": " + x.path, t("targetOffHelp", x.path), t("disable"), toggle) }
          : { text: t("enable"), run: () => attempt(toggle()) },
        f.targets.length > 1 && { text: t("remove") + " …", danger: true, run: () => confirmation(
          t("remove") + ": " + x.path, t("removeTargetHelp", x.path), t("remove"),
          () => change(t("remove") + ": " + x.path, "remove-namespace-folder",
            { name: n.name, folder: f.folder, target: x.path })) }] });
    }
  }
  return table([t("name"), t("state"), t("priority"), t("ttlColumn"), t("comment")],
    rows, t("noFolders"));
}

/* For what happens without a dialog. */
function attempt(promise) {
  promise.catch((e) => toast(e.detail ? e.message + " " + e.detail : e.message, true));
}

function serverTable(n) {
  return table([t("server"), t("state"), t("priority")], n.targets.map((x) => {
    const host = x.path.replace(/^\\+/, "").split("\\")[0];
    return { name: host, cells: [h("code", {}, x.path), onOff(x.online), targetPriority(x)],
      menu: n.targets.length > 1 && [{ text: t("remove") + " …", danger: true,
        run: () => confirmation(t("remove") + ": " + host, t("removeServerHelp", host),
          t("remove"), () => change(t("remove") + ": " + host, "remove-server",
            { name: n.name, host })) }] };
  }), "");
}

function newFolder(n) {
  const name = field({ label: t("name"), required: true });
  const target = field({ label: t("target"), required: true, help: t("targetHint") });
  const comment = field({ label: t("comment") });
  dialog({ title: plain(t("newFolder")), help: t("newFolderHelp", n.path), button: t("create"),
    body: [name.row, target.row, comment.row],
    run: () => change(`${plain(t("newFolder"))} ${n.path}\\${name.get()}`, "add-namespace-folder",
      { name: n.name, folder: name.get(), target: target.get(), comment: comment.get() || null }) });
}

function addTarget(n, f) {
  const target = field({ label: t("target"), required: true, help: t("targetHint") });
  dialog({ title: f.path, help: t("addTargetHelp"), button: t("add"), body: [target.row],
    run: () => change(`${plain(t("addTarget"))}: ${target.get()}`, "add-namespace-folder",
      { name: n.name, folder: f.folder, target: target.get() }) });
}

function addServer(n) {
  const server = computerField(t("server"));
  dialog({ title: plain(t("addServer")), help: t("addServerHelp") + " " + t("newNamespaceHelp"),
    button: t("add"), body: [server.row, computerList()],
    run: () => change(`${plain(t("addServer"))}: ${server.get()}`, "add-server",
      { name: n.name, host: server.get() }) });
}

function moveFolder(n, f) {
  const name = field({ label: t("newName"), required: true, value: f.folder });
  dialog({ title: f.path, help: t("moveHelp"), button: t("save"), body: [name.row],
    run: async () => {
      if (name.get() === f.folder) return;
      await change(`${f.path} → ${name.get()}`, "move-namespace-folder",
        { name: n.name, folder: f.folder, new: name.get() });
    } });
}

function namespaceProperties(n, folder, item) {
  const comment = field({ label: t("comment"), value: item.comment || "" });
  const ttl = field({ label: t("ttl"), type: "number", min: 0, max: 2147483647, required: true,
    value: String(item.ttl), help: t("ttlHelp") });
  dialog({ title: item.path, button: t("save"), body: [comment.row, ttl.row],
    run: async () => {
      const args = {};
      if (comment.get() !== (item.comment || "")) args.comment = comment.get();
      if (Number(ttl.get()) !== item.ttl) args.ttl = Number(ttl.get());
      if (Object.keys(args).length) {
        await change(`${plain(t("properties"))}: ${item.path}`, "set-namespace",
          { name: n.name, folder, ...args });
      }
    } });
}

// --- replication -----------------------------------------------------------------

function groupsView() {
  return page(t("replication"), t("replicationHelp"),
    [{ text: t("newGroup"), main: true, run: newGroup }, reload("groups")],
    pending("groups") || table([t("name"), t("replicated"), t("members")],
      state.data.groups.map((g) => ({ name: g.name, cells: [
        h("a", { href: link("replication", g.name) }, g.name),
        g.folders.map((f) => f.name).join(", ") || "–",
        g.members.map((m) => m.name).join(", ") || "–"] })), t("noGroups")));
}

function groupView(name) {
  const waiting = pending("groups");
  if (waiting) return page(name, null, [], waiting);
  const g = state.data.groups.find((x) => same(x.name, name));
  if (!g) return groupsView();
  return page(g.name, g.sysvol ? t("sysvol") : g.description, g.sysvol ? [reload("groups")] : [
    { text: t("addMember"), main: true, run: () => addMember(g) },
    { text: t("addReplicated"), run: () => addReplicated(g) },
    g.members.length > 1 && { text: t("addConnection"), run: () => addConnection(g) },
    { text: t("deleteGroup"), danger: true, run: () => confirmation(
      t("deleteGroup"), t("removeGroupHelp", g.name), t("del"), async () => {
        await change(plain(t("deleteGroup")) + " " + g.name, "remove-group", { group: g.name });
        location.hash = link("replication");
      }, g.name) },
    reload("groups")],
  tabs("group", [
    { id: "memberships", text: t("memberships"), count: g.members.length, content: () => memberships(g) },
    { id: "connections", text: t("connections"), count: g.connections.length, content: () => connections(g) },
    { id: "replicated", text: t("replicated"), count: g.folders.length, content: () => replicated(g) },
  ]));
}

function memberName(m) {
  return [h("strong", {}, m.name), m.missing ? " " : null,
    m.missing ? badge("bad", t("missing")) : m.system && h("small", {}, m.system)];
}

function memberships(g) {
  const columns = [t("member"), t("localPath"), t("state"), t("staging")];
  const removal = (m) => ({ text: t("removeMember"), danger: true, run: () => confirmation(
    t("removeMember"), t("removeMemberHelp", m.name), t("remove"),
    () => change(`${plain(t("removeMember"))} ${m.name}`, "remove-member",
      { group: g.name, host: m.name })) });
  if (!g.folders.length || !g.members.length) {
    return table([t("member")], g.members.map((m) => ({ name: m.name, cells: [memberName(m)],
      menu: !g.sysvol && [removal(m)] })), t("noMembers"));
  }
  return g.folders.map((f) => [h("h2", {}, f.name),
    table(columns, g.members.map((m) => {
      const s = m.folders.find((x) => x.folder === f.name);
      if (!s) return { name: m.name, cells: [memberName(m), "–", "–", "–"], menu: !g.sysvol && [removal(m)] };
      const args = { group: g.name, host: m.name, folder: f.name };
      const ask = (label, help, command, more) => ({ text: t(label), run: () => confirmation(
        t(label), t(help, m.name, f.name), plain(t(label)),
        () => change(`${plain(t(label))}: ${m.name}, ${f.name}`, command, { ...args, ...more })) });
      return { name: m.name, cells: [memberName(m),
        s.path ? h("code", {}, s.path) : h("span", { class: "quiet" }, t("automatic")),
        [onOff(s.enabled), s.readOnly && badge("note", t("readOnly")),
          s.primary && badge("note", t("primary"))],
        s.staging ? s.staging + " MB" : "–"],
      menu: !g.sysvol && [
        !s.path && !m.missing && { text: t("setPath"), run: () => setPath(g, m, f) },
        s.enabled ? ask("disableMembership", "disableMembershipHelp", "set-enabled", { enabled: false })
          : ask("enableMembership", "enableMembershipHelp", "set-enabled", { enabled: true }),
        s.readOnly ? ask("makeWritable", "writableHelp", "set-read-only", { read_only: false })
          : ask("makeReadOnly", "readOnlyHelp", "set-read-only", { read_only: true }),
        !s.primary && ask("makePrimary", "primaryHelp", "set-primary"),
        removal(m)] };
    }), t("noMembers"))]);
}

function setPath(g, m, f) {
  const path = field({ label: t("localPath"), required: true, help: t("pathHelp") });
  dialog({ title: `${m.name}: ${f.name}`, help: t("setPathHelp"), button: t("save"), body: [path.row],
    run: () => change(`${plain(t("setPath"))}: ${m.name}, ${f.name}: ${path.get()}`, "add-member",
      { group: g.name, host: m.name, paths: { [f.name]: path.get() }, connect: false }) });
}

function connections(g) {
  return table([t("receiver"), t("sender"), t("state")], g.connections.map((c) => {
    const args = { group: g.name, receiver: c.receiver, sender: c.sender };
    const title = `${c.sender} → ${c.receiver}`;
    const back = g.connections.some((o) => o.receiver === c.sender
      && o.sender === c.receiver && o.enabled);
    const help = t("disconnectHelp", c.receiver, c.sender);
    const set = (enabled) => change(`${t(enabled ? "enable" : "disable")}: ${title}`,
      "set-connection", { ...args, enabled });
    return { name: title, cells: [c.receiver, c.sender,
      [onOff(c.enabled), c.enabled && !back && badge("warn", "!", t("oneWay")),
        c.enabled && !back && h("small", {}, t("oneWay"))]],
    menu: !g.sysvol && [
      c.enabled ? { text: t("disableConnection"), run: () => confirmation(
        t("disableConnection"), help, t("disable"), () => set(false)) }
        : { text: t("enable"), run: () => attempt(set(true)) },
      { text: t("removeConnection"), danger: true, run: () => confirmation(
        t("removeConnection"), help, t("remove"),
        () => change(`${t("remove")}: ${title}`, "disconnect", args)) }] };
  }), t("noConnections"));
}

function replicated(g) {
  return table([t("name"), t("fileFilter"), t("directoryFilter")], g.folders.map((f) => ({
    name: f.name, cells: [h("strong", {}, f.name), f.files ? h("code", {}, f.files) : "–",
      f.directories ? h("code", {}, f.directories) : "–"],
    menu: !g.sysvol && [
      { text: t("filters"), run: () => setFilter(g, f) },
      { text: t("removeReplicated"), danger: true, run: () => confirmation(
        t("removeReplicated"), t("removeReplicatedHelp", f.name), t("remove"),
        () => change(`${plain(t("removeReplicated"))} ${f.name}`, "remove-folder",
          { group: g.name, folder: f.name }), f.name) }] })), t("noReplicated"));
}

function setFilter(g, f) {
  const files = field({ label: t("fileFilter"), value: f.files });
  const directories = field({ label: t("directoryFilter"), value: f.directories });
  dialog({ title: f.name, help: t("filterHelp"), button: t("save"), body: [files.row, directories.row],
    run: () => change(`${plain(t("filters"))}: ${f.name}`, "set-filter",
      { group: g.name, name: f.name, files: files.get(), directories: directories.get() }) });
}

function addReplicated(g) {
  const name = field({ label: t("name"), required: true });
  dialog({ title: plain(t("addReplicated")), help: t("addReplicatedHelp"), button: t("add"),
    body: [name.row], run: () => change(`${plain(t("addReplicated"))} ${name.get()}`,
      "add-folder", { group: g.name, name: name.get() }) });
}

function addConnection(g) {
  const names = g.members.filter((m) => !m.missing).map((m) => m.name);
  const first = field({ label: t("firstMember"), options: names, value: names[0] });
  const second = field({ label: t("secondMember"), options: names, value: names[1] });
  dialog({ title: plain(t("addConnection")), help: t("addConnectionHelp"), button: t("add"),
    body: [first.row, second.row],
    run: async () => {
      if (first.get() === second.get()) throw new Error(t("needTwo"));
      await change(`${first.get()} ↔ ${second.get()}`, "connect",
        { group: g.name, hosts: [first.get(), second.get()] });
    } });
}

function needsPath(host, folder, path) {
  const system = (state.data.computers || []).find((c) => same(c.name, host))?.system || "";
  if (/windows/i.test(system) && !path) throw new Error(t("needWindowsPath", host, folder));
}

function addMember(g) {
  const server = computerField(t("server"));
  const paths = g.folders.map((f) => [f.name, field({
    label: `${t("localPath")}: ${f.name}`, plain: true, hint: "D:\\…" })]);
  const connect = field({ label: t("connectAll"), type: "checkbox", value: true });
  dialog({ title: plain(t("addMember")), help: t("addMemberHelp"), button: t("add"),
    body: [server.row, paths.map(([, p]) => p.row),
      paths.length > 0 && h("small", {}, t("pathHelp")), connect.row, computerList()],
    run: async () => {
      for (const [name, p] of paths) needsPath(server.get(), name, p.get());
      await change(`${plain(t("addMember"))} ${server.get()}`, "add-member", {
        group: g.name, host: server.get(), connect: connect.get(),
        paths: Object.fromEntries(paths.map(([n, p]) => [n, p.get()])) });
    } });
}

/* The assistant. What was entered stays when going back. */
function newGroup() {
  const entered = { name: "", folders: "", members: [{ host: "", paths: {} }, { host: "", paths: {} }],
    primary: null };
  const names = () => [...new Map(entered.folders.split("\n").map((n) => n.trim())
    .filter(Boolean).map((n) => [n.toLowerCase(), n])).values()];
  let step = 0;
  let leaveStep = () => {};
  const content = h("div", {});
  const where = h("p", { class: "step" });
  const steps = [
    () => {
      const name = field({ label: t("groupName"), required: true, value: entered.name });
      const folders = field({ label: t("folderNames"), required: true, lines: 3,
        value: entered.folders, help: t("folderNamesHelp") });
      leaveStep = (forward) => {
        entered.name = name.get();
        entered.folders = folders.get();
        if (forward && !names().length) throw new Error(t("needFolder"));
      };
      return [name.row, folders.row];
    },
    () => {
      const rows = entered.members.map((m, i) => {
        const host = field({ label: `${t("member")} ${i + 1}`, value: m.host, list: "computers",
          required: i < 2 });
        const paths = names().map((n) => [n, field({ label: `${t("localPath")}: ${n}`,
          value: m.paths[n] || "", plain: true, hint: "D:\\…" })]);
        return { host, paths, row: h("fieldset", {}, host.row, paths.map(([, p]) => p.row)) };
      });
      const keep = () => {
        entered.members = rows.map((r) => ({ host: r.host.get(),
          paths: Object.fromEntries(r.paths.map(([n, p]) => [n, p.get()])) }));
      };
      leaveStep = (forward) => {
        keep();
        if (!forward) return;
        const used = entered.members.filter((m) => m.host);
        const different = new Set(used.map((m) => m.host.split(".")[0].toLowerCase()));
        if (different.size < 2 || different.size !== used.length) throw new Error(t("needTwo"));
        for (const m of used) for (const n of names()) needsPath(m.host, n, m.paths[n]);
        entered.members = used;
      };
      return [rows.map((r) => r.row), h("small", {}, t("pathHelp")),
        h("button", { type: "button", onclick: () => {
          keep();
          entered.members.push({ host: "", paths: {} });
          show();
        } }, t("addRow")), computerList()];
    },
    () => {
      const hosts = entered.members.map((m) => m.host);
      const chosen = hosts.includes(entered.primary) ? entered.primary : hosts[0];
      const radios = hosts.map((host) => h("input", { type: "radio", name: "primary", value: host,
        id: "primary-" + host, checked: host === chosen }));
      leaveStep = () => { entered.primary = radios.find((r) => r.checked).value; };
      return [h("p", {}, t("primaryChoice")), h("fieldset", { "aria-label": t("wizardPrimary") },
        radios.map((r) => h("div", { class: "field check" }, r, h("label", { for: r.id }, r.value))))];
    },
    () => {
      leaveStep = () => {};
      return [h("dl", {}, h("dt", {}, t("groupName")), h("dd", {}, entered.name),
        h("dt", {}, t("folderNames")), h("dd", {}, names().join(", ")),
        h("dt", {}, t("members")), entered.members.map((m) => h("dd", {}, h("strong", {}, m.host),
          m.host === entered.primary && [" ", badge("note", t("isPrimary"))],
          names().map((n) => h("div", {}, `${n}: `, m.paths[n] ? h("code", {}, m.paths[n])
            : h("span", { class: "quiet" }, t("automatic"))))))), h("p", {}, t("checkHelp"))];
    },
  ];
  const titles = ["wizardName", "wizardMembers", "wizardPrimary", "wizardCheck"];
  let parts;
  const back = h("button", { type: "button", onclick: () => {
    leaveStep(false);
    parts.error.replaceChildren();
    step -= 1;
    show();
  } }, t("back"));
  function show() {
    content.replaceChildren(...[steps[step]()].flat(Infinity).filter(Boolean));
    where.textContent = `${t("step", step + 1, steps.length)}: ${t(titles[step])}`;
    back.hidden = step === 0;
    parts.box.dataset.button = t(step === steps.length - 1 ? "create" : "next");
    if (!parts.ok.disabled) parts.ok.textContent = parts.box.dataset.button;
    content.querySelector("input, textarea")?.focus();
  }
  dialog({ title: plain(t("newGroup")), body: [where, content], button: t("next"),
    onopen: (p) => { parts = p; p.cancel.after(back); show(); },
    run: async () => {
      if (step < steps.length - 1) {
        leaveStep(true);
        step += 1;
        show();
        return false;
      }
      await change(`${plain(t("newGroup"))} ${entered.name}`, "create-group", {
        group: entered.name, folders: names(), members: entered.members, primary: entered.primary });
      location.hash = link("replication", entered.name);
    } });
}

// --- this server, and what was done ------------------------------------------------

function duration(seconds) {
  const unit = seconds < 120 ? ["second", 1] : seconds < 7200 ? ["minute", 60] : ["hour", 3600];
  return new Intl.NumberFormat(state.lang, { style: "unit", unit: unit[0], unitDisplay: "long",
    maximumFractionDigits: 0 }).format(seconds / unit[1]);
}

function statusView() {
  const waiting = pending("status");
  if (waiting) return page(t("status"), null, [], waiting);
  const s = state.data.status;
  if (!s) return page(t("status"), null, [reload("status")], h("p", { class: "empty" }, t("noStatus")));
  const kinds = { current: "good", working: "note", connecting: "off", error: "bad", "read-only": "off" };
  const names = Object.keys(s.folders).sort();
  return page(t("status"), t("statusHelp", s.host) + " (dfsr-linux " + s.version + ")", [reload("status")],
    s.age > 90 && h("p", { class: "error", role: "alert" }, t("stale", duration(s.age))),
    s.problem && h("p", { class: "error", role: "alert" }, s.problem),
    !names.length && !s.problem && h("p", { class: "empty" }, t("noStatusFolders")),
    names.map((name) => {
      const f = s.folders[name];
      const partners = Object.entries(f.partners).sort();
      return h("section", {}, h("h2", {}, f.group ? `${f.group}: ${f.folder}` : name,
        f.readOnly && [" ", badge("note", t("readOnly"))]),
      h("p", { class: "facts" }, h("code", {}, f.path || ""),
        h("span", {}, `${t("lastScan")}: ${time(f.scanned)}`),
        h("span", {}, `${t("sendsTo")}: ${(f.sends || []).join(", ") || "–"}`)),
      f.error && h("p", { class: "error" }, f.error),
      f.waiting && h("p", { class: "notice" }, t("waiting")),
      table([t("partner"), t("receives"), t("lastContact"), t("lastChange")],
        partners.map(([host, p]) => ({ name: host, cells: [host,
          [badge(kinds[p.state] || "off", t("partner." + p.state)),
            p.state === "error" && h("small", {}, p.error)],
          time(p.last), p.changed ? [time(p.changed),
            h("small", {}, t("changedCount", p.stored, p.removed))] : "–"] })), t("noPartners")));
    }));
}

function historyView() {
  return page(t("history"), t("historyHelp"), [],
    state.history.length ? h("ol", { class: "history" }, state.history.map((e) => h("li", {},
      h("time", {}, time(e.when)), h("div", {}, h("strong", {}, e.title),
        e.failed && [" ", badge("bad", t("partner.error"))],
        e.lines.length ? h("pre", {}, e.lines.filter(Boolean).join("\n"))
          // Only the commands for groups can be repeated without an effect.
          : h("small", {}, t(e.what === "groups" ? "nothingToDo" : "done"))))))
      : h("p", { class: "empty" }, t("historyEmpty")));
}

// --- start -------------------------------------------------------------------------

addEventListener("hashchange", () => {
  state.drawer = false;
  draw();
  if (state.session) $("content").focus();
});
addEventListener("pointerdown", (event) => {
  if (openMenu && !openMenu.element.contains(event.target)) closeMenu();
});
try {
  const session = JSON.parse(sessionStorage.getItem("session"));
  if (session) enter(session);
  else drawLogin();
} catch {
  drawLogin();
}
