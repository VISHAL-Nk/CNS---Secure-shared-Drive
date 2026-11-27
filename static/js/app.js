/* Secure Shared Drive - single-page UI (vanilla JS).
 * All dynamic content is inserted with textContent / createTextNode through h(),
 * never innerHTML, so filenames or log details can never execute as markup. */
(() => {
  "use strict";

  const PERM_LABEL = { r: "Read", w: "Write", x: "Execute" };
  const PERM_HINT = {
    r: "Read: preview / download a file",
    w: "Write: replace or delete a file; upload into a folder",
    x: "Execute: run the integrity check on a file; open a folder",
  };
  const ROLE_LABEL = { student: "Student", ta: "Teaching Assistant", faculty: "Faculty" };
  const ROLES = ["student", "ta", "faculty"];

  const state = { user: null, csrf: "", config: { demo: false, accounts: [] }, view: "drive", folder: null };
  const $app = document.getElementById("app");
  const $toasts = document.getElementById("toasts");

  // ------------------------------------------------------------ helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") el.className = v;
        else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? "" : v);
      }
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  const fmtSize = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(2) + " MB");
  const fmtTime = (iso) => { const d = new Date(iso); return isNaN(d) ? iso : d.toLocaleString(); };
  const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + "\u2026" : s);

  async function api(path, { method = "GET", json, form, raw } = {}) {
    const headers = {};
    if (method !== "GET") headers["X-CSRF-Token"] = state.csrf;
    let body;
    if (json !== undefined) { headers["Content-Type"] = "application/json"; body = JSON.stringify(json); }
    if (form) body = form;
    const res = await fetch("/api" + path, { method, headers, body, credentials: "same-origin" });
    if (raw && res.ok) return res;
    let data = null;
    if ((res.headers.get("content-type") || "").includes("application/json")) data = await res.json();
    if (!res.ok) {
      const err = new Error((data && data.error) || res.statusText || "Request failed");
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function toast(msg, kind = "info") {
    const t = h("div", { class: "toast " + kind, role: "status" }, msg);
    $toasts.append(t);
    setTimeout(() => t.classList.add("out"), 4300);
    setTimeout(() => t.remove(), 4800);
  }

  function fail(e) {
    if (e.status === 401 && state.user) {
      state.user = null; state.folder = null;
      toast("Session expired \u2014 please sign in again", "error");
      refreshSession().then(render);
      return;
    }
    if (e.status === 403) toast("\u26D4 " + e.message + " \u2014 attempt logged", "deny");
    else if (e.status === 404) toast("\u26D4 Not found, or you hold no rights on it \u2014 attempt logged", "deny");
    else toast(e.message || "Something went wrong", "error");
  }

  function modal(title, body, buttons = [{ label: "Close" }]) {
    const close = () => overlay.remove();
    const overlay = h("div", { class: "overlay", onclick: (e) => { if (e.target === overlay) close(); } },
      h("div", { class: "modal", role: "dialog", "aria-modal": "true" },
        h("h2", null, title), body,
        h("div", { class: "modal-actions" }, buttons.map((b) =>
          h("button", { class: "btn " + (b.kind || ""), onclick: async () => {
            if (b.onclick) { const keep = await b.onclick(); if (keep === false) return; }
            close();
          } }, b.label)))));
    document.body.append(overlay);
    return close;
  }

  function permChips(p) {
    return h("span", { class: "perms", title: p ? "Rights: " + p : "No rights" },
      ["r", "w", "x"].map((c) => h("span", { class: "perm" + (p.includes(c) ? " on" : ""), title: PERM_HINT[c] }, c)));
  }
  const roleBadge = (role) => h("span", { class: "badge role-" + role }, ROLE_LABEL[role] || role);

  // ------------------------------------------------------------ session
  async function refreshSession() {
    const me = await api("/me");
    state.user = me.user;
    state.csrf = me.csrf;
  }

  async function logout() {
    try { await api("/logout", { method: "POST" }); } catch (_) { /* ignore */ }
    state.user = null; state.folder = null; state.view = "drive";
    await refreshSession();
    render();
  }

  // ------------------------------------------------------------ login view
  function viewLogin() {
    const err = h("div", { class: "form-error", role: "alert" });
    const u = h("input", { type: "text", autocomplete: "username", required: true, placeholder: "e.g. student1" });
    const p = h("input", { type: "password", autocomplete: "current-password", required: true, placeholder: "Password" });
    const form = h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      try {
        const d = await api("/login", { method: "POST", json: { username: u.value, password: p.value } });
        state.user = d.user; state.csrf = d.csrf; state.view = "drive"; state.folder = null;
        render();
      } catch (ex) { err.textContent = ex.message; p.value = ""; }
    } },
      h("label", { class: "fld" }, "Username", u),
      h("label", { class: "fld" }, "Password", p),
      err,
      h("button", { class: "btn primary", type: "submit" }, "Sign in"));

    const demo = state.config.demo && state.config.accounts.length
      ? h("div", { class: "demo-box" },
          h("div", { class: "lbl" }, "Demo accounts \u2014 click to fill"),
          state.config.accounts.map((a) => h("button", { type: "button", class: "chip", onclick: () => {
            u.value = a.username; p.value = a.password; err.textContent = "";
          } }, a.username + " \u00B7 " + ROLE_LABEL[a.role])),
          h("p", { class: "muted small" }, "Shown only because the server runs in demo mode (SDRIVE_DEMO=1)."))
      : null;

    return h("div", { class: "login-wrap" },
      h("div", { class: "login-card" },
        h("div", { class: "brand-big" }, h("img", { src: "/static/favicon.svg", alt: "" }), h("h1", null, "Secure Shared Drive")),
        h("p", { class: "lead" }, "Access Control Matrix \u00B7 AES-256-GCM at rest \u00B7 tamper-evident audit log"),
        form, demo));
  }

  // ------------------------------------------------------------ shell
  function shell(content) {
    const nav = [["drive", "My Drive"]];
    if (state.user.role === "faculty") nav.push(["matrix", "Access Matrix"], ["users", "Users"], ["audit", "Audit Log"], ["network", "Network Security"]);
    return h("div", { class: "layout" },
      h("header", { class: "topbar" },
        h("div", { class: "brand" }, h("img", { src: "/static/favicon.svg", alt: "" }), "Secure Shared Drive"),
        h("div", { class: "who" },
          h("span", { class: "who-name" }, state.user.display_name), roleBadge(state.user.role),
          h("button", { class: "btn ghost", onclick: logout }, "Sign out"))),
      h("div", { class: "body" },
        h("nav", { class: "sidenav" },
          nav.map(([key, label]) => h("button", { class: state.view === key ? "active" : "", onclick: () => {
            state.view = key; if (key === "drive") state.folder = null; render();
          } }, label)),
          h("div", { class: "legend" },
            h("strong", null, "Rights"), h("br"),
            "r \u2014 read", h("br"), "w \u2014 write / delete", h("br"), "x \u2014 execute (verify / open)")),
        h("main", { class: "main" }, content)));
  }

  const views = { drive: viewDrive, matrix: viewMatrix, users: viewUsers, audit: viewAudit, network: viewNetwork };

  function render() {
    if (!state.user) { $app.replaceChildren(viewLogin()); return; }
    const main = h("div", { class: "content" });
    $app.replaceChildren(shell(main));
    Promise.resolve(views[state.view](main)).catch(fail);
  }

  // ------------------------------------------------------------ drive
  async function viewDrive(main) {
    return state.folder ? driveFolder(main) : driveRoot(main);
  }

  async function driveRoot(main) {
    main.append(h("div", { class: "page-head" },
      h("div", null, h("h1", null, "My Drive"),
        h("p", { class: "muted" }, "Only folders on which you hold at least one right are listed.")),
      state.user.role === "faculty" ? h("button", { class: "btn primary", onclick: newFolderModal }, "+ New folder") : null));
    const grid = h("div", { class: "folder-grid" });
    main.append(grid);
    const { folders } = await api("/folders");
    if (!folders.length) { grid.replaceWith(h("div", { class: "empty" }, "No folders are shared with you yet.")); return; }
    folders.forEach((f) => grid.append(
      h("button", { class: "folder-card", onclick: () => { state.folder = f; render(); } },
        h("div", { class: "folder-ico" }, "\uD83D\uDCC1"),
        h("div", { class: "folder-name" }, f.name),
        h("div", { class: "folder-meta" }, "Your rights", permChips(f.perms)))));
  }

  function actBtn(label, perm, perms, handler) {
    const has = perms.includes(perm);
    return h("button", { class: "act" + (has ? "" : " locked"),
      title: has ? PERM_HINT[perm] : `You lack '${perm}'. Click to attempt \u2014 the server will deny it and log it.`,
      onclick: handler }, label);
  }

  async function driveFolder(main) {
    const folderId = state.folder.id;
    let data;
    try { data = await api(`/folders/${folderId}/files`); }
    catch (e) { state.folder = null; fail(e); render(); return; }
    const { folder, files } = data;

    const uploader = h("input", { type: "file", class: "hidden", onchange: async () => {
      const f = uploader.files[0]; if (!f) return;
      const fd = new FormData(); fd.append("file", f);
      try { await api(`/folders/${folderId}/files`, { method: "POST", form: fd }); toast(`Encrypted and stored \u201C${f.name}\u201D`, "ok"); render(); }
      catch (e) { fail(e); }
      uploader.value = "";
    } });

    main.append(h("div", { class: "page-head" },
      h("div", { class: "crumb" },
        h("button", { class: "back", onclick: () => { state.folder = null; render(); } }, "\u2190 My Drive"),
        h("h1", null, folder.name), permChips(folder.perms)),
      h("div", null, uploader,
        h("button", { class: "btn primary" + (folder.perms.includes("w") ? "" : " locked"),
          title: folder.perms.includes("w") ? "Upload (encrypted with AES-256-GCM)" : "You lack 'w' on this folder \u2014 the attempt will be denied and logged",
          onclick: () => uploader.click() }, "\u2B06 Upload file"))));

    if (!files.length) { main.append(h("div", { class: "empty" }, "No files here that you can access.")); return; }

    const rows = files.map((f) => h("tr", null,
      h("td", null, h("span", { class: "fname" }, "\uD83D\uDCC4 " + f.name)),
      h("td", null, f.owner || "\u2014"),
      h("td", null, fmtSize(f.size)),
      h("td", null, fmtTime(f.updated_at)),
      h("td", null, permChips(f.perms)),
      h("td", null,
        actBtn("Preview", "r", f.perms, () => previewFile(f)),
        actBtn("Download", "r", f.perms, () => downloadFile(f)),
        actBtn("Replace", "w", f.perms, () => replaceFile(f)),
        actBtn("Verify", "x", f.perms, () => verifyFile(f)),
        actBtn("Delete", "w", f.perms, () => deleteFile(f)))));
    main.append(h("div", { class: "table-wrap" }, h("table", { class: "grid" },
      h("thead", null, h("tr", null, ["Name", "Owner", "Size", "Modified", "My rights", "Actions"].map((t) => h("th", null, t)))),
      h("tbody", null, rows))));
    main.append(h("p", { class: "muted small" },
      "Greyed buttons with a lock are actions you have no right for. You can still click them \u2014 the server enforces the matrix, denies the request and writes it to the audit log."));
  }

  async function previewFile(f) {
    try {
      const d = await api(`/files/${f.id}/preview`);
      modal(f.name, d.previewable
        ? h("div", null, h("pre", { class: "preview" }, d.text), d.truncated ? h("p", { class: "muted small" }, "Showing the first 64 KB.") : null)
        : h("p", null, "Binary or non-UTF-8 content (" + fmtSize(d.size) + ") \u2014 use Download instead."));
    } catch (e) { fail(e); }
  }

  async function downloadFile(f) {
    try {
      const res = await api(`/files/${f.id}/download`, { raw: true });
      const url = URL.createObjectURL(await res.blob());
      const a = h("a", { href: url, download: f.name });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast("Decrypted and downloaded \u201C" + f.name + "\u201D", "ok");
    } catch (e) { fail(e); }
  }

  function replaceFile(f) {
    const input = h("input", { type: "file", class: "hidden", onchange: async () => {
      if (!input.files[0]) return;
      const fd = new FormData(); fd.append("file", input.files[0]);
      try { await api(`/files/${f.id}/content`, { method: "PUT", form: fd }); toast("Re-encrypted with a fresh data key", "ok"); render(); }
      catch (e) { fail(e); }
      input.remove();
    } });
    document.body.append(input);
    input.click();
  }

  async function verifyFile(f) {
    try {
      const d = await api(`/files/${f.id}/verify`, { method: "POST" });
      if (d.ok) toast(`\u2714 Integrity OK \u2014 ${d.algorithm}, ${fmtSize(d.size)}`, "ok");
      else toast("\u2716 INTEGRITY FAILURE: " + d.reason, "error");
    } catch (e) { fail(e); }
  }

  function deleteFile(f) {
    modal("Delete file?", h("p", null, "\u201C" + f.name + "\u201D and its ciphertext will be permanently removed."), [
      { label: "Cancel" },
      { label: "Delete", kind: "danger", onclick: async () => {
        try { await api(`/files/${f.id}`, { method: "DELETE" }); toast("File deleted", "ok"); render(); }
        catch (e) { fail(e); }
      } }]);
  }

  function newFolderModal() {
    const name = h("input", { type: "text", maxlength: "60", placeholder: "Folder name" });
    const boxes = {};
    const defF = { student: "x", ta: "rx", faculty: "rwx" };
    const defN = { student: "", ta: "r", faculty: "rwx" };
    const mk = (kind, role, def) => ["r", "w", "x"].map((p) => {
      const cb = h("input", { type: "checkbox" }); cb.checked = def[role].includes(p);
      boxes[`${kind}:${role}:${p}`] = cb;
      return h("label", { class: "cb" }, cb, p);
    });
    const grid = h("table", { class: "tpl" },
      h("thead", null, h("tr", null, h("th", null, "Role"), h("th", null, "Rights on the folder"), h("th", null, "Default rights on new files"))),
      h("tbody", null, ROLES.map((r) => h("tr", null, h("th", null, ROLE_LABEL[r]), h("td", null, mk("folder", r, defF)), h("td", null, mk("file", r, defN))))));
    const collect = (kind) => Object.fromEntries(ROLES.map((r) => [r, ["r", "w", "x"].filter((p) => boxes[`${kind}:${r}:${p}`].checked).join("")]));
    modal("New folder", h("div", null,
      h("label", { class: "fld" }, "Name", name),
      h("p", { class: "muted small" }, "These templates stamp the Access Control Matrix for every existing and future user. The creator always receives rwx. You can edit any cell afterwards in the matrix."),
      grid), [
      { label: "Cancel" },
      { label: "Create folder", kind: "primary", onclick: async () => {
        try {
          await api("/folders", { method: "POST", json: { name: name.value, folder_tpl: collect("folder"), file_tpl: collect("file") } });
          toast("Folder created", "ok"); render();
        } catch (e) { fail(e); return false; }
      } }]);
  }

  // ------------------------------------------------------------ matrix (faculty)
  async function viewMatrix(main) {
    main.append(h("div", { class: "page-head" },
      h("div", null, h("h1", null, "Access Control Matrix"),
        h("p", { class: "muted" }, "Rows are subjects (users); columns are objects. Click a cell to change rights \u2014 every change is audit-logged and effective immediately."))));
    const data = await api("/matrix");
    const folders = data.objects.filter((o) => o.type === "folder");
    const filesOf = (f) => data.objects.filter((o) => o.parent_id === f.id);
    const columns = folders.flatMap((f) => [f, ...filesOf(f)]);

    main.append(h("div", { class: "legend-row" },
      h("span", null, h("span", { class: "perm on" }, "r"), " read"),
      h("span", null, h("span", { class: "perm on" }, "w"), " write / delete / upload"),
      h("span", null, h("span", { class: "perm on" }, "x"), " execute (verify / open)"),
      h("span", null, "\u2013 = no access (default deny)")));

    const thead = h("thead", null,
      h("tr", null, h("th", { rowspan: "2", class: "corner" }, "Subject \u2193  Object \u2192"),
        folders.map((f) => h("th", { colspan: String(1 + filesOf(f).length), class: "grp" }, "\uD83D\uDCC1 " + f.name))),
      h("tr", null, folders.map((f) => [
        h("th", { class: "folder", title: f.name + " (folder itself)" }, "(folder)"),
        filesOf(f).map((fl) => h("th", { title: fl.name }, trunc(fl.name, 16))),
      ])));

    const cellClass = (p, edited) => "cell" + (p ? "" : " none") + (p.includes("r") ? " has-r" : p.includes("w") ? " has-w" : p === "x" ? " only-x" : "") + (edited ? " edited" : "");
    const tbody = h("tbody");
    data.users.forEach((u) => {
      const tr = h("tr", null, h("th", { class: "rowh" }, h("div", { class: "u-name" }, u.username), roleBadge(u.role)));
      columns.forEach((obj) => {
        const key = `${u.id}:${obj.id}`;
        const c = data.cells[key] || { p: "", s: "template" };
        const td = h("td", { class: cellClass(c.p, c.s === "admin"), title: `${u.username} on ${obj.name} (source: ${c.s})` }, c.p || "\u2013");
        td.addEventListener("click", () => editCell(u, obj, data, key, td, cellClass));
        tr.append(td);
      });
      tbody.append(tr);
    });
    main.append(h("div", { class: "matrix-wrap" }, h("table", { class: "matrix" }, thead, tbody)));
  }

  function editCell(user, obj, data, key, td, cellClass) {
    const cur = data.cells[key] || { p: "", s: "template" };
    const boxes = {};
    const row = h("div", null, ["r", "w", "x"].map((p) => {
      const cb = h("input", { type: "checkbox" }); cb.checked = cur.p.includes(p); boxes[p] = cb;
      return h("label", { class: "cb" }, cb, `${p} \u2014 ${PERM_LABEL[p]}`);
    }));
    modal("Edit matrix cell", h("div", null,
      h("dl", { class: "kv" },
        h("dt", null, "Subject"), h("dd", null, user.username, " ", roleBadge(user.role)),
        h("dt", null, "Object"), h("dd", null, obj.name, " (", obj.type, ")"),
        h("dt", null, "Current"), h("dd", null, cur.p || "\u2013", "  \u00B7 source: ", cur.s)),
      h("p", { class: "small muted" }, "Tick the rights this subject should hold on this object:"),
      row), [
      { label: "Cancel" },
      { label: "Save", kind: "primary", onclick: async () => {
        const perms = ["r", "w", "x"].filter((p) => boxes[p].checked).join("");
        try {
          await api("/matrix", { method: "PUT", json: { user_id: user.id, object_id: obj.id, perms } });
          data.cells[key] = { p: perms, s: "admin" };
          td.className = cellClass(perms, true); td.textContent = perms || "\u2013";
          toast(`${user.username} on ${obj.name}: ${cur.p || "-"} \u2192 ${perms || "-"}`, "ok");
        } catch (e) { fail(e); return false; }
      } }]);
  }

  // ------------------------------------------------------------ users (faculty)
  async function viewUsers(main) {
    main.append(h("div", { class: "page-head" }, h("div", null, h("h1", null, "Users"),
      h("p", { class: "muted" }, "New users receive matrix rights automatically from each folder's role template."))));
    const { users } = await api("/users");
    main.append(h("div", { class: "table-wrap" }, h("table", { class: "grid" },
      h("thead", null, h("tr", null, ["Username", "Name", "Role", "Created"].map((t) => h("th", null, t)))),
      h("tbody", null, users.map((u) => h("tr", null, h("td", null, h("strong", null, u.username)), h("td", null, u.display_name), h("td", null, roleBadge(u.role)), h("td", null, fmtTime(u.created_at))))))));

    const un = h("input", { type: "text", placeholder: "username", maxlength: "32" });
    const dn = h("input", { type: "text", placeholder: "Display name", maxlength: "60" });
    const pw = h("input", { type: "password", placeholder: "min 8 chars, letter + digit", autocomplete: "new-password" });
    const role = h("select", null, ROLES.map((r) => h("option", { value: r }, ROLE_LABEL[r])));
    const err = h("div", { class: "form-error" });
    main.append(h("h2", { class: "mt" }, "Add user"), h("form", { class: "folder-grid", onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      try {
        await api("/users", { method: "POST", json: { username: un.value, display_name: dn.value, password: pw.value, role: role.value } });
        toast("User created", "ok"); render();
      } catch (ex) { err.textContent = ex.message; }
    } },
      h("label", { class: "fld" }, "Username", un), h("label", { class: "fld" }, "Display name", dn),
      h("label", { class: "fld" }, "Password", pw), h("label", { class: "fld" }, "Role", role),
      h("div", null, h("button", { class: "btn primary", type: "submit" }, "Create user"), err)));
  }

  // ------------------------------------------------------------ audit (faculty)
  async function viewAudit(main) {
    let decision = "";
    const status = h("div", { class: "chain-status hidden" });
    const tbody = h("tbody");
    const select = h("select", { onchange: () => { decision = select.value; load(); } },
      [["", "All decisions"], ["DENY", "Denied only"], ["ALLOW", "Allowed only"], ["INFO", "Info only"]].map(([v, l]) => h("option", { value: v }, l)));

    async function load() {
      const d = await api("/audit?limit=200" + (decision ? "&decision=" + decision : ""));
      tbody.replaceChildren(...d.entries.map((e) => h("tr", { class: e.decision === "DENY" ? "deny-row" : "" },
        h("td", { class: "mono" }, "#" + e.id), h("td", null, fmtTime(e.ts)), h("td", null, e.username),
        h("td", null, h("strong", null, e.action)), h("td", null, e.object_name || "\u2014"),
        h("td", { class: "mono" }, e.perm || "\u2014"), h("td", null, h("span", { class: "dec " + e.decision }, e.decision)),
        h("td", null, e.detail || ""), h("td", { class: "mono", title: e.hash }, e.hash.slice(0, 10) + "\u2026"))));
    }

    async function verify() {
      try {
        const r = await api("/audit/verify");
        status.className = "chain-status " + (r.ok ? "ok" : "bad");
        status.textContent = r.ok
          ? `\u2714 Chain intact \u2014 ${r.checked} entries verified (keyed hash chain + signed head anchor).`
          : `\u2716 TAMPERING DETECTED${r.first_bad_id ? " at entry #" + r.first_bad_id : ""}: ${r.reason}`;
        load();
      } catch (e) { fail(e); }
    }

    main.append(h("div", { class: "page-head" }, h("div", null, h("h1", null, "Audit Log"),
      h("p", { class: "muted" }, "Every access attempt \u2014 allowed or denied \u2014 is appended to a keyed hash chain: hash\u1D62 = HMAC-SHA256(key, hash\u1D62\u208B\u2081 \u2016 entry\u1D62)."))));
    main.append(h("div", { class: "toolbar" }, select,
      h("button", { class: "btn", onclick: () => load().catch(fail) }, "Refresh"),
      h("button", { class: "btn primary", onclick: verify }, "Verify chain")), status);
    main.append(h("div", { class: "table-wrap" }, h("table", { class: "grid" },
      h("thead", null, h("tr", null, ["#", "Time", "User", "Action", "Object", "Right", "Decision", "Detail", "Hash"].map((t) => h("th", null, t)))), tbody)));
    await load();
  }


  // ------------------------------------------------------------ network security dashboard
  async function viewNetwork(main) {
    const body = h("div", { class: "net-body" });
    let timer = null;
    const stat = (label, value, hint) => h("div", { class: "stat" },
      h("div", { class: "stat-v" }, String(value)), h("div", { class: "stat-l" }, label), hint ? h("div", { class: "stat-h" }, hint) : null);
    const table = (head, rows, empty) => rows.length
      ? h("div", { class: "table-wrap" }, h("table", { class: "grid" },
          h("thead", null, h("tr", null, head.map((t) => h("th", null, t)))), h("tbody", null, rows)))
      : h("div", { class: "empty small" }, empty);

    async function unblock(ip) {
      try { await api("/net/unblock", { method: "POST", json: { ip } }); toast("Unblocked " + ip, "ok"); load(); } catch (e) { fail(e); }
    }
    async function setMode(mode) {
      try { await api("/net/mode", { method: "PUT", json: { mode } }); toast("Mode set to " + mode.toUpperCase(), "ok"); load(); } catch (e) { fail(e); }
    }

    async function load() {
      const d = await api("/net/status");
      if (!d.enabled) {
        body.replaceChildren(h("div", { class: "empty" },
          "The network perimeter is not running. Start the secured deployment with ", h("code", null, "python run_secure.py"),
          " and open https://localhost:8443."));
        return;
      }
      const fw = d.firewall, ids = d.ids, tls = d.tls || {};
      const sevClass = { high: "DENY", medium: "WARN", low: "INFO" };
      body.replaceChildren(
        h("div", { class: "stats" },
          stat("Requests allowed", fw.stats.allowed), stat("Requests dropped", fw.stats.dropped),
          stat("IPs blocked now", fw.blocklist.length), stat("IDS alerts", Object.values(ids.counts).reduce((a, b) => a + b, 0)),
          stat("Mode", ids.mode.toUpperCase(), ids.mode === "ips" ? "detect + block" : "detect only")),
        h("div", { class: "toolbar" },
          h("span", { class: "muted" }, "Detection mode:"),
          h("button", { class: "btn" + (ids.mode === "ids" ? " primary" : ""), onclick: () => setMode("ids") }, "IDS (alert)"),
          h("button", { class: "btn" + (ids.mode === "ips" ? " primary" : ""), onclick: () => setMode("ips") }, "IPS (alert + block)"),
          h("button", { class: "btn", onclick: () => load().catch(fail) }, "Refresh")),
        h("h2", null, "TLS"),
        h("div", { class: "nkv" },
          [["Protocols", (tls.min_version || "") + " minimum, " + (tls.preferred || "") + " preferred"],
           ["Server certificate", tls.cert_subject], ["Issued by", tls.issuer],
           ["Expires / signature", (tls.expires || "") + " / " + (tls.sig || "")],
           ["Client certificates (mTLS)", tls.mutual_tls ? "required" : "optional / off"],
           ["HSTS", tls.hsts], ["Revoked client certs", tls.revoked]]
            .map(([k, v]) => h("div", { class: "nkv-row" }, h("span", { class: "k" }, k), h("span", { class: "v" }, String(v ?? "\u2014"))))),
        h("h2", null, "Blocked sources (IPS)"),
        table(["Source IP", "Reason", "Seconds left", ""], fw.blocklist.map((b) => h("tr", null,
          h("td", { class: "mono" }, b.ip), h("td", null, b.reason), h("td", null, b.seconds_left),
          h("td", null, h("button", { class: "btn small", onclick: () => unblock(b.ip) }, "Unblock")))), "No source is currently blocked."),
        h("h2", null, "Recent alerts"),
        table(["Time", "Source", "User", "Rule", "Severity", "Action", "Detail"], d.events.map((e) => h("tr", { class: e.action === "BLOCK" ? "deny-row" : "" },
          h("td", null, e.ts), h("td", { class: "mono" }, e.ip), h("td", null, e.user), h("td", null, h("strong", null, e.sig)),
          h("td", null, h("span", { class: "dec " + (sevClass[e.severity] || "INFO") }, e.severity)),
          h("td", null, e.action), h("td", null, e.msg))), "No alerts yet."),
        h("h2", null, "Firewall rules (first match wins, default deny)"),
        table(["#", "Action", "Methods", "Path", "Role", "Source", "Note"], fw.rules.map((r, i) => h("tr", null,
          h("td", null, i + 1), h("td", null, h("span", { class: "dec " + (r.action === "ALLOW" ? "ALLOW" : "DENY") }, r.action)),
          h("td", { class: "mono" }, r.methods.join(",")), h("td", { class: "mono" }, r.path), h("td", null, r.role),
          h("td", { class: "mono" }, r.src), h("td", null, r.comment || ""))), ""),
        h("h2", null, "Connection tracking"),
        table(["Source IP", "State", "Active", "Total"], fw.connections.map((c) => h("tr", null,
          h("td", { class: "mono" }, c.ip), h("td", null, c.state), h("td", null, c.active), h("td", null, c.total))), "No connections tracked yet."),
        h("p", { class: "muted" }, "Drop reasons: " + (Object.entries(fw.stats.by_reason).map(([k, v]) => k + "=" + v).join(", ") || "none")),
        h("h2", null, "Detection rules"),
        table(["Rule", "Severity", "Bans source", "Description"], ids.signatures.map((s) => h("tr", null,
          h("td", { class: "mono" }, s.id), h("td", null, s.severity), h("td", null, s.ban ? "yes" : "no"), h("td", null, s.desc))), ""));
    }

    main.append(h("div", { class: "page-head" }, h("div", null, h("h1", null, "Network Security"),
      h("p", { class: "muted" }, "TLS gateway \u2192 stateful firewall \u2192 IDS/IPS \u2192 access-control matrix. Live view, refreshes every 5 s."))), body);
    await load();
    timer = setInterval(() => { if (state.view !== "network" || !document.body.contains(body)) { clearInterval(timer); return; } load().catch(() => {}); }, 5000);
  }

  // ------------------------------------------------------------ boot
  (async function init() {
    try {
      state.config = await api("/config");
      await refreshSession();
    } catch (e) { toast("Cannot reach the server: " + e.message, "error"); }
    render();
  })();
})();
