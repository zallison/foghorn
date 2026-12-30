/* records.js — record management for writable record backends.
 * GET  /api/v1/admin/capabilities            gates plugins, validate/apply/delete, file_paths
 * POST /api/v1/admin/records/{target}/list   temporary + permanent records
 * POST /api/v1/admin/records/{target}/validate | apply | delete | purge_expired
 * A single backend selector picks the plugin instance (etc_hosts or zone_records);
 * the table below shows both temporary (runtime) and permanent (file/inline)
 * records for it. Destructive actions use a two-step armed confirm.
 */
(function () {
  "use strict";
  const FH = window.FH;
  const content = FH.boot();

  const QTYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "PTR"];
  const COLS = [
    { key: "__backend", label: "Backend" },
    { key: "record_kind", label: "Kind" },
    { key: "__name", label: "Name" },
    { key: "qtype", label: "Type" },
    { key: "value", label: "Value", mono: true },
    { key: "ttl", label: "TTL", num: true },
    { key: "source", label: "Source" },
    { key: "expires_at", label: "Expires" },
    { key: "created_at", label: "Created" },
  ];

  // ---------- live state ----------
  let caps = null;
  let capsErr = null;
  let capsPromise = null;
  const listCache = Object.create(null); // "target|plugin" -> Promise
  const st = {
    backend: null, // selected "target|plugin" key
    form: Object.create(null), // backendKey -> {field: value}
    msg: Object.create(null), // backendKey -> {kind, title, body}
    armed: Object.create(null), // "apply" | "del:<idx>" | "purge" -> true
    listSeq: 0,
    rowsCache: Object.create(null), // backendKey -> items
    seq: 0,
  };

  function errorText(e) {
    if (!e) return "";
    if (e.kind === "auth")
      return "The admin API rejected the stored token (HTTP 401). Set a valid token with the key button in the topbar.";
    if (e.status) return "HTTP " + e.status + " from " + (e.message || "the admin API") + ".";
    return e.message || "Could not reach the admin API.";
  }

  function getCaps() {
    if (!capsPromise) {
      capsPromise = FH.api.json("/api/v1/admin/capabilities").then(function (d) {
        caps = d || {};
        capsErr = null;
        return caps;
      });
    }
    return capsPromise;
  }
  function invalidate() {
    caps = null;
    capsErr = null;
    capsPromise = null;
    for (const k of Object.keys(listCache)) delete listCache[k];
    st.msg = Object.create(null);
    st.armed = Object.create(null);
  }

  // Every writable record backend is a plugin instance; etc_hosts and
  // zone_records plugins are both selectable here.
  function backends() {
    const rec = (caps && caps.records) || {};
    const out = [];
    const eh = Array.isArray(rec.etc_hosts_plugins) ? rec.etc_hosts_plugins : [];
    const zr = Array.isArray(rec.zone_records_plugins) ? rec.zone_records_plugins : [];
    eh.forEach(function (p) {
      out.push({ target: "etc_hosts", plugin: String(p) });
    });
    zr.forEach(function (p) {
      out.push({ target: "zone_records", plugin: String(p) });
    });
    return out.filter(function (b) {
      return b.plugin;
    });
  }
  function backendKey(b) {
    return b.target + "|" + b.plugin;
  }
  function curBackend() {
    const bs = backends();
    if (!bs.length) return null;
    return (
      bs.find(function (b) {
        return backendKey(b) === st.backend;
      }) || bs[0]
    );
  }
  function capsGate() {
    const rec = (caps && caps.records) || {};
    return {
      validate: rec.validate_supported !== false,
      apply: rec.apply_supported !== false,
      delete: rec.delete_supported !== false,
    };
  }
  function filePathsFor(plugin) {
    const rec = (caps && caps.records) || {};
    const fp = rec.file_paths ? rec.file_paths[plugin] : null;
    return Array.isArray(fp) ? fp.filter(Boolean) : [];
  }
  function canPersistDelete(plugin) {
    return filePathsFor(plugin).length > 0;
  }

  function listKey(target, plugin) {
    return target + "|" + plugin;
  }
  function getRows(target, plugin) {
    const key = listKey(target, plugin);
    if (!listCache[key]) {
      listCache[key] = FH.api.post("/api/v1/admin/records/" + target + "/list", {
        plugin: plugin,
        include_expired: true,
        limit: 500,
      }).then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status + " " + (r.body && r.body.detail));
        const d = r.body || {};
        return Array.isArray(d.items) ? d.items : [];
      });
    }
    return listCache[key];
  }

  function postOp(op, target, body) {
    return FH.api.post("/api/v1/admin/records/" + target + "/" + op, body);
  }

  function dash() {
    return '<span style="color:var(--meta)">–</span>';
  }
  function fmtTs(v) {
    if (!v) return dash();
    const raw = String(v);
    let ts = Date.parse(raw);
    if (isNaN(ts)) ts = Date.parse(raw + "Z");
    const rel = isNaN(ts) ? "" : FH.relTime(ts);
    return (
      '<span class="mono" style="font-size:var(--text-xs)" title="' + FH.esc(raw) + '">' +
      FH.esc(rel || String(v).slice(0, 19) + "Z") + "</span>"
    );
  }
  function fmtCell(v) {
    if (v == null || v === "") return dash();
    return FH.esc(v);
  }

  // ---------- result rendering ----------
  function resultHtml(res) {
    if (res == null) return "";
    if (typeof res === "object" && res.allowed !== undefined) {
      const ok = !!res.allowed;
      let out =
        FH.badge(ok ? "allowed" : "denied", ok ? "success" : "error") +
        (res.reason ? " <span>" + FH.esc(res.reason) + "</span>" : "");
      return out;
    }
    if (typeof res === "object") {
      let dl = '<dl class="kv">';
      Object.keys(res).sort().forEach(function (k) {
        dl += "<dt>" + FH.esc(k) + "</dt><dd>" + fmtCell(res[k]) + "</dd>";
      });
      return dl + "</dl>";
    }
    return '<span class="mono">' + FH.esc(res) + "</span>";
  }

  function msgHtml(bk) {
    const m = st.msg[bk];
    if (!m) return "";
    return (
      '<div class="state-block' + (m.kind === "err" ? " state-block--error" : "") + '" data-rmsg ' +
      'style="text-align:left;align-items:flex-start;padding:var(--space-3) 0">' +
      '<p class="state-block__title">' + FH.esc(m.title) + "</p>" +
      (m.body ? '<div style="margin-top:8px">' + m.body + "</div>" : "") +
      "</div>"
    );
  }

  // ---------- sections ----------
  function backendBar(backend, allBackends) {
    const opts = allBackends
      .map(function (b) {
        return (
          '<option value="' + FH.esc(backendKey(b)) + '"' +
          (backendKey(b) === backendKey(backend) ? " selected" : "") +
          ">" + FH.esc(b.plugin) + "</option>"
        );
      })
      .join("");
    const kindLabel =
      backend.target === "zone_records" ? "zone records" : "hosts records";
    return (
      '<div class="toolbar" style="margin-bottom:16px;align-items:center;flex-wrap:wrap;gap:12px">' +
      '<span class="field__label" style="margin:0">Backend</span>' +
      '<select class="select" data-rbackend style="width:auto">' + opts + "</select>" +
      '<span style="color:var(--muted);font-size:var(--text-xs)">' + FH.esc(kindLabel) + "</span>" +
      "</div>"
    );
  }

  function formHtml(backend) {
    const gate = capsGate();
    const zone = backend.target === "zone_records";
    const field = function (label, input) {
      return '<label class="field"><span class="field__label">' + label + "</span>" + input + "</label>";
    };
    const persistField =
      '<div class="field">' +
      '<span class="field__label">Persist</span>' +
      '<label class="check-label" title="Write the record into the plugin\u2019s first editable file (admin_editable_file_paths). Persisted records are committed to disk and appear below as permanent; unchecked records are runtime-only and tracked until they expire.">' +
      '<input type="checkbox" data-rf="persist" class="check-input">to file' +
      "</label>" +
      "</div>";
    const inputs = zone
      ? field(
          "Owner",
          '<input class="input" data-rf="owner" placeholder="api.example.com." required>'
        ) +
          field(
            "Type",
            '<select class="select" data-rf="qtype">' +
              QTYPES.map(function (q) { return "<option>" + q + "</option>"; }).join("") +
              "</select>"
          ) +
          field("Value", '<input class="input" data-rf="value" placeholder="10.0.0.1" required>') +
          field(
            "TTL (s)",
            '<input class="input" data-rf="ttl" type="number" value="300" min="1" style="width:100px">'
          ) +
          persistField
      : field("Name", '<input class="input" data-rf="name" placeholder="host.example.com." required>') +
          field("Value", '<input class="input" data-rf="value" placeholder="10.0.0.1" required>') +
          persistField;
    const actions =
      (gate.validate
        ? '<button class="btn btn--ghost" type="button" data-ract="validate">Validate</button>'
        : "") +
      (gate.apply
        ? '<button class="btn' + (st.armed["apply"] ? " btn--danger" : "") + '" type="button" data-ract="apply">' +
          (st.armed["apply"] ? "Confirm apply" : "Apply record") +
          "</button>"
        : "");
    return (
      '<section class="panel" style="margin-bottom:16px">' +
      '<div class="panel__head"><span class="panel__title">Add record</span>' +
      '<span class="panel__sub">' + FH.esc(backend.plugin) + "</span></div>" +
      '<div class="panel__body"><form data-rform>' +
      '<div class="toolbar" style="align-items:flex-end;flex-wrap:wrap;gap:12px">' + inputs +
      '<div style="margin-left:auto;display:inline-flex;gap:8px">' + actions + "</div>" +
      "</div></form>" + msgHtml(backendKey(backend)) + "</div></section>"
    );
  }

  function sourceHtml(item) {
    const s = item.source;
    if (!s) return dash();
    const text = String(s);
    if (text.indexOf("/") !== -1)
      return '<span class="mono" style="font-size:var(--text-xs)">' + FH.esc(text) + "</span>";
    return FH.esc(text);
  }

  function kindHtml(item) {
    const k = item.record_kind === "permanent" ? "permanent" : "temporary";
    return FH.badge(k, k === "temporary" ? "warn" : "info");
  }

  function cellHtml(col, item, plugin) {
    switch (col.key) {
      case "__backend":
        return '<span class="mono">' + FH.esc(plugin) + "</span>";
      case "record_kind":
        return kindHtml(item);
      case "__name": {
        const n = item.name || item.owner;
        return n ? FH.esc(n) : dash();
      }
      case "qtype":
        return item.qtype ? FH.esc(item.qtype) : dash();
      case "ttl":
        return typeof item.ttl === "number" ? String(item.ttl) : dash();
      case "value":
        return item.value ? '<span class="mono">' + FH.esc(item.value) + "</span>" : dash();
      case "source":
        return sourceHtml(item);
      case "expires_at":
        return fmtTs(item.expires_at);
      case "created_at":
        return fmtTs(item.created_at);
      default:
        return fmtCell(item[col.key]);
    }
  }

  function rowsHtml(plugin, items) {
    const gate = capsGate();
    let head = "<tr>";
    COLS.forEach(function (c) {
      head += "<th" + (c.num ? ' class="is-num"' : "") + ">" + FH.esc(c.label) + "</th>";
    });
    if (gate.delete) head += "<th></th>";
    head += "</tr>";
    let rows = "";
    items.forEach(function (item, idx) {
      rows += "<tr>";
      COLS.forEach(function (c) {
        rows += "<td" + (c.num ? ' class="is-num"' : "") + ">" + cellHtml(c, item, plugin) + "</td>";
      });
      if (gate.delete) {
        const armed = st.armed["del:" + idx] === true;
        rows +=
          '<td style="text-align:right"><button class="btn btn--ghost btn--sm" type="button" data-rdel="' + idx +
          '"' + (armed ? ' data-armed="1" style="color:var(--danger)"' : "") + ">" +
          (armed ? "Confirm" : "Delete") + "</button></td>";
      }
      rows += "</tr>";
    });
    return (
      '<div class="table-wrap table-wrap--scroll"><table class="table"><thead>' + head + "</thead><tbody>" + rows + "</tbody></table></div>"
    );
  }

  function listPanel(backend) {
    return (
      '<section class="panel" data-rlist style="margin-bottom:16px">' +
      '<div class="panel__head"><span class="panel__title">Records</span>' +
      '<span class="panel__sub" data-rlistcount></span>' +
      '<span style="margin-left:auto;display:inline-flex;gap:8px">' +
      '<button class="btn btn--ghost btn--sm" type="button" data-ract="reload">Reload</button>' +
      '<button class="btn' + (st.armed["purge"] ? " btn--danger" : "") + ' btn--sm" type="button" data-ract="purge">' +
      (st.armed["purge"] ? "Confirm purge" : "Purge expired") + "</button></span></div>" +
      '<div class="panel__body"><div data-rlistbody aria-busy="true">' + FH.stateBlock("loading", { rows: 3 }) + "</div></div></section>"
    );
  }

  // ---------- actions ----------
  function formValues(bk) {
    return st.form[bk] || Object.create(null);
  }

  function setMsg(bk, kind, title, body) {
    st.msg[bk] = { kind: kind, title: title, body: body || "" };
  }

  function runAction(backend, act) {
    const bk = backendKey(backend);
    const values = formValues(bk);
    const body = { plugin: backend.plugin };
    if (backend.target === "etc_hosts") {
      body.name = values.name || "";
      body.value = values.value || "";
      body.persist = !!values.persist;
    } else {
      body.owner = values.owner || "";
      body.qtype = values.qtype || "";
      body.value = values.value || "";
      body.ttl = parseInt(values.ttl, 10) || 300;
      body.persist = !!values.persist;
    }

    if (act === "validate") {
      if (!body.name && !body.owner) {
        setMsg(bk, "err", "Fill in the record fields first.");
        render();
        return;
      }
      postOp("validate", backend.target, body).then(function (r) {
        if (!r.ok) return setMsg(bk, "err", "Validate failed (HTTP " + r.status + ")", detailBody(r.body));
        const res = r.body && r.body.result;
        setMsg(bk, "ok", "Validation result", resultHtml(res));
        render();
      }).catch(function (e) { setMsg(bk, "err", "Validate failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
      return;
    }

    if (act === "apply") {
      if (!st.armed["apply"]) {
        st.armed["apply"] = true;
        render();
        return;
      }
      st.armed["apply"] = false;
      postOp("apply", backend.target, body).then(function (r) {
        if (!r.ok) return setMsg(bk, "err", "Apply failed (HTTP " + r.status + ")", detailBody(r.body));
        setMsg(bk, "ok", "Record applied", resultHtml(r.body && r.body.result));
        refreshList(backend);
        render();
      }).catch(function (e) { setMsg(bk, "err", "Apply failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
      return;
    }
  }

  function detailBody(body) {
    const d = body && (body.detail || body.message || body.error);
    return d ? '<span class="mono">' + FH.esc(String(d)) + "</span>" : "";
  }

  function deleteRow(backend, idx) {
    const bk = backendKey(backend);
    const key = "del:" + idx;
    if (!st.armed[key]) {
      st.armed[key] = true;
      render();
      return;
    }
    st.armed[key] = false;
    const items = st.rowsCache[bk] ? st.rowsCache[bk] : [];
    const item = items[idx] || {};
    const body = { plugin: backend.plugin, persist: false };
    // Permanent records are removed from their source file when the plugin has
    // an editable file path; otherwise the delete is runtime-only.
    if (item.record_kind === "permanent" && item.file_path && canPersistDelete(backend.plugin)) {
      body.persist = true;
      body.file_path = item.file_path;
    }
    if (backend.target === "etc_hosts") {
      body.name = item.name || item.owner || "";
    } else {
      body.owner = item.owner || item.name || "";
      body.qtype = item.qtype;
      body.value = item.value;
    }
    postOp("delete", backend.target, body).then(function (r) {
      if (!r.ok) return setMsg(bk, "err", "Delete failed (HTTP " + r.status + ")", detailBody(r.body));
      setMsg(bk, "ok", "Record deleted", resultHtml(r.body && r.body.result));
      refreshList(backend);
      render();
    }).catch(function (e) { setMsg(bk, "err", "Delete failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
  }

  function purge(backend) {
    const bk = backendKey(backend);
    if (!st.armed["purge"]) {
      st.armed["purge"] = true;
      render();
      return;
    }
    st.armed["purge"] = false;
    postOp("purge_expired", backend.target, { plugin: backend.plugin }).then(function (r) {
      if (!r.ok) return setMsg(bk, "err", "Purge failed (HTTP " + r.status + ")", detailBody(r.body));
      const b = r.body || {};
      setMsg(
        bk,
        "ok",
        "Purge complete",
        '<span class="mono">' + FH.fmt(Number(b.removed || 0)) + " expired removed" +
          (Number(b.failed || 0) ? " · " + FH.fmt(Number(b.failed)) + " failed" : "") + "</span>"
      );
      refreshList(backend);
      render();
    }).catch(function (e) { setMsg(bk, "err", "Purge failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
  }

  function refreshList(backend) {
    delete listCache[listKey(backend.target, backend.plugin)];
  }

  // ---------- render ----------
  function render() {
    st.rowsCache = st.rowsCache || Object.create(null);
    if (!caps) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' + FH.stateBlock("loading", { rows: 4 }) + "</div></section>";
      getCaps().then(function () { render(); }).catch(function (e) {
        capsErr = e;
        caps = {};
        render();
      });
      return;
    }
    if (capsErr) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", { title: "Could not load admin capabilities", text: errorText(capsErr) }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { capsErr = null; capsPromise = null; render(); });
      return;
    }

    const allBackends = backends();
    if (!allBackends.length) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No record-management plugins",
          text: "This foghorn instance has no etc_hosts or zone_records plugins loaded, so there are no records to manage.",
        }) +
        "</div></section>";
      return;
    }

    const backend =
      allBackends.find(function (b) { return backendKey(b) === st.backend; }) || allBackends[0];
    st.backend = backendKey(backend);
    const bk = st.backend;

    let html =
      '<section class="panel"><div class="panel__body">' +
      '<div class="page-intro">Temporary and permanent DNS records for the selected backend, managed through plugin admin endpoints. ' +
      "Apply and delete are runtime changes unless persisted to a file.</div>" +
      "</div></section>" +
      backendBar(backend, allBackends) +
      formHtml(backend) +
      listPanel(backend);
    content.innerHTML = html;

    const fstate = st.form[bk] || (st.form[bk] = Object.create(null));
    content.querySelectorAll("[data-rf]").forEach(function (el) {
      const k = el.getAttribute("data-rf");
      if (el.type === "checkbox") {
        if (fstate[k] !== undefined) el.checked = !!fstate[k];
        else fstate[k] = false;
        return;
      }
      if (fstate[k]) {
        el.value = fstate[k];
      } else if (el.value) {
        // Seed untouched fields from their rendered defaults (the select's
        // first option, the TTL input's value) so Apply/Validate don't send
        // empty values for fields the user never touched.
        fstate[k] = el.value.trim();
      }
    });

    bind(backend, allBackends);
    loadList(backend);
  }

  function bind(backend, allBackends) {
    const sel = content.querySelector("[data-rbackend]");
    if (sel)
      sel.addEventListener("change", function () {
        st.backend = sel.value;
        st.armed = Object.create(null);
        render();
      });

    content.querySelectorAll("[data-ract]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const act = btn.getAttribute("data-ract");
        if (act === "reload") {
          refreshList(backend);
          loadList(backend);
          return;
        }
        if (act === "purge") return purge(backend);
        return runAction(backend, act);
      });
    });
  }

  function loadList(backend) {
    const bk = backendKey(backend);
    const mySeq = ++st.listSeq;
    const bodyEl = content.querySelector("[data-rlist] [data-rlistbody]");
    const countEl = content.querySelector("[data-rlist] [data-rlistcount]");
    if (!bodyEl) return;
    getRows(backend.target, backend.plugin).then(function (items) {
      if (mySeq !== st.listSeq) return;
      st.rowsCache[bk] = items;
      if (countEl) countEl.textContent = items.length + (items.length === 1 ? " record" : " records");
      bodyEl.removeAttribute("aria-busy");
      if (!items.length) {
        bodyEl.innerHTML =
          '<p class="state-block__text">No records for this backend. Permanent records come from its files or inline config; applied records appear here until they expire or are deleted.</p>';
        return;
      }
      bodyEl.innerHTML = rowsHtml(backend.plugin, items);
      bodyEl.querySelectorAll("[data-rdel]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          deleteRow(backend, parseInt(btn.getAttribute("data-rdel"), 10));
        });
      });
    }).catch(function (e) {
      if (mySeq !== st.listSeq) return;
      bodyEl.removeAttribute("aria-busy");
      // stateBlock("error") ships its own Retry button (data-retry).
      bodyEl.innerHTML = FH.stateBlock("error", { title: "Could not load records", text: errorText(e) });
      const retry = bodyEl.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { refreshList(backend); loadList(backend); });
    });
  }

  FH.onRefresh(invalidate);
  FH.onRender(render);

  // Form fields survive re-renders: mirror input events into st.form.
  content.addEventListener("input", function (ev) {
    const el = ev.target;
    if (!el || !el.getAttribute) return;
    const k = el.getAttribute("data-rf");
    if (!k || !st.backend) return;
    const fstate = st.form[st.backend] || (st.form[st.backend] = Object.create(null));
    fstate[k] = el.type === "checkbox" ? !!el.checked : el.value.trim();
  });
})();
