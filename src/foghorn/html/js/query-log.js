/* query-log.js — Query log page, live data:
 *   GET /api/v1/query_log            paginated entries, server-side filters
 *   GET /api/v1/query_log/aggregate  volume chart buckets (group_by dimension)
 * Filtering and pagination are server-side; the chart reflects the subset of
 * filters the aggregate endpoint accepts (qname, client_ip, qtype, rcode,
 * listener_id, protocol — status/source/latency bounds only apply to the
 * entries table and export).
 * The page owns its own loading/error/empty state; topbar refresh invalidates
 * the caches. */
(function () {
  "use strict";
  const FH = window.FH;
  const C = window.FHCharts;
  const content = FH.boot();

  const PAGE_SIZE = 50;
  // Range -> table window + chart bucketing. "all" omits start/end on the
  // table (true all-time) and charts the last 90 days in daily buckets.
  const RANGES = [
    { id: "1h", label: "1h", seconds: 3600, interval: 1, units: "minutes" },
    { id: "6h", label: "6h", seconds: 21600, interval: 10, units: "minutes" },
    { id: "24h", label: "24h", seconds: 86400, interval: 30, units: "minutes" },
    { id: "7d", label: "7d", seconds: 604800, interval: 6, units: "hours" },
    { id: "all", label: "All", seconds: 90 * 86400, interval: 1, units: "days" },
  ];
  // Filters the aggregate endpoint accepts; anything else is table-only.
  const CHART_FILTERS = ["qname", "client_ip", "qtype", "rcode", "listener_id", "protocol"];
  const GROUP_FIELDS = [
    { field: "rcode", label: "Rcode" },
    { field: "client_ip", label: "Client" },
    { field: "qtype", label: "Type" },
    { field: "qname", label: "Domain" },
  ];
  const FIELDS = [
    {
      field: "qname",
      label: "Domain",
      placeholder: "name or .suffix",
      ariaHint: "domain and its subdomains",
    },
    { field: "client_ip", label: "Client", placeholder: "IP" },
    { field: "qtype", label: "Type", placeholder: "A, AAAA, PTR…" },
    { field: "rcode", label: "Rcode", placeholder: "NOERROR…" },
    { field: "status", label: "Status", placeholder: "ok, cache_hit…" },
    { field: "source", label: "Source", placeholder: "result source" },
    {
      field: "upstream",
      label: "Upstream",
      placeholder: "host:port or URL",
      ariaHint: "upstream identifier",
    },
    {
      field: "listener_id",
      label: "Listener",
      placeholder: "host:port",
      ariaHint: "listener bind address",
    },
    {
      field: "protocol",
      label: "Protocol",
      inputType: "select",
      options: ["udp", "tcp", "dot", "doh", "secure", "insecure"],
      ariaHint: "transport; secure = dot/doh, insecure = udp/tcp",
    },
    {
      field: "ede_code",
      label: "EDE",
      placeholder: "0, 15, 23…",
      inputType: "text",
      ariaHint: "Extended DNS Error code number",
    },
    {
      field: "min_latency_ms",
      label: "Latency ≥",
      placeholder: "min ms",
      inputType: "number",
      min: "0",
      ariaHint: "lower bound in milliseconds",
    },
    {
      field: "max_latency_ms",
      label: "Latency ≤",
      placeholder: "max ms",
      inputType: "number",
      min: "0",
      ariaHint: "upper bound in milliseconds",
    },
  ];
  // Table/export-only filters: the volume chart and the clear endpoint ignore
  // them (clear has no latency support server-side, so the maintenance UI
  // disables clear while a latency bound is active).
  const LATENCY_FIELDS = ["min_latency_ms", "max_latency_ms"];
  const RCODE_TONE = {
    NOERROR: null,
    NXDOMAIN: "warn",
    SERVFAIL: "danger",
    REFUSED: "warn",
    NODATA: null,
    FORMERR: "danger",
  };
  const STATUS_TONE = {
    ok: null,
    cache_hit: "success",
    error: "danger",
    timeout: "danger",
    local_blocked: "warn",
    deny_pre: "danger",
    drop: "danger",
    refuse_any: "warn",
    tsig_required: "warn",
    tsig_invalid_keyname: "warn",
    tsig_failed: "warn",
    cookie_required: "warn",
  };
  const RCODE_COLORS = {
    NOERROR: "var(--accent)",
    NXDOMAIN: "var(--warn)",
    SERVFAIL: "var(--danger)",
    REFUSED: "var(--meta)",
    NODATA: "var(--fg-2)",
    FORMERR: "var(--danger)",
  };
  const PALETTE = [
    "var(--accent)",
    "var(--success)",
    "var(--warn)",
    "var(--danger)",
    "var(--meta)",
    "var(--fg-2)",
  ];
  const MAX_GROUPS = 8;

  // Filter model: [{field, value}] — empty values are dropped on commit.
  let filters = [];
  let range = "6h";
  let groupBy = "rcode";
  let page = 1;

  // Deep links: query-log.html?qname=foo&client_ip=1.2.3.4&range=24h&group_by=qtype&page=2
  // opens with those filters, range, grouping and page pre-applied (the top
  // lists' names link here). Unknown or invalid params are ignored; the page
  // otherwise behaves as a plain open. Every state change writes the same keys
  // back via syncUrl() below, so a reload or a copied link reopens the view.
  (function seedFromUrl() {
    const sp = new URLSearchParams(window.location.search);
    FIELDS.forEach(function (f) {
      const v = sp.get(f.field);
      if (v) filters.push({ field: f.field, value: v });
    });
    const r = sp.get("range");
    if (r && RANGES.some(function (x) { return x.id === r; })) range = r;
    const g = sp.get("group_by");
    if (g && GROUP_FIELDS.some(function (x) { return x.field === g; })) groupBy = g;
    const pg = Number(sp.get("page"));
    if (Number.isInteger(pg) && pg >= 1) page = pg;
  })();

  // Mirror view state into the query string (replaceState — no history
  // entries, so Back still leaves the page). Defaults are omitted to keep
  // shared links clean; seedFromUrl above reads the same keys back.
  function syncUrl() {
    const sp = new URLSearchParams();
    FIELDS.forEach(function (f) {
      const hit = filters.find(function (x) { return x.field === f.field; });
      if (hit && hit.value) sp.set(f.field, hit.value);
    });
    if (range !== "6h") sp.set("range", range);
    if (groupBy !== "rcode") sp.set("group_by", groupBy);
    if (page > 1) sp.set("page", String(page));
    const qs = sp.toString();
    try {
      window.history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : ""));
    } catch {
      /* file:// origins reject replaceState: the view still works in memory */
    }
  }

  // Live state: table payload, error, in-flight guard, chart cache.
  let data = null; // { items, total, page, total_pages }
  let err = null;
  let disabled = false;
  let inflightKey = null;
  let seq = 0;
  const chartCache = {}; // key -> "pending" | Error | { buckets, groups }

  // Maintenance (clear/compact/export) — gated by admin capabilities.
  // qlCaps: undefined = loading, {} = unsupported/failed, object = loaded.
  let qlCaps;
  const maint = {
    busy: "", // "" | "clear-dry" | "clear" | "compact" | "export"
    msg: null, // { kind: "ok"|"err", title, text }
    armClear: false, // two-step delete confirmation
    armCompact: false,
    dryMatched: null, // matched count from the clear dry run
    compactMode: "vacuum",
    exportFormat: "jsonl",
  };

  function isoZ(d) {
    return d.toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function rangeCfg() {
    return RANGES.find(function (r) { return r.id === range; }) || RANGES[1];
  }

  function fieldLabel(field) {
    const f = FIELDS.find(function (x) { return x.field === field; });
    return f ? f.label : field;
  }

  function filterValue(field) {
    const f = filters.find(function (x) { return x.field === field; });
    return f ? f.value : "";
  }

  function hasTableFilters() {
    return filters.some(function (f) { return !!f.value; });
  }

  function tableOnlyFields() {
    const active = [];
    if (filters.some(function (f) { return !!f.value && f.field === "status"; })) active.push("status");
    if (filters.some(function (f) { return !!f.value && f.field === "source"; })) active.push("source");
    if (filters.some(function (f) { return !!f.value && f.field === "upstream"; })) active.push("upstream");
    if (filters.some(function (f) { return !!f.value && LATENCY_FIELDS.indexOf(f.field) !== -1; })) active.push("latency");
    return active;
  }

  // ---------- fetching ----------
  function tableUrl() {
    const p = new URLSearchParams();
    p.set("page", String(page));
    p.set("page_size", String(PAGE_SIZE));
    filters.forEach(function (f) {
      if (f.value) p.set(f.field, f.value);
    });
    if (range !== "all") {
      const end = new Date();
      p.set("start", isoZ(new Date(end.getTime() - rangeCfg().seconds * 1000)));
      p.set("end", isoZ(end));
    }
    return "/api/v1/query_log?" + p.toString();
  }

  function chartKey() {
    return (
      range + "|" + groupBy + "|" + CHART_FILTERS.map(filterValue).join("|")
    );
  }

  function chartUrl() {
    const cfg = rangeCfg();
    const end = new Date();
    const start = new Date(end.getTime() - cfg.seconds * 1000);
    const p = new URLSearchParams();
    p.set("interval", String(cfg.interval));
    p.set("interval_units", cfg.units);
    p.set("start", isoZ(start));
    p.set("end", isoZ(end));
    CHART_FILTERS.forEach(function (f) {
      const v = filterValue(f);
      if (v) p.set(f, v);
    });
    p.set("group_by", groupBy);
    return "/api/v1/query_log/aggregate?" + p.toString();
  }

  function load(force) {
    const key = "table|" + tableUrl();
    if (inflightKey === key) return; // same request already running
    if (force) {
      data = null;
      err = null;
      disabled = false;
    }
    const mySeq = ++seq;
    inflightKey = key;
    FH.api.json(tableUrl()).then(
      function (body) {
        if (mySeq !== seq) return; // superseded by a newer filter/page change
        inflightKey = null;
        if (FH.api.isDisabled(body)) {
          disabled = true;
          data = null;
          err = null;
          render();
          return;
        }
        disabled = false;
        err = null;
        const tp = body.total_pages || 0;
        if (tp > 0 && page > tp) {
          // Retention shrank under us: clamp and refetch once.
          page = tp;
          load(false);
          return;
        }
        data = body;
        render();
      },
      function (e) {
        if (mySeq !== seq) return;
        inflightKey = null;
        err = e instanceof Error ? e : new Error(String(e));
        render();
      }
    );
  }

  function loadChart(key) {
    if (chartCache[key] !== undefined) return;
    chartCache[key] = "pending";
    FH.api.json(chartUrl()).then(
      function (body) {
        chartCache[key] = FH.api.isDisabled(body)
          ? { buckets: [], groups: [] }
          : pivot(body);
        render();
      },
      function (e) {
        chartCache[key] = e instanceof Error ? e : new Error(String(e));
        render();
      }
    );
  }

  // Pivot sparse group rows into per-bucket counts, top N groups + Other.
  // Filters the clear endpoint accepts (backend allowlist); `source` and the
  // latency bounds are table/export-only. Range maps to export's
  // start_ts/end_ts (epoch s); clear has no lower time bound, so the
  // maintenance UI says so.
  const CLEAR_FIELDS = ["qname", "client_ip", "qtype", "rcode", "status", "listener_id", "protocol"];
  function clearFilterMap() {
    const out = {};
    filters.forEach(function (f) {
      if (f.value && CLEAR_FIELDS.indexOf(f.field) !== -1) out[f.field] = f.value;
    });
    return out;
  }
  function exportFilterMap() {
    const out = clearFilterMap();
    filters.forEach(function (f) {
      if (!f.value) return;
      if (f.field === "source") out.source = f.value;
      else if (LATENCY_FIELDS.indexOf(f.field) !== -1) out[f.field] = f.value;
    });
    if (range !== "all") {
      const end = new Date();
      out.start_ts = Math.floor((end.getTime() - rangeCfg().seconds * 1000) / 1000);
      out.end_ts = Math.floor(end.getTime() / 1000);
    }
    return out;
  }

  function loadCaps() {
    if (qlCaps !== undefined) return;
    FH.caps()
      .then(function (d) {
        qlCaps = d && d.query_log ? d.query_log : {};
        render();
      })
      .catch(function () {
        qlCaps = {}; // capabilities unreachable: hide maintenance, keep the log usable
        render();
      });
  }

  function resetMaint() {
    maint.armClear = false;
    maint.armCompact = false;
    maint.dryMatched = null;
    maint.msg = null;
  }

  function setMaintOk(title, text) {
    maint.msg = { kind: "ok", title: title, text: text || "" };
  }
  function setMaintErr(title, body) {
    const d = body && (body.detail || body.message || body.error);
    maint.msg = { kind: "err", title: title, text: d ? String(d) : "" };
  }

  function downloadText(text, filename, contentType) {
    const blob = new Blob([text], { type: contentType || "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }

  function maintClear() {
    if (maint.busy) return;
    if (!maint.armClear) {
      maint.busy = "clear-dry";
      render();
      FH.api
        .post("/api/v1/admin/query_log/clear", { filters: clearFilterMap(), dry_run: true })
        .then(function (r) {
          maint.busy = "";
          if (!r.ok) {
            setMaintErr("Clear failed (HTTP " + r.status + ")", r.body);
            render();
            return;
          }
          maint.dryMatched = Number((r.body || {}).matched || 0);
          maint.armClear = true;
          setMaintOk(
            "Dry run",
            maint.dryMatched === 0
              ? "No entries match the current filters — nothing would be deleted."
              : FH.fmt(maint.dryMatched) +
                " entries match the current filters and would be deleted. Nothing has been deleted yet."
          );
          render();
        })
        .catch(function (e) {
          maint.busy = "";
          setMaintErr("Clear failed", e);
          render();
        });
      return;
    }
    maint.armClear = false;
    maint.busy = "clear";
    render();
    FH.api
      .post("/api/v1/admin/query_log/clear", { filters: clearFilterMap(), dry_run: false })
      .then(function (r) {
        maint.busy = "";
        if (!r.ok) {
          setMaintErr("Clear failed (HTTP " + r.status + ")", r.body);
          render();
          return;
        }
        maint.dryMatched = null;
        setMaintOk("Entries deleted", FH.fmt(Number((r.body || {}).deleted || 0)) + " entries removed.");
        Object.keys(chartCache).forEach(function (k) { delete chartCache[k]; });
        load(true);
        render();
      })
      .catch(function (e) {
        maint.busy = "";
        setMaintErr("Clear failed", e);
        render();
      });
  }

  function maintCompact() {
    if (maint.busy) return;
    const sel = content.querySelector("#fh-ql-maint-mode");
    if (sel) maint.compactMode = sel.value;
    if (!maint.armCompact) {
      maint.armCompact = true;
      render();
      return;
    }
    maint.armCompact = false;
    maint.busy = "compact";
    render();
    FH.api
      .post("/api/v1/admin/query_log/compact", { mode: maint.compactMode, dry_run: false })
      .then(function (r) {
        maint.busy = "";
        if (!r.ok) {
          setMaintErr("Compact failed (HTTP " + r.status + ")", r.body);
          render();
          return;
        }
        const b = r.body || {};
        setMaintOk(
          "Compact complete",
          String(b.mode || maint.compactMode) + ": " +
            FH.fmt(Number(b.before_rows || 0)) + " rows before, " +
            FH.fmt(Number(b.after_rows || 0)) + " rows after."
        );
        render();
      })
      .catch(function (e) {
        maint.busy = "";
        setMaintErr("Compact failed", e);
        render();
      });
  }

  function maintExport() {
    if (maint.busy) return;
    const sel = content.querySelector("#fh-ql-maint-fmt");
    if (sel) maint.exportFormat = sel.value;
    maint.busy = "export";
    render();
    FH.api
      .post("/api/v1/admin/query_log/export", {
        filters: exportFilterMap(),
        format: maint.exportFormat,
        limit: 5000,
      })
      .then(function (r) {
        maint.busy = "";
        if (!r.ok) {
          setMaintErr("Export failed (HTTP " + r.status + ")", r.body);
          render();
          return;
        }
        const b = r.body || {};
        const data = typeof b.data === "string" ? b.data : "";
        const ext = b.format === "csv" ? "csv" : "jsonl";
        const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const name = "foghorn-query-log-" + stamp + "." + ext;
        downloadText(data, name, b.content_type);
        setMaintOk(
          "Export complete",
          FH.fmt(Number(b.count || 0)) + " rows written to " + name +
            (b.truncated ? " — truncated at the export limit." : ".")
        );
        render();
      })
      .catch(function (e) {
        maint.busy = "";
        setMaintErr("Export failed", e);
        render();
      });
  }

  function maintMsgHtml() {
    const m = maint.msg;
    if (!m) return "";
    return (
      '<div class="state-block' + (m.kind === "err" ? " state-block--error" : "") +
      ' state-block--left items-start pt-3">' +
      '<p class="state-block__title">' + FH.esc(m.title) + "</p>" +
      (m.text ? '<p class="state-block__text">' + FH.esc(m.text) + "</p>" : "") +
      "</div>"
    );
  }

  function maintPanelHtml() {
    if (!qlCaps || !qlCaps.clear_supported) return "";
    const busy = maint.busy;
    const disabledAttr = busy ? " disabled" : "";
    // Clear cannot apply latency bounds server-side, so it would delete rows
    // outside the filtered view — disable it while a bound is active.
    const latencyActive = LATENCY_FIELDS.some(function (fld) {
      return filters.some(function (x) { return x.field === fld && !!x.value; });
    });
    const modeOpts = ["vacuum", "optimize", "prune_only"].map(function (m) {
      return '<option value="' + m + '"' + (m === maint.compactMode ? " selected" : "") + ">" + m + "</option>";
    }).join("");
    const fmtOpts = ["jsonl", "csv"].map(function (f) {
      return '<option value="' + f + '"' + (f === maint.exportFormat ? " selected" : "") + ">" + f + "</option>";
    }).join("");
    const clearLabel =
      busy === "clear-dry" ? "Counting…" :
      busy === "clear" ? "Deleting…" :
      maint.armClear && maint.dryMatched != null ? "Confirm delete " + FH.fmt(maint.dryMatched) :
      "Clear entries…";
    return (
      '<section class="panel" aria-label="Log maintenance">' +
      '<div class="panel__head"><div><span class="panel__title">Maintenance</span> ' +
      '<span class="panel__sub">Clear and export act on the entries matched by the current filters' +
      (range === "all" ? "" : "; the time range narrows export only — clear covers entries of any age") +
      (latencyActive ? " — latency bounds narrow export only; remove them to clear" : "") +
      ".</span></div></div>" +
      '<div class="panel__body">' +
      '<div class="toolbar gap-4 items-end">' +
      '<button class="btn' + (maint.armClear ? " btn--danger" : "") + '" type="button" id="fh-ql-maint-clear"' +
      (busy || latencyActive ? " disabled" : "") +
      (latencyActive ? ' title="Clear ignores latency bounds — remove the latency filter first"' : "") +
      ">" +
      clearLabel + "</button>" +
      '<span class="inline-flex">' +
      '<select class="select" id="fh-ql-maint-mode" aria-label="Compact mode"' + disabledAttr + ">" + modeOpts + "</select>" +
      '<button class="btn' + (maint.armCompact ? " btn--danger" : "") + '" type="button" id="fh-ql-maint-compact"' + disabledAttr + ">" +
      (busy === "compact" ? "Compacting…" : maint.armCompact ? "Confirm compact" : "Compact") + "</button></span>" +
      '<span class="push-right inline-flex">' +
      '<select class="select" id="fh-ql-maint-fmt" aria-label="Export format"' + disabledAttr + ">" + fmtOpts + "</select>" +
      '<button class="btn btn--ghost" type="button" id="fh-ql-maint-export"' + disabledAttr + ">" +
      (busy === "export" ? "Exporting…" : "Export") + "</button></span>" +
      "</div>" + maintMsgHtml() +
      "</div></section>"
    );
  }

  function pivot(body) {
    const items = (body && body.items) || [];
    const byBucket = new Map();
    const totals = {};
    items.forEach(function (it) {
      const t = it.bucket_start_ts;
      if (!byBucket.has(t)) byBucket.set(t, { t: t, counts: {} });
      const b = byBucket.get(t);
      const g = it.group || "total";
      b.counts[g] = (b.counts[g] || 0) + it.count;
      totals[g] = (totals[g] || 0) + it.count;
    });
    const names = Object.keys(totals).sort(function (a, b) { return totals[b] - totals[a]; });
    const shown = names.slice(0, MAX_GROUPS);
    const rest = names.slice(MAX_GROUPS);
    if (rest.length) {
      let sum = 0;
      rest.forEach(function (g) { sum += totals[g]; });
      totals["Other"] = sum;
      shown.push("Other");
    }
    const buckets = Array.from(byBucket.values()).sort(function (a, b) { return a.t - b.t; });
    buckets.forEach(function (b) {
      rest.forEach(function (g) {
        if (b.counts[g]) {
          b.counts["Other"] = (b.counts["Other"] || 0) + b.counts[g];
          delete b.counts[g];
        }
      });
    });
    const groups = shown.map(function (name, i) {
      return { name: name, color: RCODE_COLORS[name] || PALETTE[i % PALETTE.length] };
    });
    return { buckets: buckets, groups: groups };
  }

  // ---------- formatting ----------

  // Normalize a query-log source label. Upstream rows stay plain "upstream":
  // the upstream identity is already recorded on the row itself
  // (upstream_id column, upstream/upstream_url in result), shown in the
  // table's Upstream column.
  function normalizeQueryLogSourceDisplay(sourceRaw) {
    const sourceText = String(sourceRaw || "").trim().toLowerCase();
    if (!sourceText) return "";
    return sourceText;
  }

  function ttlOf(r) {
    const answers = r.result && Array.isArray(r.result.answers) ? r.result.answers : [];
    let min = null;
    answers.forEach(function (a) {
      if (typeof a.ttl === "number" && (min === null || a.ttl < min)) min = a.ttl;
    });
    return min;
  }

  // ---------- toolbar ----------
  function chipsHtml() {
    return filters
      .map(function (f, i) {
        const meta = FIELDS.find(function (x) { return x.field === f.field; }) || {};
        const aria =
          "Filter by " + FH.esc(fieldLabel(f.field)) +
          " (" + FH.esc(meta.ariaHint || "exact match") + ")";
        let control;
        if (meta.inputType === "select") {
          // Fixed-enum fields pick from a dropdown; the empty option keeps the
          // chip alive without an active filter value.
          const opts = ['<option value=""' + (f.value ? "" : " selected") + ">Any</option>"];
          (meta.options || []).forEach(function (o) {
            opts.push(
              '<option value="' + FH.esc(o) + '"' + (o === f.value ? " selected" : "") +
              ">" + FH.esc(o) + "</option>"
            );
          });
          control =
            '<select class="chip__select" data-chip="' + i + '" aria-label="' + aria + '">' +
            opts.join("") + "</select>";
        } else {
          control =
            '<input class="chip__input" type="' + (meta.inputType || "text") + '"' +
            (f.field === "ede_code" ? ' id="query-log-filter-ede-code"' : "") +
            (meta.min !== undefined ? ' min="' + FH.esc(meta.min) + '"' : "") +
            ' data-chip="' + i +
            '" value="' + FH.esc(f.value) +
            '" placeholder="' + FH.esc(meta.placeholder || "") +
            '" aria-label="' + aria + '">';
        }
        return (
          '<span class="chip">' +
          '<span class="chip__key">' + FH.esc(fieldLabel(f.field)) + "</span>" +
          control +
          '<button class="chip__remove" type="button" data-chip-remove="' + i +
          '" aria-label="Remove ' + FH.esc(fieldLabel(f.field)) + ' filter">' +
          '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>' +
          "</button></span>"
        );
      })
      .join("");
  }

  function toolbarHtml() {
    return (
      '<div class="toolbar">' +
      '<div class="segmented" role="group" aria-label="Time range">' +
      RANGES.map(function (r) {
        return (
          '<button type="button" data-range="' + r.id + '" aria-pressed="' + (r.id === range) + '">' +
          r.label + "</button>"
        );
      }).join("") +
      "</div>" +
      '<span class="filter-pop">' +
      '<button class="btn btn--ghost btn--sm" type="button" data-popover-trigger aria-expanded="false" aria-haspopup="menu">+ Add filter</button>' +
      "</span>" +
      chipsHtml() +
      (filterValue("ede_code")
        ? ""
        : '<input type="hidden" id="query-log-filter-ede-code" value="" aria-hidden="true">') +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-ql-clear"' +
      (hasTableFilters() ? "" : " disabled") + ">Clear all</button>" +
      "</div>"
    );
  }

  // ---------- chart ----------
  function chartBody() {
    const key = chartKey();
    const cached = chartCache[key];
    if (cached instanceof Error) {
      return (
        FH.stateBlock("error", {
          title: "Volume chart unavailable",
          text: "Could not load the volume chart: " + cached.message,
          action: '<button class="btn" type="button" data-chart-retry>Retry</button>',
        })
      );
    }
    if (cached === undefined || cached === "pending") return FH.skeletonChart(200);
    if (!cached.buckets.length) {
      return '<p class="muted text-xs mt-2 mb-2">No queries recorded in this range.</p>';
    }
    return (
      C.stackedBars(cached.groups, cached.buckets, {
        height: 200,
        ariaLabel: "Query volume grouped by " + fieldLabel(groupBy),
      }) +
      '<div class="legend legend--mt">' +
      cached.groups
        .map(function (g) {
          const dot =
            '<span class="legend__dot" data-c="' + g.color + '"></span>';
          // "Other" is a synthetic bucket — nothing to filter by.
          if (g.name === "Other") {
            return '<span class="legend__item">' + dot + FH.esc(g.name) + "</span>";
          }
          return (
            '<button type="button" class="legend__item cell-filter" data-qlf="' +
            FH.esc(groupBy) + '" data-qlv="' + FH.esc(g.name) +
            '" title="' +
            FH.esc("Click to filter by " + fieldLabel(groupBy) + " · Alt-click to replace all filters") +
            '">' + dot + FH.esc(g.name) + "</button>"
          );
        })
        .join("") +
      "</div>"
    );
  }

  function chartSub() {
    const cfg = rangeCfg();
    const unit = { minutes: "minute", hours: "hour", days: "day" }[cfg.units] || "bucket";
    let sub =
      range === "all"
        ? "daily buckets · last 90 days"
        : cfg.interval + " " + unit + " buckets";
    const tableOnly = tableOnlyFields();
    if (tableOnly.length) sub += " · " + tableOnly.join(" / ") + " filters apply to the table only";
    return sub;
  }

  // ---------- click-to-filter ----------
  // Cell values that map to a server filter field become click-to-filter
  // buttons. Plain click adds or toggles that field's filter (clicking the
  // same value again removes it); Alt/Cmd-click replaces every filter with
  // just the clicked value.
  function cellFilter(field, value, inner) {
    const v = value == null ? "" : String(value);
    if (!v) return inner;
    return (
      '<button type="button" class="cell-filter" data-qlf="' + FH.esc(field) +
      '" data-qlv="' + FH.esc(v) +
      '" title="' +
      FH.esc("Click to filter by " + fieldLabel(field) + " · Alt-click to replace all filters") +
      '">' + inner + "</button>"
    );
  }

  function applyCellFilter(el, replaceAll) {
    const field = el.dataset.qlf;
    const value = el.dataset.qlv;
    if (replaceAll) {
      filters = [{ field: field, value: value }];
    } else {
      const idx = filters.findIndex(function (x) { return x.field === field; });
      if (idx === -1) filters.push({ field: field, value: value });
      else if (filters[idx].value === value) filters.splice(idx, 1);
      else filters[idx].value = value;
    }
    page = 1;
    resetMaint();
    load(false);
    render();
  }

  // ---------- table ----------
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  // Time cell: time-only within the last day ("09:12:04Z"), month and day
  // beyond that ("Dec 14 09:12:04Z"); the relative age rides in the title.
  function stamp(ts) {
    const iso = new Date(ts).toISOString();
    const time = iso.slice(11, 19) + "Z";
    if (Date.now() - ts < 86400000) return time;
    return MONTHS[Number(iso.slice(5, 7)) - 1] + " " + iso.slice(8, 10) + " " + time;
  }

  const COLUMNS = [
    {
      key: "ts",
      label: "Time",
      render: function (r) {
        const ts = Date.parse(r.timestamp || "") || r.ts * 1000;
        // Absolute time shown; the relative age on mouse over.
        return (
          '<span class="mono text-soft" title="' +
          FH.esc(FH.relTime(ts)) + '">' + FH.esc(stamp(ts)) + "</span>"
        );
      },
    },
    {
      key: "qname",
      label: "QName",
      name: true,
      render: function (r) {
        if (!r.qname) return '<span class="muted">—</span>';
        return cellFilter("qname", r.qname, FH.esc(r.qname));
      },
    },
    {
      key: "qtype",
      label: "Type",
      mono: true,
      render: function (r) {
        if (!r.qtype) return '<span class="muted">—</span>';
        return cellFilter("qtype", r.qtype, FH.esc(r.qtype));
      },
    },
    {
      key: "rcode",
      label: "Rcode",
      render: function (r) {
        if (!r.rcode) return '<span class="muted">—</span>';
        return cellFilter(
          "rcode",
          r.rcode,
          FH.badge(r.rcode, RCODE_TONE[r.rcode] === undefined ? null : RCODE_TONE[r.rcode])
        );
      },
    },
    {
      key: "status",
      label: "Status",
      render: function (r) {
        if (!r.status) return '<span class="muted">—</span>';
        const tone = STATUS_TONE[r.status] === undefined ? null : STATUS_TONE[r.status];
        const inner =
          FH.badge(r.status, tone) +
          (r.error ? ' <span class="muted" title="' + FH.esc(r.error) + '">ⓘ</span>' : "");
        return cellFilter("status", r.status, inner);
      },
    },

    {
      key: "source",
      label: "Source",
      render: function (r) {
        const display = normalizeQueryLogSourceDisplay(r.source);
        if (!display) return '<span class="muted">—</span>';
        return cellFilter("source", display, FH.esc(display));
      },
    },
    {
      key: "client_ip",
      label: "Client",
      mono: true,
      render: function (r) {
        if (!r.client_ip) return '<span class="muted">—</span>';
        return cellFilter("client_ip", r.client_ip, FH.esc(r.client_ip));
      },
    },
    {
      key: "server_id",
      label: "Server",
      mono: true,
      render: function (r) {
        // Which front-end instance answered the query; null on rows
        // recorded before stamping existed.
        if (!r.server_id) return '<span class="muted">—</span>';
        return '<span class="mono">' + FH.esc(r.server_id) + "</span>";
      },
    },
    {
      key: "listener_id",
      label: "Listener",
      mono: true,
      render: function (r) {
        // The listener socket that received the query; null on rows recorded
        // before listener stamping existed.
        if (!r.listener_id) return '<span class="muted">—</span>';
        return cellFilter(
          "listener_id",
          r.listener_id,
          '<span class="mono">' + FH.esc(r.listener_id) + "</span>"
        );
      },
    },
    {
      key: "protocol",
      label: "Protocol",
      mono: true,
      render: function (r) {
        // Transport the query arrived on (the listener's name): dot/doh are
        // encrypted, udp/tcp plaintext.
        if (!r.protocol) return '<span class="muted">—</span>';
        return cellFilter(
          "protocol",
          r.protocol,
          '<span class="mono">' + FH.esc(r.protocol) + "</span>"
        );
      },
    },
    {
      key: "upstream_id",
      label: "Upstream",
      render: function (r) {
        if (!r.upstream_id) return '<span class="muted">—</span>';
        return cellFilter(
          "upstream",
          r.upstream_id,
          '<span class="mono">' + FH.esc(r.upstream_id) + "</span>"
        );
      },
    },
    {
      key: "ttl",
      label: "TTL",
      num: true,
      render: function (r) {
        const ttl = ttlOf(r);
        return ttl === null ? '<span class="muted">—</span>' : String(ttl);
      },
    },
    {
      key: "latency_ms",
      label: "Latency",
      num: true,
      render: function (r) {
        const v = r.latency_ms;
        if (typeof v !== "number" || !(v >= 0)) return '<span class="muted">—</span>';
        return v >= 1000
          ? parseFloat((v / 1000).toFixed(2)) + " s"
          : parseFloat(v.toFixed(1)) + " ms";
      },
    },
  ];

  function paginationHtml(d) {
    const total = d.total || 0;
    const pages = Math.max(1, d.total_pages || 1);
    const from = total ? (d.page - 1) * PAGE_SIZE + 1 : 0;
    const to = Math.min(d.page * PAGE_SIZE, total);
    return (
      '<div class="pagination">' +
      '<button class="btn btn--ghost btn--sm" type="button" data-page="prev"' + (d.page <= 1 ? " disabled" : "") +
      '>&#8592; Prev</button>' +
      '<span class="pagination__info">' + FH.fmt(from) + "&#8211;" + FH.fmt(to) + " of " + FH.fmt(total) + "</span>" +
      '<button class="btn btn--ghost btn--sm" type="button" data-page="next"' + (d.page >= pages ? " disabled" : "") +
      '>Next &#8594;</button>' +
      "</div>"
    );
  }

  function resultsHtml() {
    const d = data;
    if (!d.total) {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: hasTableFilters() ? "No entries match" : "No entries yet",
          text: hasTableFilters()
            ? "Try widening the time range, or clear the filters to see everything retained."
            : "Queries will appear here as soon as foghorn answers one.",
        }) +
        (hasTableFilters()
          ? '<div class="text-center mt-3"><button class="btn btn--ghost btn--sm" type="button" id="fh-ql-clear-inline">Clear filters</button></div>'
          : "") +
        "</div>"
      );
    }
    return (
      FH.table(COLUMNS, d.items, { caption: "DNS query log entries" }) +
      paginationHtml(d)
    );
  }

  function countText() {
    const d = data;
    if (!d || !d.total) return "no matches";
    return (
      FH.fmt(d.total) + (d.total === 1 ? " entry" : " entries") +
      " · page " + d.page + " of " + Math.max(1, d.total_pages)
    );
  }

  // ---------- render ----------
  function errorText(e) {
    if (e && e.kind === "auth") {
      return "HTTP 401 from the admin API. Set the Foghorn API token with the key button in the top bar, then retry.";
    }
    return (
      (e && e.message ? e.message : "Request failed") +
      " — check that the foghorn webserver is running and reachable."
    );
  }

  function render() {
    syncUrl();
    loadCaps();
    if (err) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", {
          title: "Could not load query log",
          text: errorText(err),
        }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { load(true); });
      return;
    }
    if (disabled) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "Query logging is disabled",
          text: "This foghorn instance does not have the query log store enabled, so no entries are retained.",
        }) +
        "</div></section>";
      return;
    }
    if (!data) {
      if (!inflightKey) load(false);
      content.innerHTML =
        '<div aria-busy="true" aria-label="Loading query log" class="col gap-5">' +
        FH.skeletonChart(200) + FH.skeletonChart(380) +
        '<p class="state-block__text">Loading query log…</p></div>';
      return;
    }
    loadChart(chartKey());
    content.innerHTML = buildHtml();
    wire();
  }

  // The populated page as one markup string. The chart body, entry count and
  // results table carry data-body anchors so a background poll can swap them
  // in place (softRender); the filter toolbar and maintenance panel are
  // unanchored and never swapped between polls, so chip inputs keep focus and
  // any pending edits survive.
  function buildHtml() {
    return (
      '<section class="panel"><div class="panel__body">' +
      '<p class="page-intro">Every query foghorn has answered — filters and pagination run server-side. Click a Client, Listener, Protocol, QName, Type, Rcode or Status value to filter by it; Alt-click replaces all filters with just that value.</p>' +
      "</div></section>" +
      '<section class="panel" aria-label="Query filters"><div class="panel__body">' + toolbarHtml() + "</div></section>" +
      '<section class="panel" aria-label="Query volume">' +
      '<div class="panel__head"><div><span class="panel__title">Query volume</span> ' +
      '<span class="panel__sub">' + FH.esc(chartSub()) + "</span></div>" +
      '<div class="panel__actions"><div class="segmented" role="group" aria-label="Group volume chart by">' +
      GROUP_FIELDS.map(function (g) {
        return (
          '<button type="button" data-groupby="' + g.field + '" aria-pressed="' + (g.field === groupBy) + '">' +
          g.label + "</button>"
        );
      }).join("") +
      "</div></div></div>" +
      '<div class="panel__body chart-wrap" id="fh-ql-chart" data-body="chart">' + chartBody() + "</div></section>" +
      '<section class="panel" aria-label="Query results">' +
      '<div class="panel__head"><div><span class="panel__title">Entries</span> ' +
      '<span class="panel__sub" id="fh-ql-count" data-body="count">' + FH.esc(countText()) + "</span></div></div>" +
      '<div class="panel__body panel__body--flush" id="fh-ql-results" data-body="results">' + resultsHtml() + "</div></section>" +
      maintPanelHtml()
    );
  }

  // Background refresh: swap the fresh table rows, entry count and volume
  // chart in place. State transitions (error / disabled / loading) fall back
  // to the full render. Swapped regions are rewired by wire(region): the chart
  // region rebinds its fresh svg and legend filter buttons, the results region
  // rebinds cell filters and pagination.
  function softRender() {
    if (err || disabled || !data) {
      render();
      return;
    }
    const changed = FH.softSwap(content, buildHtml());
    if (!changed.length) return;
    changed.forEach(function (name) {
      const el = content.querySelector('[data-body="' + name + '"]');
      if (el) wire(el);
    });
  }

  // ---------- wiring ----------
  let commitTimer = null;

  function commitFilter(index, value) {
    if (commitTimer) {
      clearTimeout(commitTimer);
      commitTimer = null;
    }
    let v = String(value == null ? "" : value).trim();
    const f = filters[index];
    if (f && v !== "") {
      const meta = FIELDS.find(function (x) { return x.field === f.field; }) || {};
      if (meta.inputType === "number") {
        // Backend bounds are >= 0; drop invalid input instead of a 422.
        const n = Number(v);
        if (!isFinite(n) || n < 0) v = "";
      }
    }
    if (v) filters[index].value = v;
    else filters.splice(index, 1); // emptied input removes the chip
    page = 1;
    resetMaint();
    load(false);
    render();
  }

  // Binds the page's controls. A full render binds everything (root defaults
  // to #content); a background swap rebinds only one swapped region, so the
  // regions that did not change keep their existing listeners (no double-bind).
  function wire(root) {
    const scope = root || content;
    scope.querySelectorAll("[data-range]").forEach(function (b) {
      b.addEventListener("click", function () {
        range = b.dataset.range;
        page = 1;
        resetMaint();
        load(false);
        render();
      });
    });
    scope.querySelectorAll("[data-groupby]").forEach(function (b) {
      b.addEventListener("click", function () {
        groupBy = b.dataset.groupby;
        loadChart(chartKey());
        render();
      });
    });
    scope.querySelectorAll("[data-qlf]").forEach(function (el) {
      el.addEventListener("click", function (e) {
        applyCellFilter(el, e.altKey || e.metaKey);
      });
    });
    const popWrap = scope.querySelector(".filter-pop");
    if (popWrap) {
      FH.popover(
        popWrap,
        FIELDS.map(function (f) {
          return {
            label: f.label,
            disabled: filters.some(function (x) { return x.field === f.field; }),
          };
        }),
        function (it) {
          const f = FIELDS.find(function (x) { return x.label === it.label; });
          if (f && !filters.some(function (x) { return x.field === f.field; })) {
            filters.push({ field: f.field, value: "" });
            page = 1;
            render();
          }
        }
      );
    }
    scope.querySelectorAll("[data-chip]").forEach(function (inp) {
      const idx = Number(inp.dataset.chip);
      if (inp.tagName === "SELECT") {
        // Dropdowns commit on change immediately — no debounce needed.
        inp.addEventListener("change", function () { commitFilter(idx, inp.value); });
        return;
      }
      inp.addEventListener("input", function () {
        if (commitTimer) clearTimeout(commitTimer);
        const value = inp.value;
        commitTimer = setTimeout(function () { commitFilter(idx, value); }, 450);
      });
      inp.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          e.preventDefault();
          commitFilter(idx, inp.value);
        }
      });
    });
    scope.querySelectorAll("[data-chip-remove]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        filters.splice(Number(btn.dataset.chipRemove), 1);
        page = 1;
        resetMaint();
        load(false);
        render();
      });
    });
    const clear = scope.querySelector("#fh-ql-clear");
    if (clear) {
      clear.addEventListener("click", function () { clearAll(); });
    }
    const ci = scope.querySelector("#fh-ql-clear-inline");
    if (ci) {
      ci.addEventListener("click", function () { clearAll(); });
    }
    const chartRetry = scope.querySelector("[data-chart-retry]");
    if (chartRetry) {
      chartRetry.addEventListener("click", function () {
        delete chartCache[chartKey()];
        loadChart(chartKey());
        render();
      });
    }
    const mClear = scope.querySelector("#fh-ql-maint-clear");
    if (mClear) mClear.addEventListener("click", maintClear);
    const mCompact = scope.querySelector("#fh-ql-maint-compact");
    if (mCompact) mCompact.addEventListener("click", maintCompact);
    const mMode = scope.querySelector("#fh-ql-maint-mode");
    if (mMode) mMode.addEventListener("change", function () { maint.compactMode = mMode.value; });
    const mFmt = scope.querySelector("#fh-ql-maint-fmt");
    if (mFmt) mFmt.addEventListener("change", function () { maint.exportFormat = mFmt.value; });
    const mExport = scope.querySelector("#fh-ql-maint-export");
    if (mExport) mExport.addEventListener("click", maintExport);
    scope.querySelectorAll("[data-page]").forEach(function (b) {
      b.addEventListener("click", function () {
        page += b.dataset.page === "next" ? 1 : -1;
        if (page < 1) page = 1;
        load(false);
        render();
      });
    });
    C.bind(scope); // chart hover tooltips
  }

  function clearAll() {
    filters = [];
    page = 1;
    resetMaint();
    load(false);
    render();
  }

  // Topbar refresh: drop cached chart series and refetch the table.
  FH.onRefresh(function () {
    Object.keys(chartCache).forEach(function (k) { delete chartCache[k]; });
    resetMaint();
    err = null;
    load(true);
  });

  // Background auto-refresh: poll the current table page and the volume chart
  // and swap the fresh rows in place (softRender). The topbar interval select
  // (persisted per page) drives the cadence via the shared scheduler in app.js;
  // failed polls keep the last good data on screen and go stale in the topbar.
  FH.autoRefresh.register({
    id: "query-log",
    fetch: function () {
      const ck = chartKey();
      const table = FH.api.json(tableUrl());
      const chart = FH.api.json(chartUrl());
      return Promise.all([table, chart]).then(function (res) {
        return { chartKey: ck, table: res[0], chart: res[1] };
      });
    },
    apply: function (payload) {
      if (!payload || !payload.table) return; // nothing usable: keep last good
      // Bump the generation counter so any in-flight load() response is
      // superseded, then take the payload as the new table state.
      seq += 1;
      inflightKey = null;
      if (FH.api.isDisabled(payload.table)) {
        disabled = true;
        data = null;
        err = null;
        softRender(); // state transition: falls back to the full render
        return;
      }
      disabled = false;
      err = null;
      const tp = payload.table.total_pages || 0;
      if (tp > 0 && page > tp) {
        // Retention shrank under us: clamp and let load() refetch (renders).
        page = tp;
        load(false);
        return;
      }
      data = payload.table;
      // Take the chart series only when it still matches the current chart key
      // and no loadChart() is in flight for it. An errored series is replaced —
      // the poll recovers a transient failure.
      if (payload.chartKey === chartKey() && chartCache[payload.chartKey] !== "pending") {
        chartCache[payload.chartKey] = FH.api.isDisabled(payload.chart)
          ? { buckets: [], groups: [] }
          : pivot(payload.chart);
      }
      softRender();
    },
  });

  FH.onRender(render);
})();
