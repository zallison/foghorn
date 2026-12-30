/* config.js — Configuration page, live data:
 *   GET  /api/v1/config                    redacted YAML text (Config tab, view mode)
 *   GET  /api/v1/config/raw                unredacted YAML text (editor baseline;
 *                                          fetched lazily only after the operator
 *                                          confirms Edit — never on page load)
 *   GET  /api/v1/config.json               sanitized config (pipeline graph)
 *   GET  /api/v1/upstream_status           live upstream health (graph dots, best-effort)
 *   POST /api/v1/admin/config/verify       {raw_yaml}
 *   POST /api/v1/admin/config/lint         {raw_yaml}
 *   POST /api/v1/admin/config/diff         {raw_yaml}
 *   POST /api/v1/config/save               {raw_yaml}
 *   POST /api/v1/config/save_and_reload    {raw_yaml}
 *   POST /api/v1/config/reload             (no body — re-reads the file on disk)
 *
 * Two tabs: Pipeline (graph) and Config. The Config tab has a view mode (the
 * redacted effective configuration) and an edit mode (the editor), entered via
 * a two-step armed Edit button: editing loads the live config including real
 * secrets and saving overwrites the config file on disk. The editor baselines
 * on the unredacted /config/raw so saving a draft back preserves real
 * credentials. If /config/raw is unavailable (older server) the editor falls
 * back to the redacted YAML, and the two-step save guard (confirmArmed) still
 * blocks drafts that hold '***' placeholders, which the server does not restore
 * on save. After a save the page returns to view mode showing the refreshed
 * redacted config — the typed draft is never kept on screen.
 * Above the tabs, a titled "Server details" panel (collapsible like the
 * plugin detail pages, collapsed by default) shows what the server
 * publishes: version (GET /api/v1/about via FH.meta, app.js) plus the meta
 * block on GET /api/v1/config.json — hostname, arch, os, python, pid, pid
 * file, container id, and the config file's sha256 and byte size. Fields
 * without a value are omitted; nothing is invented.
 * The page owns its loading/error/empty state; topbar refresh refetches. */
(function () {
  "use strict";
  const FH = window.FH;
  const content = FH.boot();

  const REDACT_RE = /\*\*\*/;
  const LISTENERS = [
    { key: "udp", label: "UDP" },
    { key: "tcp", label: "TCP" },
    { key: "dot", label: "DoT" },
    { key: "doh", label: "DoH" },
    { key: "dns", label: "DNS" },
  ];
  const STATE_TONE = { up: "var(--success)", degraded: "var(--warn)", down: "var(--danger)" };

  let tab = "graph"; // graph | view (Pipeline is the default tab)
  let cfgMode = "view"; // Config tab mode: view | edit
  let yamlText = null; // redacted YAML from GET /api/v1/config
  let rawYaml = null; // unredacted YAML from GET /api/v1/config/raw (edit baseline)
  let rawLoading = false; // the lazy raw fetch for entering edit mode is in flight
  let cfgJson = null; // sanitized config from GET /api/v1/config.json
  let serverMeta = null; // server/process meta block from GET /api/v1/config.json (meta)
  let upItems = []; // upstream_status items (best-effort; may stay empty)
  let err = null; // primary load failure (the YAML itself)
  let cfgErr = null; // graph-only failure
  let inflight = null;
  let loadedPath = null; // config file path, learned from a verify/lint/save reply

  let editorText = "";
  let editorInitial = "";
  let action = null; // { kind, busy, result, error } kind: verify|lint|diff|save|saveReload|reload
  let confirmArmed = false; // two-step guard for saving over '***' placeholders
  let editArmed = false; // two-step guard for entering edit mode
  let cancelArmed = false; // two-step guard for discarding a dirty draft via Cancel
  let savedNote = null; // brief saved confirmation shown in the view panel

  // ---------- text helpers ----------
  function esc(s) {
    return FH.esc(s);
  }

  function plural(n, one, many) {
    return n === 1 ? one : many;
  }

  // Upstream identifier matching DNSRuntimeState._upstream_id: explicit id,
  // else DoH url, else host:port. The query-log page filters on this value.
  function upstreamLinkId(ep) {
    if (!ep || typeof ep !== "object") return "";
    if (ep.id != null && String(ep.id) !== "") return String(ep.id);
    if (ep.url != null && String(ep.url) !== "") return String(ep.url);
    const host = ep.host != null ? String(ep.host) : "";
    const portRaw = ep.port;
    if (host === "" && (portRaw == null || portRaw === "")) return "";
    let portText = "0";
    if (portRaw != null && portRaw !== "") {
      const n = parseInt(portRaw, 10);
      portText = isNaN(n) ? String(portRaw) : String(n);
    }
    return host + ":" + portText;
  }
  function upstreamQueryLink(ep) {
    const id = upstreamLinkId(ep);
    if (!id) return "";
    return "query-log.html?upstream=" + encodeURIComponent(id);
  }

  // Admin API reference links, shown only when the feature gates in
  // server.http are on. The webserver reads these with bool() truthiness
  // (core.py: enable_schema = bool(web_cfg.get(...))), and FastAPI serves
  // /docs only when enable_docs AND enable_schema are set
  // (docs_url = "/docs" if enable_docs and enable_schema). Truthy checks here
  // mirror that exactly, so a link appears precisely when the endpoint is
  // served. Returns [] when neither is available.
  function apiRefLinks(cfg) {
    const server = cfg && typeof cfg.server === "object" && cfg.server ? cfg.server : {};
    const http = typeof server.http === "object" && server.http ? server.http : {};
    const schemaOn = !!http.enable_schema;
    const docsOn = !!http.enable_docs && schemaOn;
    const links = [];
    if (schemaOn) links.push({ label: "OpenAPI schema", href: "openapi.json" });
    if (docsOn) links.push({ label: "API docs", href: "docs" });
    return links;
  }

  // Render the enabled admin API reference links as a compact row for the
  // intro panel; returns "" when neither gate is on so the panel is unchanged.
  function apiRefLinksHtml(cfg) {
    const links = apiRefLinks(cfg);
    if (!links.length) return "";
    const anchors = links
      .map(function (l) {
        return (
          '<a class="api-ref-link" href="' + esc(l.href) + '" target="_blank" rel="noopener">' +
          esc(l.label) + "</a>"
        );
      })
      .join("");
    return '<div class="api-ref-links">' + anchors + "</div>";
  }

  /* YAML tinting — classes come from styles.css (.c comment, .k key, .n number,
   * .b boolean, .r redacted). Values are escaped; structure is not parsed. */
  function yamlColorize(src) {
    return String(src == null ? "" : src)
      .split("\n")
      .map(function (line) {
        if (/^\s*#/.test(line)) return '<span class="c">' + esc(line) + "</span>";
        const m = line.match(/^(\s*)(-\s+)?([A-Za-z0-9_."'/-]+)(:\s*)(.*)$/);
        if (!m) return esc(line);
        const val = m[5];
        let valHtml;
        if (REDACT_RE.test(val)) valHtml = '<span class="r">' + esc(val) + "</span>";
        else if (/^(true|false|null|~)$/i.test(val)) valHtml = '<span class="b">' + esc(val) + "</span>";
        else if (/^-?\d+(\.\d+)?$/.test(val)) valHtml = '<span class="n">' + esc(val) + "</span>";
        else if (/^["']/.test(val)) valHtml = '<span class="n">' + esc(val) + "</span>";
        else valHtml = esc(val);
        return (
          m[1] + (m[2] || "") + '<span class="k">' + esc(m[3]) + "</span>" + m[4] + valHtml
        );
      })
      .join("\n");
  }

  // ---------- local line diff (LCS, 2 lines of context) ----------
  function diffLines(a, b) {
    const n = a.length;
    const m = b.length;
    const dp = [];
    for (let i = 0; i <= n; i++) dp.push(new Array(m + 1).fill(0));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    const ops = [];
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) {
        ops.push({ t: "=", a: a[i] });
        i++;
        j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        ops.push({ t: "-", a: a[i] });
        i++;
      } else {
        ops.push({ t: "+", b: b[j] });
        j++;
      }
    }
    while (i < n) ops.push({ t: "-", a: a[i++] });
    while (j < m) ops.push({ t: "+", b: b[j++] });
    return ops;
  }

  function changedLineCount(a, b) {
    return diffLines(a, b).filter(function (op) {
      return op.t !== "=";
    }).length;
  }

  function renderLineDiff(ops) {
    if (!ops.length) return "";
    const keep = new Set();
    ops.forEach(function (op, idx) {
      if (op.t !== "=") {
        for (let k = Math.max(0, idx - 2); k <= Math.min(ops.length - 1, idx + 2); k++) keep.add(k);
      }
    });
    let out = "";
    let skipped = 0;
    ops.forEach(function (op, idx) {
      if (!keep.has(idx)) {
        skipped++;
        return;
      }
      if (skipped) {
        out +=
          '<span class="diff-ctx">@@ … ' + skipped + " unchanged " + plural(skipped, "line", "lines") + " …</span>\n";
        skipped = 0;
      }
      if (op.t === "=") out += '<span class="diff-ctx">  ' + esc(op.a) + "</span>\n";
      else if (op.t === "+") out += '<span class="diff-add">+ ' + esc(op.b) + "</span>\n";
      else out += '<span class="diff-del">- ' + esc(op.a) + "</span>\n";
    });
    return (
      '<pre class="code-block diff" aria-label="Difference between the editor draft and the served config">' +
      out +
      "</pre>"
    );
  }

  // ---------- shared analysis strip (verify / lint / diff / save all carry it) ----------
  function analysisHtml(a) {
    if (!a || typeof a !== "object") return "";
    const bits = [];
    bits.push(a.changed ? "differs from the running config" : "identical to the running config");
    if (a.restart_required) bits.push("restart required");
    if (a.reload_required) bits.push("reload required");
    let html =
      '<p class="state-block__text" role="status">' +
      esc(bits.join(" · ")) +
      "</p>";
    const reasons = Array.isArray(a.restart_reasons) ? a.restart_reasons : [];
    if (reasons.length) {
      html +=
        '<ul class="lint-list mt-2">' +
        reasons
          .map(function (r) {
            return "<li>" + esc(String(r)) + "</li>";
          })
          .join("") +
        "</ul>";
    }
    return html;
  }

  function issueList(issues) {
    if (!Array.isArray(issues) || !issues.length) {
      return '<p class="state-block__text" role="status">No issues reported.</p>';
    }
    return (
      '<ul class="lint-list">' +
      issues
        .map(function (it) {
          const level = String(it && it.level ? it.level : "info");
          const tone = level === "error" ? "danger" : level === "warning" ? "warn" : "info";
          const where = it && it.path ? " · " + it.path : "";
          return (
            "<li>" + FH.badge(level, tone) + " " + esc(String(it && it.message ? it.message : "")) +
            '<span class="mono dim">' + esc(where) + "</span></li>"
          );
        })
        .join("") +
      "</ul>"
    );
  }

  function pathChips(list, label, tone) {
    if (!Array.isArray(list) || !list.length) return "";
    return (
      '<p class="state-block__text mt-2">' +
      esc(label) +
      " (" + list.length + ")</p>" +
      '<div class="row mt-2">' +
      list
        .map(function (p) {
          return (
            '<span class="badge badge--' + tone + ' mono">' +
            esc(String(p)) +
            "</span>"
          );
        })
        .join("") +
      "</div>"
    );
  }
  // ---------- pipeline graph, built client-side from /api/v1/config.json ----------
  // Plugins are placed by their hooks: only pre_resolve/post_resolve put a plugin
  // in the query path — setup-only plugins (downloaders, warmers) run at boot and
  // get their own "Setup" section above the query path.
  function hookPriority(entry) {
    const hooks = entry && typeof entry.hooks === "object" ? entry.hooks : null;
    if (!hooks) return null;
    const out = {};
    ["pre_resolve", "post_resolve", "setup"].forEach(function (hook) {
      const raw = hooks[hook];
      if (raw === undefined || raw === null) return;
      if (typeof raw === "object") {
        if (raw.enabled === false) return;
        const p = raw.priority;
        out[hook] = typeof p === "number" ? p : 100;
      } else if (typeof raw === "number") {
        out[hook] = raw;
      } else if (raw === true) {
        out[hook] = 100;
      }
    });
    return out;
  }

  function pluginLabel(entry) {
    const id = entry && (entry.id || entry.name);
    if (typeof id === "string" && id.trim()) return id.trim();
    const t = entry && (entry.type || entry.module);
    return typeof t === "string" && t.trim() ? t.trim() : "plugin";
  }

  /* Plugin detail pages route on the instance name (config "name", falling
   * back to the operator-assigned "id", then the type); plugins.js matches it
   * against the registry descriptor name. */
  function pluginLink(entry) {
    const e = entry && typeof entry === "object" ? entry : {};
    const name =
      (typeof e.name === "string" && e.name.trim()) ||
      (typeof e.id === "string" && e.id.trim()) ||
      (typeof e.type === "string" && e.type.trim()) ||
      "";
    return name ? "plugin.html?p=" + encodeURIComponent(name) : "";
  }

  function pluginInfo(entry, hook, priority) {
    const type = entry && typeof entry.type === "string" ? entry.type.trim() : "";
    return { link: pluginLink(entry), type: type, hook: hook, priority: priority };
  }

  function endpointLabel(ep) {
    if (!ep || typeof ep !== "object") return { label: "upstream", note: "" };
    const id = typeof ep.id === "string" && ep.id.trim() ? ep.id.trim() : "";
    let transport = typeof ep.transport === "string" ? ep.transport : "";
    let host = typeof ep.host === "string" ? ep.host : "";
    // Some entries fold the scheme into host ("udp://8.8.8.8").
    const folded = host.match(/^([a-z][a-z0-9+.-]*):\/\/(.+)$/i);
    if (folded) {
      if (!transport) transport = folded[1].toLowerCase();
      host = folded[2];
    }
    // URL-form endpoints (DoH upstreams, udp/tcp/dot URLs): the scheme doubles
    // as the transport when none is set, and the host[:port]/path is shown
    // without the scheme — "https://" is left off for brevity on the chart.
    const url = typeof ep.url === "string" ? ep.url.trim() : "";
    if (url && !host) {
      const m = url.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)(\/.*)?$/i);
      if (m) {
        if (!transport) transport = m[1].toLowerCase();
        host = m[2] + (m[3] || "");
      } else {
        host = url;
      }
    }
    const port = ep.port != null ? String(ep.port) : "";
    const note = [transport, host + (port ? ":" + port : "")].filter(Boolean).join(" · ");
    return { label: id || host || "upstream", note: note };
  }

  function buildGraph(cfg) {
    const c = cfg && typeof cfg === "object" ? cfg : {};
    const server = typeof c.server === "object" && c.server ? c.server : {};
    const listen = typeof server.listen === "object" && server.listen ? server.listen : {};
    const ups = typeof c.upstreams === "object" && c.upstreams ? c.upstreams : {};
    const healthById = {};
    (Array.isArray(upItems) ? upItems : []).forEach(function (it) {
      if (it && typeof it.id === "string") healthById[it.id] = it;
    });

    const listeners = LISTENERS.map(function (l) {
      const block = listen[l.key];
      if (!block || typeof block !== "object") return null;
      if (block.enabled === false) return null;
      const host = typeof block.host === "string" ? block.host : "";
      const port = block.port != null ? String(block.port) : "";
      return { label: l.label + (port ? " :" + port : ""), note: host || "" };
    }).filter(Boolean);

    const pre = [];
    const post = [];
    const setupOnly = [];
    (Array.isArray(c.plugins) ? c.plugins : []).forEach(function (p) {
      if (!p || typeof p !== "object") return;
      if (p.enabled === false) return;
      const prios = hookPriority(p);
      const label = pluginLabel(p);
      const type = typeof p.type === "string" ? p.type : "";
      const note = type ? type : "";
      if (prios && prios.pre_resolve != null) {
        pre.push({
          label: label, note: note + " · pre " + prios.pre_resolve, sort: prios.pre_resolve,
          plugin: pluginInfo(p, "pre_resolve", prios.pre_resolve),
        });
      }
      if (prios && prios.post_resolve != null) {
        post.push({
          label: label, note: note + " · post " + prios.post_resolve, sort: prios.post_resolve,
          plugin: pluginInfo(p, "post_resolve", prios.post_resolve),
        });
      }
      if (!prios || (prios.pre_resolve == null && prios.post_resolve == null)) {
        setupOnly.push({
          label: label, note: note || (prios && prios.setup != null ? "setup " + prios.setup : ""),
          plugin: pluginInfo(p, "setup", prios && prios.setup != null ? prios.setup : null),
        });
      }
    });
    pre.sort(function (a, b) { return a.sort - b.sort; });
    post.sort(function (a, b) { return a.sort - b.sort; });

    const strategy = typeof ups.strategy === "string" ? ups.strategy : "";
    const maxConc = ups.max_concurrent != null ? String(ups.max_concurrent) : "";
    const resolverNote = [strategy && "strategy " + strategy, maxConc && "max " + maxConc]
      .filter(Boolean)
      .join(" · ");

    function upstreamNodes(list, role) {
      return (Array.isArray(list) ? list : [])
        .filter(function (ep) { return ep && typeof ep === "object"; })
        .map(function (ep) {
          const lab = endpointLabel(ep);
          const health = healthById[ep.id];
          const state = health && typeof health.state === "string" ? health.state : "";
          return {
            label: role ? lab.label + " (" + role + ")" : lab.label,
            note: lab.note,
            state: state,
            link: upstreamQueryLink(ep),
          };
        });
    }

    const primary = upstreamNodes(ups.endpoints, "");
    const backup = upstreamNodes(ups.backup && ups.backup.endpoints, "backup");

    return {
      listeners: listeners,
      preResolve: pre,
      resolver: { label: "Resolver", note: resolverNote || (server.resolver && server.resolver.mode) || "" },
      upstreams: primary.concat(backup),
      postResolve: post,
      setupOnly: setupOnly,
    };
  }

  // ---------- inline SVG (colours come from CSS classes / tokens) ----------
  // Each box is a <g> so the rect and its text labels form one hover/focus
  // target. Plugin boxes carry their detail-page link and basic info as data
  // attributes, so the hover popup and click-through read them straight off
  // the DOM — no JS-side map that could go stale across re-renders.
  function nodeRect(x, y, w, h, label, note, opts) {
    opts = opts || {};
    let gOpen = "<g";
    if (opts.link) {
      const info = opts.info || {};
      gOpen +=
        ' data-plugin-link="' + esc(opts.link) + '"' +
        (info.type ? ' data-plugin-type="' + esc(info.type) + '"' : "") +
        (info.hook ? ' data-plugin-hook="' + esc(info.hook) + '"' : "") +
        (info.priority != null ? ' data-plugin-priority="' + esc(String(info.priority)) + '"' : "") +
        ' tabindex="0" role="link" aria-label="' + esc(label) + " — open plugin page" + '"';
    }
    let s =
      gOpen + ">" +
      '<rect class="graph-node' + (opts.accent ? " graph-node--accent" : "") + (opts.link ? " graph-node--link" : "") + '"' +
      ' x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" rx="8"/>';
    const ly = note ? y + 15 : y + h / 2 + 4;
    s += '<text class="graph-label" x="' + (x + 10) + '" y="' + ly + '">' + esc(label) + "</text>";
    if (note) {
      const short = note.length > 26 ? note.slice(0, 25).trimEnd() + "\u2026" : note;
      s += '<text class="graph-note" x="' + (x + 10) + '" y="' + (y + 27) + '">' + esc(short) + "</text>";
    }
    if (opts.dot) {
      s +=
        '<circle cx="' + (x + w - 13) + '" cy="' + (y + h / 2) + '" r="3.5" fill="' + opts.dot + '">' +
        "<title>" + esc(opts.dotTitle || "") + "</title></circle>";
    }
    return s + "</g>";
  }

  /* Plugin boxes get their link/tooltip opts from the node's plugin info;
   * non-plugin nodes (listeners, resolver, upstreams) keep the empty opts. */
  function pluginNodeOpts(n) {
    const info = n && n.plugin && typeof n.plugin === "object" ? n.plugin : {};
    return info.link ? { link: info.link, info: info } : {};
  }

  // Wrap a node in a link when it carries a target (upstream boxes -> the
  // filtered query log); plain nodes stay non-interactive.
  function nodeWithLink(n, x, y, w, h, opts) {
    const inner = nodeRect(x, y, w, h, n.label, n.note, opts);
    if (n && n.link) {
      return (
        '<a class="graph-link" href="' + esc(n.link) + '" target="_blank" rel="noopener" ' +
        'aria-label="Open ' + esc(n.label) + '">' + inner + "</a>"
      );
    }
    return inner;
  }

  function graphSvg(g) {
    const W = 900;
    const COLS = [
      { x: 16, w: 150, cap: "Listeners" },
      { x: 206, w: 180, cap: "Pre-resolve" },
      { x: 426, w: 110, cap: "Resolver" },
      { x: 576, w: 150, cap: "Upstreams" },
      { x: 766, w: 120, cap: "Post-resolve" },
    ];
    const NH = 34;
    const GAP = 8;
    const counts = [g.listeners.length, g.preResolve.length, 1, g.upstreams.length, g.postResolve.length];
    const maxC = Math.max.apply(null, counts.concat([1]));
    // Setup band above the query path: boot-time plugins (e.g. file_downloader)
    // laid out in rows, so the graph always has a place for them.
    const SETUP_W = 150;
    const setupPerRow = Math.max(1, Math.floor((W - 32 + GAP) / (SETUP_W + GAP)));
    const setupRows = g.setupOnly.length ? Math.ceil(g.setupOnly.length / setupPerRow) : 0;
    const SETUP_CAP_Y = 22;
    const setupNodeTop = SETUP_CAP_Y + 14;
    const setupEnd = setupRows ? setupNodeTop + setupRows * (NH + GAP) - GAP : 0;
    const divY = setupRows ? setupEnd + 12 : 0;
    const capY = setupRows ? divY + 22 : 40;
    const Y0 = capY + 24;
    const H = Y0 + maxC * (NH + GAP) + 24;
    let s =
      '<svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Query pipeline derived from the configuration: boot-time plugins form a setup band above the query path; listeners feed pre-resolve plugins, the resolver, upstreams, then post-resolve plugins">';
    s +=
      '<defs><marker id="fh-arr" viewBox="0 0 6 6" refX="5" refY="3" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0 0L6 3L0 6z" fill="var(--border)"/></marker></defs>';
    if (setupRows) {
      s +=
        '<text class="graph-stage" x="16" y="' + SETUP_CAP_Y + '">Setup · runs at boot, outside the query path</text>';
      g.setupOnly.forEach(function (n, k) {
        const row = Math.floor(k / setupPerRow);
        const col = k % setupPerRow;
        s += nodeRect(
          16 + col * (SETUP_W + GAP), setupNodeTop + row * (NH + GAP),
          SETUP_W, NH, n.label, n.note, pluginNodeOpts(n)
        );
      });
      s +=
        '<line x1="16" y1="' + divY + '" x2="' + (W - 16) + '" y2="' + divY +
        '" stroke="var(--border-soft)" stroke-dasharray="4 3"/>';
    }
    COLS.forEach(function (c) {
      s += '<text class="graph-stage" x="' + c.x + '" y="' + capY + '">' + esc(c.cap) + "</text>";
    });

    function colTop(i) {
      const used = counts[i] * NH + Math.max(0, counts[i] - 1) * GAP;
      const total = maxC * NH + Math.max(0, maxC - 1) * GAP;
      return Y0 + Math.max(0, (total - used) / 2);
    }
    const cY = counts.map(function (_, i) { return colTop(i); });
    function midY(i) {
      return cY[i] + (counts[i] * (NH + GAP) - GAP) / 2;
    }
    function edge(x1, y1, x2, y2, dashed) {
      const mx = (x1 + x2) / 2;
      s +=
        '<path class="graph-edge" d="M' + x1 + " " + y1 + "C" + mx + " " + y1 + " " + mx + " " + y2 + " " + x2 + " " + y2 +
        '" marker-end="url(#fh-arr)"' + (dashed ? ' stroke-dasharray="4 3"' : "") + "/>";
    }

    g.listeners.forEach(function (n, k) {
      s += nodeRect(COLS[0].x, cY[0] + k * (NH + GAP), COLS[0].w, NH, n.label, n.note, {});
    });
    g.preResolve.forEach(function (n, k) {
      s += nodeRect(COLS[1].x, cY[1] + k * (NH + GAP), COLS[1].w, NH, n.label, n.note, pluginNodeOpts(n));
    });
    const rY = cY[2];
    s += nodeRect(COLS[2].x, rY, COLS[2].w, NH, g.resolver.label, g.resolver.note, { accent: true });
    g.upstreams.forEach(function (u, k) {
      const tone = STATE_TONE[u.state] || "";
      s += nodeWithLink(
        u, COLS[3].x, cY[3] + k * (NH + GAP), COLS[3].w, NH,
        { dot: tone || "var(--border)", dotTitle: u.state ? "upstream " + u.state : "upstream health unknown" }
      );
    });
    g.postResolve.forEach(function (n, k) {
      s += nodeRect(COLS[4].x, cY[4] + k * (NH + GAP), COLS[4].w, NH, n.label, n.note, pluginNodeOpts(n));
    });

    const tgtPre = midY(1);
    const tgtUp = midY(3);
    const tgtPost = midY(4);
    // Empty target columns would leave edges pointing at nothing.
    g.listeners.forEach(function (_, k) {
      if (!g.preResolve.length) return;
      const y = cY[0] + k * (NH + GAP) + NH / 2;
      edge(COLS[0].x + COLS[0].w, y, COLS[1].x, tgtPre, false);
    });
    g.preResolve.forEach(function (_, k) {
      const y = cY[1] + k * (NH + GAP) + NH / 2;
      edge(COLS[1].x + COLS[1].w, y, COLS[2].x, rY + NH / 2, false);
    });
    if (g.upstreams.length) edge(COLS[2].x + COLS[2].w, rY + NH / 2, COLS[3].x, tgtUp, false);
    if (g.postResolve.length) {
      g.upstreams.forEach(function (u, k) {
        const y = cY[3] + k * (NH + GAP) + NH / 2;
        edge(COLS[3].x + COLS[3].w, y, COLS[4].x, tgtPost, u.state === "down");
      });
    }
    s += "</svg>";
    return s;
  }

  // ---------- plugin-box hover popup + click-through ----------
  // The popup is the shared chart tooltip (FH.tip in app.js): one fixed
  // element, token-backed styling, edge flipping handled there. Basic info —
  // type, hook, hook priority — comes off the box's data attributes; the CTA
  // row announces the click-through to the plugin's detail page. The tip is
  // anchored above the hovered box (not the pointer) so it stays put while
  // the box is wide; focus shows the same tip for keyboard users.

  const HOOK_LABELS = { pre_resolve: "pre-resolve", post_resolve: "post-resolve", setup: "setup" };
  let tipWindowWired = false;

  function graphTipHtml(box) {
    const type = box.getAttribute("data-plugin-type") || "";
    const hook = box.getAttribute("data-plugin-hook") || "";
    const prio = box.getAttribute("data-plugin-priority");
    const labelEl = box.querySelector(".graph-label");
    let s = '<div class="chart-tip__title">' + esc(labelEl ? labelEl.textContent : "") + "</div>";
    if (type) {
      s +=
        '<div class="chart-tip__row"><span class="chart-tip__muted">type</span> ' + esc(type) + "</div>";
    }
    if (hook) {
      const hookText = HOOK_LABELS[hook] || hook;
      s +=
        '<div class="chart-tip__row"><span class="chart-tip__muted">' + esc(hookText) + "</span> " +
        (prio != null && prio !== "" ? "priority " + esc(prio) : "enabled") + "</div>";
    }
    if (box.getAttribute("data-plugin-link")) {
      s += '<div class="chart-tip__cta">Open plugin page →</div>';
    }
    return s;
  }

  function showGraphTip(box) {
    const r = box.getBoundingClientRect();
    // FH.tip places left = x + 14, top = y - h - 10; pass the box's top edge
    // and a centre-adjusted x so the tip sits just above the box. No floor:
    // the graph panel head holds no controls the tip could collide with, and
    // a box near the viewport top flips below via the built-in <8px rule.
    FH.tip.show(graphTipHtml(box), r.left + r.width / 2 - 14, r.top);
  }

  function hideGraphTip() {
    FH.tip.hide();
  }

  function graphBox(ev) {
    const t = ev.target;
    return t && t.closest ? t.closest("g[data-plugin-link]") : null;
  }

  // Delegation lives on the SVG (recreated per render, so no listener pile-up);
  // the window-level scroll/resize hide is attached once for the page's life.
  function wireGraphTips() {
    hideGraphTip(); // a tip left over from the previous view would drift
    const svg = content.querySelector(".config-graph svg");
    if (svg && !svg.getAttribute("data-tip-wired")) {
      svg.setAttribute("data-tip-wired", "1");
      svg.addEventListener("mouseover", function (ev) {
        const box = graphBox(ev);
        if (box) showGraphTip(box);
      });
      svg.addEventListener("mouseout", function (ev) {
        const box = graphBox(ev);
        if (!box) return;
        const to = ev.relatedTarget;
        if (to && box.contains(to)) return; // moved onto the box's own labels
        hideGraphTip();
      });
      svg.addEventListener("click", function (ev) {
        const box = graphBox(ev);
        if (box) window.location.href = box.getAttribute("data-plugin-link");
      });
      svg.addEventListener("keydown", function (ev) {
        const box = graphBox(ev);
        if (!box) return;
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          window.location.href = box.getAttribute("data-plugin-link");
        }
      });
      svg.addEventListener("focusin", function (ev) {
        const box = graphBox(ev);
        if (box) showGraphTip(box);
      });
      svg.addEventListener("focusout", function (ev) {
        const box = graphBox(ev);
        if (box) hideGraphTip();
      });
    }
    if (!tipWindowWired) {
      tipWindowWired = true;
      window.addEventListener("scroll", hideGraphTip, true);
      window.addEventListener("resize", hideGraphTip);
    }
  }

  // ---------- loading ----------
  function errorText(e) {
    if (!e) return "";
    if (e.kind === "auth") return "The admin API rejected the stored token (HTTP 401). Set a valid token from the key button in the topbar.";
    if (e.status) return "HTTP " + e.status + " from " + (e.message || "the admin API") + ".";
    return e.message || "Could not reach the admin API.";
  }

  function load(force, keepDraft) {
    if (inflight) return inflight;
    if (force && !keepDraft) {
      yamlText = null;
      cfgJson = null;
      serverMeta = null;
    }
    err = null;
    cfgErr = null;
    const pYaml = FH.api.text("/api/v1/config").then(
      function (t) {
        yamlText = t;
        err = null;
      },
      function (e) {
        err = e instanceof Error ? e : new Error(String(e));
      }
    );
    const pCfg = FH.api.json("/api/v1/config.json").then(
      function (b) {
        cfgJson = b && b.config ? b.config : null;
        serverMeta = b && b.meta && typeof b.meta === "object" ? b.meta : null;
        cfgErr = null;
      },
      function (e) {
        cfgErr = e instanceof Error ? e : new Error(String(e));
      }
    );
    // Best-effort: health dots are decoration; a failure here must not block the page.
    const pUp = FH.api.json("/api/v1/upstream_status").then(
      function (b) {
        upItems = b && Array.isArray(b.items) ? b.items : [];
      },
      function () {
        upItems = [];
      }
    );
    const ps = [pYaml, pCfg, pUp];
    // The unredacted baseline is lazy: /config/raw is requested only while an
    // edit session is active (the operator confirmed Edit), never on plain page
    // loads. A failure keeps the baseline already in hand; the redacted YAML
    // fallback and the save guard remain the safety net.
    if (cfgMode === "edit") {
      ps.push(
        FH.api.text("/api/v1/config/raw").then(
          function (t) {
            rawYaml = t;
          },
          function () {
            /* keep the baseline in hand — the editor keeps working */
          }
        )
      );
    }
    inflight = Promise.all(ps).then(function () {
      inflight = null;
      adoptBaseline();
      render();
    });
    return inflight;
  }

  /* Only relevant while an edit session is active: a dirty draft survives a
   * refresh (we never clobber unsaved work); a clean one follows the new text.
   * View mode holds no draft, so a refresh never touches it. */
  function adoptBaseline() {
    if (cfgMode !== "edit") return;
    const baseline = rawYaml != null ? rawYaml : yamlText;
    if (baseline == null) return;
    if (editorInitial !== "" && editorText !== editorInitial) return;
    editorInitial = baseline;
    editorText = baseline;
    confirmArmed = false;
    cancelArmed = false;
  }

  function isDirty() {
    return editorText !== editorInitial;
  }

  // ---------- Config tab: view/edit mode transitions ----------
  function refreshPanel() {
    const host = content.querySelector("#fh-cfg-panel");
    if (!host) {
      render();
      return;
    }
    host.innerHTML = panelHtml();
    wirePanel();
  }

  /* First press of Edit arms; the warning says what editing does (live secrets,
   * overwrite on disk) and that a second press proceeds — the codebase's
   * two-step convention, like the save guard. */
  function editArmWarning() {
    return (
      '<div class="state-block state-block--error mb-3 state-block--left" role="alert">' +
      '<p class="state-block__title">Editing loads the live configuration</p>' +
      '<p class="state-block__text">The editor loads the live config with real secrets — not the redacted view — ' +
      "and saving overwrites the configuration file on disk. Press Edit again to continue.</p></div>"
    );
  }

  /* Cancel on a dirty draft arms the same way: discarding is irreversible. */
  function cancelArmWarning() {
    return (
      '<div class="state-block state-block--error mb-3 state-block--left" role="alert">' +
      '<p class="state-block__title">Unsaved changes would be discarded</p>' +
      '<p class="state-block__text">Cancelling drops the draft and returns to the redacted view. ' +
      "Press Cancel again to discard the unsaved changes.</p></div>"
    );
  }

  function beginEdit(baseline) {
    cfgMode = "edit";
    editArmed = false;
    cancelArmed = false;
    confirmArmed = false;
    action = null;
    savedNote = null;
    editorInitial = baseline;
    editorText = baseline;
    refreshPanel();
  }

  function onEditClick() {
    if (rawLoading) return;
    if (!editArmed) {
      editArmed = true;
      refreshPanel();
      return;
    }
    editArmed = false;
    rawLoading = true;
    refreshPanel(); // Edit disabled while the raw baseline loads
    FH.api.text("/api/v1/config/raw").then(
      function (t) {
        rawLoading = false;
        rawYaml = t;
        beginEdit(String(t == null ? "" : t));
      },
      function () {
        // Older server without /config/raw: proceed on the redacted YAML. The
        // panel warns the baseline is redacted and the '***' save guard stays.
        rawLoading = false;
        rawYaml = null;
        beginEdit(yamlText == null ? "" : yamlText);
      }
    );
  }

  function onCancelClick() {
    if (action && action.busy) return;
    if (isDirty() && !cancelArmed) {
      cancelArmed = true;
      refreshPanel();
      return;
    }
    // Proceed: discard the draft and return to the redacted view.
    cancelArmed = false;
    cfgMode = "view";
    editorText = "";
    editorInitial = "";
    confirmArmed = false;
    action = null;
    savedNote = null;
    rawYaml = null;
    refreshPanel();
  }

  /* The saved confirmation is brief: it clears itself after a few seconds, and
   * any tab switch, refresh, or new edit session clears it sooner. */
  function scheduleSavedNoteClear() {
    setTimeout(function () {
      if (!savedNote) return;
      savedNote = null;
      if (tab === "view" && cfgMode === "view") refreshPanel();
    }, 6000);
  }

  // ---------- Config tab: view mode ----------
  function viewPanel() {
    const src = loadedPath ? "source: " + loadedPath : "source: live config";
    return (
      '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-view">' +
      '<div class="panel__head"><div><span class="panel__title">Effective configuration</span>' +
      '<span class="panel__sub">secrets redacted in place · ' + esc(src) + "</span></div>" +
      '<div class="panel__actions">' +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-copy">Copy YAML</button>' +
      '<button class="btn btn--sm' + (editArmed ? " btn--danger" : " btn--ghost") + '" type="button" id="fh-cfg-edit"' +
      (rawLoading ? " disabled" : "") + ">" +
      (rawLoading ? "Loading…" : editArmed ? "Confirm edit" : "Edit") +
      "</button></div></div>" +
      '<div class="panel__body">' +
      (savedNote ? '<p class="state-block__text mb-3" role="status">' + esc(savedNote) + "</p>" : "") +
      '<div id="fh-cfg-editarm"></div>' +
      '<pre class="code-block yaml" tabindex="0" aria-label="Redacted foghorn configuration">' +
      yamlColorize(yamlText) +
      "</pre></div></section>"
    );
  }

  // ---------- graph tab ----------
  function graphPanel() {
    if (cfgErr) {
      return (
        '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-graph"><div class="panel__body">' +
        FH.stateBlock("error", {
          title: "Could not build the pipeline",
          text: errorText(cfgErr) + " The Config tab still shows the effective configuration.",
        }) +
        "</div></section>"
      );
    }
    if (!cfgJson) {
      return (
        '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-graph"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No structured config published",
          text: "The config service published no structured data, so there is no listener, plugin or upstream data to draw.",
        }) +
        "</div></section>"
      );
    }
    const g = buildGraph(cfgJson);
    const nothing =
      !g.listeners.length && !g.preResolve.length && !g.upstreams.length && !g.postResolve.length && !g.setupOnly.length;
    if (nothing) {
      return (
        '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-graph"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No pipeline configured",
          text: "The running config declares no listeners, plugins or upstreams, so there is no query path to draw.",
        }) +
        "</div></section>"
      );
    }
    let out =
      '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-graph">' +
      '<div class="panel__head"><div><span class="panel__title">Query pipeline</span>' +
      '<span class="panel__sub">derived from the running config · pre-resolve plugins can short-circuit to the client</span></div>' +
      '<div class="panel__actions"><div class="legend" aria-label="Upstream state legend">' +
      '<span class="legend__item"><span class="legend__dot legend__dot--success"></span>up</span>' +
      '<span class="legend__item"><span class="legend__dot legend__dot--warn"></span>degraded</span>' +
      '<span class="legend__item"><span class="legend__dot legend__dot--danger"></span>down</span>' +
      "</div></div></div>" +
      '<div class="panel__body config-graph">' + graphSvg(g) + "</div>" +
      "</section>";
    return out;
  }

  // ---------- Config tab: edit mode (the editor) ----------
  function editorPanel() {
    const dirty = isDirty();
    const n = dirty ? changedLineCount(editorInitial.split("\n"), editorText.split("\n")) : 0;
    const busy = !!(action && action.busy);
    return (
      '<section class="panel" role="tabpanel" aria-labelledby="fh-cfg-tab-view">' +
      '<div class="panel__head"><div><span class="panel__title">Editor</span>' +
      '<span class="panel__sub">' +
      (rawYaml != null
        ? "baseline: the live config, secrets included · "
        : "baseline: redacted config — the server will not restore '***' on save · ") +
      "drafts stay local until you save — saving writes the file verbatim</span></div>" +
      '<div class="panel__actions">' +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-verify"' + (busy ? " disabled" : "") + ">Verify</button>" +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-lintbtn"' + (busy ? " disabled" : "") + ">Lint</button>" +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-diffbtn"' + (busy ? " disabled" : "") + ">Diff</button>" +
      "</div></div>" +
      '<div class="panel__body">' +
      '<div id="fh-cfg-redact"></div>' +
      '<label class="field__label" for="fh-cfg-editor-text">Configuration (YAML)</label>' +
      '<textarea class="editor" id="fh-cfg-editor-text" spellcheck="false" aria-describedby="fh-cfg-editor-status"' +
      (busy ? " readonly" : "") + ">" + esc(editorText) + "</textarea>" +
      '<p class="state-block__text mt-3" id="fh-cfg-editor-status" role="status">' +
      (dirty
        ? "Unsaved changes — " + n + " " + plural(n, "line", "lines") + " differ from the served config."
        : "No changes yet.") +
      "</p>" +
      '<div id="fh-cfg-cancelarm"></div>' +
      '<div class="panel__actions mt-3">' +
      '<button class="btn btn--sm' + (cancelArmed && dirty ? " btn--danger" : " btn--ghost") + '" type="button" id="fh-cfg-cancel"' +
      (busy ? " disabled" : "") + ">" + (cancelArmed && dirty ? "Confirm discard" : "Cancel") + "</button>" +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-reload"' + (busy ? " disabled" : "") + ">Reload from disk</button>" +
      '<button class="btn btn--ghost btn--sm" type="button" id="fh-cfg-save"' + (busy || !dirty ? " disabled" : "") + ">" +
      (busy && action.kind === "save" ? "Saving…" : confirmArmed ? "Save anyway" : "Save") +
      "</button>" +
      '<button class="btn btn--primary btn--sm" type="button" id="fh-cfg-savereload"' + (busy || !dirty ? " disabled" : "") + ">" +
      (busy && action.kind === "saveReload" ? "Saving &amp; reloading…" : confirmArmed ? "Save &amp; reload anyway" : "Save &amp; reload") +
      "</button>" +
      "</div>" +
      '<div id="fh-cfg-results" class="mt-3"></div>' +
      "</div></section>"
    );
  }

  /* Saving a draft that still holds '***' would overwrite real credentials with
   * the literal placeholder — the server does not restore secrets. Require a
   * deliberate second click. */
  function redactionBanner() {
    const armed = confirmArmed;
    return (
      '<div class="state-block state-block--error mb-3 state-block--left" role="alert">' +
      '<p class="state-block__title">This draft contains redacted secrets</p>' +
      '<p class="state-block__text">The server returned secrets as <span class="mono">' + esc("'***'") + "</span> and does not restore them on save. " +
      "Writing this draft back would replace those values with the literal placeholder. " +
      (armed
        ? "Press the save button again to confirm, or clear the placeholders first."
        : "Clear the placeholders, or press a save button to arm the overwrite.") +
      "</p></div>"
    );
  }

  function panelHtml() {
    if (tab === "graph") return graphPanel();
    return cfgMode === "edit" ? editorPanel() : viewPanel();
  }

  // ---------- server metadata strip ----------
  /* Version comes from GET /api/v1/about (FH.meta.version, app.js). The rest
   * comes from the meta block the admin API publishes on /config.json
   * (serverMeta): hostname, arch, os, python, pid, pid file, container id,
   * and the config file's sha256 and byte size. Hostname prefers the API
   * value (foghorn's own host) and falls back to the UI host (FH.meta.hostname)
   * for older servers that publish no meta block. A field without a value is
   * omitted rather than rendered empty — never invented. The config hash and
   * container id emphasize a prefix with the .hash-mark accent band (hash:
   * first 6 chars, container id: first 16) so the machine token reads at a
   * glance; the un-highlighted tail is dimmed with .hash-tail. The config
   * size is a raw byte count, not reformatted. */
  function metaStripHtml() {
    const meta = FH.meta || {};
    const sm = serverMeta || {};
    const rows = [];
    const version = meta.version == null ? "" : String(meta.version).trim();
    if (version) rows.push("<dt>Version</dt><dd>" + esc(version) + "</dd>");
    const apiHost = sm.hostname == null ? "" : String(sm.hostname).trim();
    const hostname = apiHost || (meta.hostname == null ? "" : String(meta.hostname).trim());
    if (hostname) rows.push("<dt>Hostname</dt><dd>" + esc(hostname) + "</dd>");
    const hash = sm.config_sha256 == null ? "" : String(sm.config_sha256).trim();
    if (hash) {
      rows.push(
        "<dt>Config hash</dt><dd><span class=\"hash-mark\">" + esc(hash.slice(0, 6)) + "</span>" +
        "<span class=\"hash-tail\">" + esc(hash.slice(6)) + "</span></dd>"
      );
    }
    if (sm.config_size_bytes != null) {
      rows.push("<dt>Config size</dt><dd>" + esc(String(sm.config_size_bytes)) + " bytes</dd>");
    }
    const arch = sm.arch == null ? "" : String(sm.arch).trim();
    if (arch) rows.push("<dt>Arch</dt><dd>" + esc(arch) + "</dd>");
    const os = sm.os == null ? "" : String(sm.os).trim();
    if (os) rows.push("<dt>OS</dt><dd>" + esc(os) + "</dd>");
    const python = sm.python == null ? "" : String(sm.python).trim();
    if (python) rows.push("<dt>Python</dt><dd>" + esc(python) + "</dd>");
    if (sm.pid != null) rows.push("<dt>PID</dt><dd>" + esc(String(sm.pid)) + "</dd>");
    const pidFile = sm.pid_file == null ? "" : String(sm.pid_file).trim();
    if (pidFile) rows.push("<dt>PID file</dt><dd>" + esc(pidFile) + "</dd>");
    const cid = sm.container_id == null ? "" : String(sm.container_id).trim();
    if (cid) {
      rows.push(
        "<dt>Container id</dt><dd><span class=\"hash-mark\">" + esc(cid.slice(0, 16)) + "</span>" +
        "<span class=\"hash-tail\">" + esc(cid.slice(16)) + "</span></dd>"
      );
    }
    if (!rows.length) return "";
    return '<dl class="kv kv--details">' + rows.join("") + "</dl>";
  }

  // ---------- collapsible server-details panel ----------
  /* Same affordance as the plugin detail pages (plugins.js): the head is a
   * button (chevron, role=button, tabindex, aria-expanded) that toggles the
   * body's data-collapsed. Settings-shaped kv detail starts collapsed so the
   * page leads with the pipeline graph. The head also carries the short
   * config hash (first 6 chars, .hash-mark band) so the running config
   * stays identifiable while the panel is collapsed. */
  const PANEL_CHEVRON =
    '<span class="panel__chevron" aria-hidden="true">' +
    '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" ' +
    'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>' +
    "</span>";

  function serverDetailsPanelHtml() {
    const rows = metaStripHtml();
    if (!rows) return "";
    const sm = serverMeta || {};
    const hash = sm.config_sha256 == null ? "" : String(sm.config_sha256).trim();
    const hashChip = hash
      ? '<span class="panel__sub">config <span class="hash-mark mono">' + esc(hash.slice(0, 6)) + "</span></span>"
      : "";
    return (
      '<section class="panel" data-collapsible data-collapsed>' +
      '<div class="panel__head" role="button" tabindex="0" aria-expanded="false" aria-controls="fh-cfg-meta-body">' +
      '<span class="panel__title">Server details</span>' + hashChip + PANEL_CHEVRON + "</div>" +
      '<div class="panel__body" id="fh-cfg-meta-body">' + rows + "</div>" +
      "</section>"
    );
  }

  function toggleCollapsiblePanel(panel) {
    const head = panel.querySelector(":scope > .panel__head");
    const collapsed = panel.hasAttribute("data-collapsed");
    if (collapsed) panel.removeAttribute("data-collapsed");
    else panel.setAttribute("data-collapsed", "");
    if (head) head.setAttribute("aria-expanded", collapsed ? "true" : "false");
  }

  content.addEventListener("click", function (ev) {
    const target = ev.target;
    if (!target || !target.closest) return;
    if (target.closest("button, a, input, select, textarea, label")) return;
    const head = target.closest(".panel__head");
    if (!head) return;
    const panel = head.parentElement;
    if (!panel || !panel.hasAttribute("data-collapsible")) return;
    toggleCollapsiblePanel(panel);
  });

  content.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const head = ev.target;
    if (!head || head.nodeType !== 1) return;
    if (!head.matches(".panel__head[role='button']")) return;
    const panel = head.parentElement;
    if (!panel || !panel.hasAttribute("data-collapsible")) return;
    ev.preventDefault();
    toggleCollapsiblePanel(panel);
  });

  function tabBtn(id, label) {
    return (
      '<button class="tab" type="button" role="tab" id="fh-cfg-tab-' + id + '" data-tab="' + id + '"' +
      ' aria-selected="' + (tab === id ? "true" : "false") + '"' +
      (tab === id ? "" : ' tabindex="-1"') + ">" + label + "</button>"
    );
  }

  function loadingHtml() {
    return (
      '<div aria-busy="true" aria-label="Loading configuration" class="col gap-3">' +
      '<div class="skeleton skeleton--head"></div>' +
      '<div class="skeleton skeleton--chart" data-h="240"></div>' +
      '<div class="skeleton skeleton--bar" data-w="70%"></div>' +
      '<p class="state-block__text">Loading configuration…</p></div>'
    );
  }

  function render() {
    if (err) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", { title: "Could not load configuration", text: errorText(err) }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { load(true); });
      return;
    }
    if (yamlText == null) {
      if (!inflight) load(false);
      content.innerHTML = loadingHtml();
      return;
    }
    if (!String(yamlText).trim() && !cfgJson) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No configuration published",
          text: "The server returned an empty config. foghorn is running with built-in defaults and no config file is exposed to the API.",
        }) +
        "</div></section>";
      return;
    }
    content.innerHTML =
      '<section class="panel"><div class="panel__body">' +
      '<p class="page-intro">The configuration foghorn is running with — the pipeline drawn from the same config, and the effective configuration with secrets redacted here; an editor can load the live values verbatim behind a deliberate confirm.</p>' +
      apiRefLinksHtml(cfgJson) +
      "</div></section>" +
      serverDetailsPanelHtml() +
      '<div class="tabs" role="tablist" aria-label="Configuration views">' +
      tabBtn("graph", "Pipeline") + tabBtn("view", "Config") +
      "</div>" +
      '<div id="fh-cfg-panel">' + panelHtml() + "</div>";
    wireTabs();
    wirePanel();
  }

  function selectTab(id, focus) {
    if (id === tab) return;
    tab = id;
    savedNote = null;
    content.querySelectorAll(".tab").forEach(function (b) {
      const on = b.getAttribute("data-tab") === id;
      b.setAttribute("aria-selected", on ? "true" : "false");
      if (on) b.removeAttribute("tabindex");
      else b.setAttribute("tabindex", "-1");
      if (on && focus) b.focus();
    });
    content.querySelector("#fh-cfg-panel").innerHTML = panelHtml();
    wirePanel();
  }

  function wireTabs() {
    content.querySelectorAll(".tab").forEach(function (b) {
      b.addEventListener("click", function () { selectTab(b.getAttribute("data-tab"), false); });
    });
    const list = content.querySelector('[role="tablist"]');
    if (!list) return;
    list.addEventListener("keydown", function (e) {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = ["graph", "view"];
      let i = ids.indexOf(tab);
      if (i < 0) i = 0;
      i = e.key === "ArrowRight" ? (i + 1) % ids.length : (i + ids.length - 1) % ids.length;
      selectTab(ids[i], true);
    });
  }
  // ---------- actions ----------
  const ACTION_LABEL = {
    verify: "Verify",
    lint: "Lint",
    diff: "Diff",
    save: "Save",
    saveReload: "Save & reload",
    reload: "Reload from disk",
  };

  function setBusy(kind) {
    action = kind ? { kind: kind, busy: true, result: null, error: null } : null;
    updateEditorChrome();
  }

  function bodyOf(res) {
    return res && res.body && typeof res.body === "object" ? res.body : {};
  }

  function detailOf(res) {
    const b = bodyOf(res);
    if (typeof b.detail === "string" && b.detail) return b.detail;
    if (typeof b.message === "string" && b.message) return b.message;
    return "HTTP " + res.status + " with no detail.";
  }

  function runAction(kind) {
    if (action && action.busy) return;
    const draft = editorText;

    // Saving over '***' placeholders destroys real credentials: arm first.
    if ((kind === "save" || kind === "saveReload") && REDACT_RE.test(draft) && !confirmArmed) {
      confirmArmed = true;
      updateEditorChrome();
      return;
    }

    if (kind === "reload") {
      setBusy("reload");
      FH.api.post("/api/v1/config/reload", {}).then(
        function (res) {
          action = { kind: kind, busy: false, result: res, wrote: res.ok, error: res.ok ? null : detailOf(res) };
          if (res.body && res.body.path) loadedPath = res.body.path;
          updateEditorChrome();
          renderResults();
          // keepDraft: the refetch must not flash the loading skeleton over the panel
          if (res.ok) load(true, true);
        },
        function (e) {
          action = { kind: kind, busy: false, result: null, error: errorText(e) };
          updateEditorChrome();
          renderResults();
        }
      );
      return;
    }

    const path =
      kind === "save" ? "/api/v1/config/save" :
      kind === "saveReload" ? "/api/v1/config/save_and_reload" :
      "/api/v1/admin/config/" + kind;
    setBusy(kind);
    FH.api.post(path, { raw_yaml: draft }).then(
      function (res) {
        const b = bodyOf(res);
        if (b.path) loadedPath = b.path;
        /* verify/lint/diff never write. save 200 wrote; a 409 from
         * save_and_reload may still have written (it refuses only the reload —
         * backed_up_to is the server's proof); a 400 from save restored the
         * backup instead, so nothing changed on disk. */
        const wrote = (kind === "save" || kind === "saveReload") && (res.ok || !!b.backed_up_to);
        action = {
          kind: kind,
          busy: false,
          result: res,
          wrote: wrote,
          error: res.ok || wrote ? null : detailOf(res),
        };
        if (wrote) {
          // The write is on disk. Return to view mode with the refreshed
          // redacted config and a brief saved confirmation — the typed draft
          // (secrets included) is discarded, never kept on screen.
          cfgMode = "view";
          editorText = "";
          editorInitial = "";
          confirmArmed = false;
          cancelArmed = false;
          editArmed = false;
          rawYaml = null;
          action = null;
          savedNote =
            b && typeof b.message === "string" && b.message
              ? b.message
              : kind === "saveReload" && !res.ok
                ? "Saved — the server refused the reload."
                : kind === "saveReload"
                  ? "Saved and reloaded."
                  : "Saved — the configuration on disk was updated.";
          scheduleSavedNoteClear();
          load(true, true); // refetch the redacted YAML for the view (no skeleton flash)
          refreshPanel(); // show the view panel now; render() follows when the refetch lands
          return;
        }
        updateEditorChrome();
        renderResults();
      },
      function (e) {
        action = { kind: kind, busy: false, result: null, error: errorText(e) };
        updateEditorChrome();
        renderResults();
      }
    );
  }

  function resultHeadline(res) {
    if (!res) return "";
    const b = bodyOf(res);
    if (res.ok) {
      if (typeof b.message === "string" && b.message) return b.message;
      return ACTION_LABEL[action ? action.kind : ""] + " completed.";
    }
    return detailOf(res);
  }

  function renderResults() {
    const box = content.querySelector("#fh-cfg-results");
    if (!box) return;
    if (!action) {
      box.innerHTML = "";
      return;
    }
    if (action.busy) {
      box.innerHTML =
        '<div aria-busy="true" role="status" class="col gap-3">' +
        '<div class="skeleton skeleton--bar" data-w="46%"></div>' +
        '<div class="skeleton skeleton--chart" data-h="56"></div>' +
        '<p class="state-block__text">Running ' + esc(ACTION_LABEL[action.kind] || action.kind) + "…</p></div>";
      return;
    }
    const res = action.result;
    const kind = action.kind;
    let html =
      '<div class="state-block' + (res && !res.ok ? " state-block--error" : "") + ' state-block--left">' +
      '<p class="state-block__title">' + esc(ACTION_LABEL[kind] || kind) + " · " +
      (res ? (res.ok ? "ok" : "HTTP " + res.status) : "failed") + "</p>" +
      '<p class="state-block__text">' + esc(resultHeadline(res)) + "</p>";

    if (res && res.ok) {
      const b = bodyOf(res);
      if (b.backed_up_to) {
        html += '<p class="state-block__text mt-2">Backup written to <span class="mono">' + esc(b.backed_up_to) + "</span></p>";
      }
      if (b.path && kind !== "save" && kind !== "saveReload") {
        html += '<p class="state-block__text mt-2">Checked against <span class="mono">' + esc(b.path) + "</span></p>";
      }
      if (kind === "lint") {
        const ds = b.diff_summary || {};
        html +=
          '<p class="state-block__text mt-2">' +
          esc(
            "Structural changes: +" + (ds.added_count || 0) + " / −" + (ds.removed_count || 0) +
            " / ~" + (ds.modified_count || 0)
          ) + "</p>";
        html += issueList(b.issues);
      }
      if (kind === "diff") {
        const d = b.diff || {};
        html += pathChips(d.added_paths, "Added", "success");
        html += pathChips(d.removed_paths, "Removed", "danger");
        html += pathChips(d.modified_paths, "Modified", "warn");
        if (!d.added_count && !d.removed_count && !d.modified_count) {
          html += '<p class="state-block__text mt-2">No structural differences against the running config.</p>';
        }
      }
      if (kind === "verify" && b.status === "ok") {
        html += '<p class="state-block__text mt-2">Parses and validates against the config schema.</p>';
      }
      html += '<div class="cfg-divider">' + analysisHtml(b.analysis) + "</div>";
    }

    // Local line diff is always available for the editor drafts.
    if (kind === "diff" || kind === "lint" || kind === "verify") {
      const ops = diffLines(editorInitial.split("\n"), editorText.split("\n"));
      const changed = ops.filter(function (o) { return o.t !== "="; }).length;
      html +=
        '<div class="cfg-divider">' +
        '<p class="state-block__text mb-2">Editor vs. served config — ' +
        changed + " " + plural(changed, "changed line", "changed lines") + ".</p>" +
        (changed ? renderLineDiff(ops) : '<p class="state-block__text">Identical.</p>') +
        "</div>";
    }
    html += "</div>";
    box.innerHTML = html;
  }

  // ---------- chrome ----------
  function updateEditorChrome() {
    const dirty = isDirty();
    const n = dirty ? changedLineCount(editorInitial.split("\n"), editorText.split("\n")) : 0;
    const busy = !!(action && action.busy);
    const status = content.querySelector("#fh-cfg-editor-status");
    if (status) {
      if (busy) status.textContent = "Running " + (ACTION_LABEL[action.kind] || action.kind) + "…";
      else if (action && action.error) status.textContent = ACTION_LABEL[action.kind] + " failed — " + action.error;
      else if (dirty) status.textContent = "Unsaved changes — " + n + " " + plural(n, "line", "lines") + " differ from the served config.";
      else status.textContent = "No changes yet.";
    }
    const redactBox = content.querySelector("#fh-cfg-redact");
    if (redactBox) redactBox.innerHTML = REDACT_RE.test(editorText) ? redactionBanner() : "";
    const saveBtn = content.querySelector("#fh-cfg-save");
    if (saveBtn) {
      saveBtn.disabled = busy || !dirty;
      saveBtn.textContent = busy && action.kind === "save" ? "Saving…" : confirmArmed ? "Save anyway" : "Save";
    }
    const srBtn = content.querySelector("#fh-cfg-savereload");
    if (srBtn) {
      srBtn.disabled = busy || !dirty;
      srBtn.textContent =
        busy && action.kind === "saveReload" ? "Saving & reloading…" : confirmArmed ? "Save & reload anyway" : "Save & reload";
    }
    const cancelBtn = content.querySelector("#fh-cfg-cancel");
    if (cancelBtn) {
      cancelBtn.disabled = busy;
      cancelBtn.className = "btn btn--sm" + (cancelArmed && dirty ? " btn--danger" : " btn--ghost");
      cancelBtn.textContent = cancelArmed && dirty ? "Confirm discard" : "Cancel";
    }
    const cancelArm = content.querySelector("#fh-cfg-cancelarm");
    if (cancelArm) cancelArm.innerHTML = cancelArmed && dirty ? cancelArmWarning() : "";
    ["verify", "lintbtn", "diffbtn", "reload"].forEach(function (id) {
      const el = content.querySelector("#fh-cfg-" + id);
      if (el) el.disabled = busy;
    });
    const ta = content.querySelector("#fh-cfg-editor-text");
    if (ta) ta.readOnly = busy;
  }

  function updateViewChrome() {
    const btn = content.querySelector("#fh-cfg-edit");
    if (btn) {
      btn.disabled = rawLoading;
      btn.className = "btn btn--sm" + (editArmed ? " btn--danger" : " btn--ghost");
      btn.textContent = rawLoading ? "Loading…" : editArmed ? "Confirm edit" : "Edit";
    }
    const arm = content.querySelector("#fh-cfg-editarm");
    if (arm) arm.innerHTML = editArmed ? editArmWarning() : "";
  }

  function wirePanel() {
    renderResults();
    wireGraphTips();
    const copy = content.querySelector("#fh-cfg-copy");
    if (copy) {
      copy.addEventListener("click", function () {
        const text = yamlText == null ? "" : yamlText;
        function done(ok) {
          copy.textContent = ok ? "Copied" : "Copy failed";
          setTimeout(function () { copy.textContent = "Copy YAML"; }, 1500);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(
            function () { done(true); },
            function () { done(false); }
          );
        } else {
          done(false);
        }
      });
    }
    const editBtn = content.querySelector("#fh-cfg-edit");
    if (editBtn) editBtn.addEventListener("click", onEditClick);
    const cancelBtn = content.querySelector("#fh-cfg-cancel");
    if (cancelBtn) cancelBtn.addEventListener("click", onCancelClick);
    const ta = content.querySelector("#fh-cfg-editor-text");
    if (ta) {
      ta.addEventListener("input", function () {
        editorText = ta.value;
        if (!REDACT_RE.test(editorText)) confirmArmed = false;
        if (!isDirty()) cancelArmed = false;
        updateEditorChrome();
      });
    }
    const map = {
      "fh-cfg-verify": "verify",
      "fh-cfg-lintbtn": "lint",
      "fh-cfg-diffbtn": "diff",
      "fh-cfg-reload": "reload",
      "fh-cfg-save": "save",
      "fh-cfg-savereload": "saveReload",
    };
    Object.keys(map).forEach(function (id) {
      const el = content.querySelector("#" + id);
      if (el) el.addEventListener("click", function () { runAction(map[id]); });
    });
    updateEditorChrome();
    updateViewChrome();
  }

  // Topbar refresh: refetch the YAML/config model, keep any unsaved draft.
  FH.onRefresh(function () {
    savedNote = null;
    load(true);
  });

  FH.onRender(render);
})();
