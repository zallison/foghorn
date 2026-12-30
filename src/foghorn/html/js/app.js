/* app.js — shared shell and render helpers.
 * Every page: <body data-page="..." data-title="..." data-meta="...">
 * Page scripts call FH.onRender(fn) and re-render on state changes. */
(function () {
  "use strict";
  const FH = (window.FH = window.FH || {});

  // Theme: the UI ships dark-first. ?theme=light|dark deep-links the choice
  // (the README screenshots use it); tokens.css carries the light ramp under
  // [data-theme="light"]. Absent or unknown values keep the dark default.
  const themeParam = /[?&]theme=(light|dark)/i.exec(window.location.search || "");
  if (themeParam) document.documentElement.setAttribute("data-theme", themeParam[1].toLowerCase());

  // Live metadata defaults; the version is refreshed from GET /api/v1/about
  // (see loadAbout below). There is no bundled mock data anywhere.
  FH.meta = {
    hostname: location.hostname || "foghorn",
    version: "",
    serverTime: "",
  };

  // ---------- icons (inline SVG, stroke = currentColor) ----------
  function svg(path, size) {
    size = size || 16;
    return (
      '<svg width="' + size + '" height="' + size + '" viewBox="0 0 24 24" fill="none" ' +
      'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      path +
      "</svg>"
    );
  }
  FH.icons = {
    menu: svg('<path d="M4 7h16M4 12h16M4 17h16"/>'),
    dashboard: svg('<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>'),
    log: svg('<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="1.6" fill="currentColor" stroke="none"/>'),
    config: svg('<path d="M4 8h10M18 8h2M4 16h4M12 16h8"/><circle cx="16" cy="8" r="2.2"/><circle cx="10" cy="16" r="2.2"/>'),
    plugins: svg('<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/>'),
    docker: svg('<path d="M3 13h16c0 4-3 7-8 7s-8-3-8-7z"/><path d="M6 13V9h3v4M10 13V7h3v6M14 13V9h3v4"/><path d="M19 10c1.5.5 2 1.5 2 3"/>'),
    kubernetes: svg('<circle cx="12" cy="12" r="3"/><path d="M12 3v6M12 15v6M3 12h6M15 12h6M5.6 5.6l4.3 4.3M14.1 14.1l4.3 4.3M18.4 5.6l-4.3 4.3M9.9 14.1l-4.3 4.3"/>'),
    hosts: svg('<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M9 12h6M9 16h4"/>'),
    doc: svg('<path d="M12 6c-1.8-1.4-4.2-2-8-2v14c3.8 0 6.2 .6 8 2 1.8-1.4 4.2-2 8-2V4c-3.8 0-6.2 .6-8 2z"/><path d="M12 6v14"/>', 13),
    network: svg('<path d="M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0"/><circle cx="12" cy="19" r="1.4" fill="currentColor" stroke="none"/>'),
    server: svg('<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><circle cx="7.5" cy="7.5" r="1" fill="currentColor" stroke="none"/><circle cx="7.5" cy="16.5" r="1" fill="currentColor" stroke="none"/>'),
    broadcast: svg('<circle cx="12" cy="12" r="2"/><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 16.2a6 6 0 0 0 0-8.4M4.9 4.9a10 10 0 0 0 0 14.2M19.1 19.1a10 10 0 0 0 0-14.2"/>'),
    shield: svg('<path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3z"/><path d="M9.5 12l2 2 3.5-4"/>'),
    gauge: svg('<path d="M4 18a8 8 0 1 1 16 0"/><path d="M12 14l4-4"/><circle cx="12" cy="15" r="1.4" fill="currentColor" stroke="none"/>'),
    cache: svg('<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>'),
    plus: svg('<path d="M12 5v14M5 12h14"/>', 14),
    x: svg('<path d="M6 6l12 12M18 6L6 18"/>', 12),
    search: svg('<circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/>', 14),
    refresh: svg('<path d="M20 11a8 8 0 1 0-2.3 6.3M20 5v6h-6"/>', 14),
    chevronLeft: svg('<path d="M14 6l-6 6 6 6"/>', 14),
    chevronRight: svg('<path d="M10 6l6 6-6 6"/>', 14),
    alert: svg('<path d="M12 4l9 16H3l9-16z"/><path d="M12 10v4M12 17.5v.5"/>'),
    inbox: svg('<path d="M4 13l2-8h12l2 8v6H4v-6z"/><path d="M4 13h5l1 2h4l1-2h5"/>'),
    check: svg('<path d="M5 13l4 4L19 7"/>', 14),
    filter: svg('<path d="M4 5h16l-6 7v6l-4 2v-8L4 5z"/>'),
    rank: svg('<path d="M4 6h13M4 12h8M4 18h4"/>'),
    download: svg('<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 17v3h16v-3"/>'),
    external: svg('<path d="M14 4h6v6M20 4l-8 8M18 13v6H5V6h7"/>', 13),
    key: svg('<circle cx="6" cy="12" r="3.5"/><path d="M9.5 12H21M17.5 12v3.5M20.5 12v3.5"/>'),
  };

  // Plugin kind → icon, shared by the sidebar plugin list and the plugin cards.
  const PLUGIN_KIND_ICONS = {
    cache_memory: "cache",
    cache: "cache",
    docker_hosts: "docker",
    docker: "docker",
    kubernetes_hosts: "kubernetes",
    kubernetes: "kubernetes",
    rate_limit: "gauge",
    access_control: "shield",
    filter: "shield",
    etc_hosts: "hosts",
    proxmox_hosts: "server",
    unifi_hosts: "network",
    mdns: "broadcast",
    file_downloader: "download",
    zone_records: "hosts",
  };
  FH.pluginIcon = function (desc) {
    const key = desc && desc.kind ? String(desc.kind) : "";
    return FH.icons[PLUGIN_KIND_ICONS[key]] || FH.icons.plugins;
  };

  // ---------- formatting ----------
  FH.fmt = function (n, digits) {
    if (n == null) return "–";
    if (typeof n !== "number") return String(n);
    return n.toLocaleString("en-US", {
      minimumFractionDigits: digits || 0,
      maximumFractionDigits: digits == null ? 0 : digits,
    });
  };
  FH.esc = function (s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  };

  // Relative time ("2h ago", "in 3d"); future stamps read "in …". Callers may
  // pair it with an absolute stamp: show one, put the other in a title.
  function relUnit(s) {
    if (s < 5400) return Math.max(1, Math.round(s / 60)) + "m";
    if (s < 172800) return Math.round(s / 3600) + "h";
    return Math.round(s / 86400) + "d";
  }
  FH.relTime = function (ts) {
    const diff = ts - Date.now(); // ms
    if (Math.abs(diff) < 45000) return "just now";
    const s = Math.abs(diff) / 1000; // relUnit works in seconds
    return diff < 0 ? relUnit(s) + " ago" : "in " + relUnit(s);
  };

  // ---------- data-driven styling ----------
  // Markup strings never carry inline style= attributes (DESIGN.md). Static
  // values live in token-backed classes in styles.css; values driven by data
  // ride data attributes and are written to element style here after
  // insertion: data-w (width, with unit), data-h (height, px), data-maxh
  // (max-height, px), data-maxw (max-width, px), data-c (background colour).
  // A MutationObserver on #content re-runs the pass after every render
  // (microtask, before the next paint); FH.tip runs it over tooltip markup.
  FH.applyDynamic = function (root) {
    if (!root || !root.querySelectorAll) return;
    var sel = "[data-w],[data-h],[data-maxh],[data-maxw],[data-c]";
    var nodes = [];
    if (root.matches && root.matches(sel)) nodes.push(root);
    nodes.push.apply(nodes, root.querySelectorAll(sel));
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      var d = el.dataset;
      if (d.w != null) el.style.width = d.w;
      if (d.h != null) el.style.height = d.h + "px";
      if (d.maxh != null) el.style.maxHeight = d.maxh + "px";
      if (d.maxw != null) el.style.maxWidth = d.maxw + "px";
      if (d.c != null) el.style.background = d.c;
    }
  };

  // ---------- chart tooltip ----------
  // One fixed-position tooltip for the interactive charts; charts.js drives it
  // from hover handlers. Colours come from tokens only.
  let tipEl = null;
  // Optional y-floor the tooltip must not rise above. Charts pass the top edge
  // of their plot so the tip never lands on the panel head and its controls.
  let tipFloor = null;
  function tipEnsure() {
    if (!tipEl) {
      tipEl = document.createElement("div");
      tipEl.className = "chart-tip";
      tipEl.hidden = true;
      document.body.appendChild(tipEl);
    }
    return tipEl;
  }
  function tipPlace(x, y) {
    const t = tipEnsure();
    t.hidden = false;
    const w = t.offsetWidth;
    const h = t.offsetHeight;
    let left = x + 14;
    let top = y - h - 10;
    if (left + w > window.innerWidth - 8) left = Math.max(8, x - w - 14);
    if (top < 8) top = y + 16;
    // Never rise into the chart's panel head (which holds its controls): when
    // the above-placement would cross the plot's top edge, drop below instead.
    if (tipFloor != null && top < tipFloor) top = y + 16;
    if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h);
    t.style.left = left + "px";
    t.style.top = top + "px";
  }
  FH.tip = {
    show: function (html, x, y, floorTop) {
      tipFloor = typeof floorTop === "number" ? floorTop : null;
      const el = tipEnsure();
      el.innerHTML = html;
      FH.applyDynamic(el);
      tipPlace(x, y);
    },
    move: function (x, y) {
      if (tipEl && !tipEl.hidden) tipPlace(x, y);
    },
    hide: function () {
      tipFloor = null;
      if (tipEl) tipEl.hidden = true;
    },
  };

  // ---------- small components ----------
  FH.badge = function (text, tone) {
    const cls = tone ? " badge--" + tone : "";
    return '<span class="badge' + cls + '">' + FH.esc(text) + "</span>";
  };

  FH.meter = function (pct, tone) {
    const cls = tone ? " meter--" + tone : "";
    return (
      '<span class="meter' + cls + '" role="img" aria-label="' + Math.round(pct) + '%"><span data-w="' +
      Math.max(0, Math.min(100, pct)).toFixed(1) + '%"></span></span>'
    );
  };

  FH.stateBlock = function (kind, opts) {
    opts = opts || {};
    if (kind === "loading") {
      let rows = "";
      const n = opts.rows || 5;
      for (let i = 0; i < n; i++) {
        rows +=
          '<div class="state-block__skel-row">' +
          '<div class="skeleton skeleton--bar" data-w="' + (30 + ((i * 17) % 40)) + '%"></div>' +
          '<div class="skeleton skeleton--bar push-right" data-w="14%"></div></div>';
      }
      return (
        '<div aria-busy="true" aria-label="Loading">' +
        '<div class="skeleton skeleton--head mb-3"></div>' +
        rows +
        '<p class="state-block__text mt-3">Fetching live data…</p></div>'
      );
    }
    if (kind === "empty") {
      return (
        '<div class="state-block"><span class="state-block__icon">' + FH.icons.inbox + "</span>" +
        '<p class="state-block__title">' + FH.esc(opts.title || "Nothing here yet") + "</p>" +
        '<p class="state-block__text">' + FH.esc(opts.text || "No data matches this view right now.") + "</p>" +
        (opts.action || "") + "</div>"
      );
    }
    if (kind === "error") {
      return (
        '<div class="state-block state-block--error"><span class="state-block__icon">' + FH.icons.alert + "</span>" +
        '<p class="state-block__title">' + FH.esc(opts.title || "Request failed") + "</p>" +
        '<p class="state-block__text">' + FH.esc(opts.text || "The admin API returned an error.") + "</p>" +
        (opts.action || '<button class="btn" type="button" data-retry>Retry</button>') + "</div>"
      );
    }
    return "";
  };

  FH.skeletonChart = function (h) {
    return '<div class="skeleton skeleton--chart" data-h="' + (h || 260) + '" aria-busy="true"></div>';
  };

  /* columns: [{key,label,num,name,mono,badge,tone}] rows: objects */
  FH.table = function (columns, rows, opts) {
    opts = opts || {};
    let head = "<tr>";
    for (const c of columns) {
      head +=
        "<th" + (c.num ? ' class="is-num"' : "") + ">" +
        (c.sortable
          ? '<button type="button" data-sortkey="' + c.key + '">' + FH.esc(c.label) +
            ' <svg class="sort-ind" width="8" height="12" viewBox="0 0 8 12" fill="currentColor" aria-hidden="true"><path d="M4 0l4 5H0zM4 12L0 7h8z"/></svg></button>'
          : FH.esc(c.label)) +
        "</th>";
    }
    head += "</tr>";
    let body = "";
    if (!rows.length) {
      body =
        '<tr><td colspan="' + columns.length + '" class="table-empty">No rows</td></tr>';
    }
    for (const row of rows) {
      body += "<tr>";
      for (const c of columns) {
        let cell = row[c.key];
        let cls = "";
        if (c.num) cls = ' class="is-num"';
        else if (c.name) cls = ' class="is-name" title="' + FH.esc(cell) + '"';
        else if (c.mono) cls = ' class="is-dim mono"';
        if (c.badge) {
          body += "<td" + (cls ? "" : "") + ">" + FH.badge(cell, c.tone ? c.tone(row) : toneFor(cell)) + "</td>";
          continue;
        }
        if (c.bar) {
          const max = opts.barMax || Math.max(...rows.map((r2) => r2[c.bar] || 0), 1);
          const pct = ((row[c.bar] || 0) / max) * 100;
          body +=
            '<td><span class="bar-cell"><span class="num is-num">' +
            FH.fmt(row[c.bar]) + "</span>" + FH.meter(pct) + "</span></td>";
          continue;
        }
        body += "<td" + cls + ">" + (c.render ? c.render(row) : FH.esc(cell)) + "</td>";
      }
      body += "</tr>";
    }
    return (
      '<div class="table-wrap"' + (opts.maxHeight ? ' data-maxh="' + opts.maxHeight + '"' : "") + ">" +
      '<table class="table"><caption class="visually-hidden">' + FH.esc(opts.caption || "Data table") + "</caption>" +
      "<thead>" + head + "</thead><tbody>" + body + "</tbody></table></div>"
    );
  };

  function toneFor(v) {
    const s = String(v).toLowerCase();
    if (["up", "running", "ready", "online", "allow", "passed", "ok", "cached"].includes(s)) return "success";
    if (["down", "exited", "stopped", "offline", "deny", "denied", "limited", "blocked", "bogus"].includes(s)) return "danger";
    if (["paused", "pending", "degraded", "indeterminate"].includes(s)) return "warn";
    return null;
  }
  FH.toneFor = toneFor;

  // ---------- render registry + state ----------
  const renderers = [];
  const refreshHooks = [];
  // Pages register a hook here to invalidate their live caches when the
  // topbar refresh button is clicked (before rerenderAll runs).
  FH.onRefresh = function (fn) {
    refreshHooks.push(fn);
  };
  FH.onRender = function (fn) {
    renderers.push(fn);
    try {
      fn();
    } catch (e) {
      console.error(e);
    }
  };
  function rerenderAll() {
    for (const fn of renderers) {
      try {
        fn();
      } catch (e) {
        console.error(e);
      }
    }
  }

  // ---------- background auto-refresh ----------
  // Live pages register a poller here; one shared 1s tick runs each poller once
  // its interval elapses. A poll fetches the page's live payload in the
  // background and hands it to apply(), which swaps the fresh data into the DOM
  // in place (no loading state, no full re-render). Polling pauses while the tab
  // is hidden and every poller is brought due on return, so a backgrounded tab
  // never burns requests and a reopened tab refreshes at once. A failed poll
  // never tears down a populated page: the last good payload stays on screen,
  // the topbar badge goes stale, and retries back off (2^n, capped at 5 min).
  // The interval is a topbar select persisted per page in localStorage
  // (default 30s; "Off" stops polling).
  const AUTOREFRESH_KEY = "fh.autorefresh.";
  const AUTOREFRESH_DEFAULT = 30;
  const AUTOREFRESH_OPTIONS = [0, 10, 30, 60, 300];
  const MAX_BACKOFF_MS = 300000;

  const pollers = [];
  let autoTick = null;
  // Topbar controls, wired in buildShell: { wrap, select, badge, badgeText, btn }.
  let autoControls = null;

  function autoStored(id) {
    let raw = null;
    try {
      raw = localStorage.getItem(AUTOREFRESH_KEY + id);
    } catch {
      raw = null; // private mode / disabled storage: fall back to the default
    }
    const n = Number(raw);
    return AUTOREFRESH_OPTIONS.indexOf(n) !== -1 ? n : AUTOREFRESH_DEFAULT;
  }

  function autoStore(id, seconds) {
    try {
      localStorage.setItem(AUTOREFRESH_KEY + id, String(seconds));
    } catch {
      /* storage unavailable: the choice lasts for this page view only */
    }
  }

  function autoBackoffMs(p) {
    return Math.min(p.seconds * 1000 * Math.pow(2, p.fails), MAX_BACKOFF_MS);
  }

  function autoRun(p) {
    if (p.busy || !p.seconds) return;
    p.busy = true;
    let result;
    try {
      result = p.fetch();
    } catch (e) {
      result = Promise.reject(e);
    }
    Promise.resolve(result).then(
      function (payload) {
        p.busy = false;
        p.fails = 0;
        p.lastError = null;
        p.lastOk = Date.now();
        p.nextAt = Date.now() + p.seconds * 1000;
        try {
          p.apply(payload);
        } catch (e) {
          console.error(e);
        }
        autoBadge();
      },
      function (e) {
        p.busy = false;
        p.fails += 1;
        p.lastError = e instanceof Error ? e : new Error(String(e));
        p.nextAt = Date.now() + autoBackoffMs(p);
        autoBadge();
      }
    );
  }

  function autoStep() {
    if (document.hidden) return; // hidden tabs poll nothing; visibilitychange resumes
    const now = Date.now();
    for (let i = 0; i < pollers.length; i++) {
      const p = pollers[i];
      if (!p.seconds || p.busy || now < p.nextAt) continue;
      autoRun(p);
    }
    autoBadge(); // keep the age/stale posture current each tick
  }

  // Topbar freshness posture: hidden while data is fresh, amber "retrying" after
  // a failed poll (title carries the error), escalating to amber "stale" once the
  // last good payload ages past two intervals — the data is genuinely old then,
  // which outranks the retry notice. The refresh button's tooltip always carries
  // the last successful update time.
  function autoBadge() {
    if (!autoControls) return;
    const now = Date.now();
    let stale = null;
    let lastOk = 0;
    for (let i = 0; i < pollers.length; i++) {
      const p = pollers[i];
      if (!p.seconds) continue;
      if (p.lastOk && p.lastOk > lastOk) lastOk = p.lastOk;
      // Stale outranks retrying: check age first so a long failure run escalates.
      if (p.lastOk && now - p.lastOk > 2 * p.seconds * 1000) {
        stale = {
          label: "stale",
          title: "Live data is " + Math.round((now - p.lastOk) / 1000) + "s old.",
        };
        break;
      }
      if (p.fails > 0) {
        const msg = p.lastError && p.lastError.message ? p.lastError.message : "refresh failed";
        stale = { label: "retrying", title: "Background refresh failed: " + msg + " — retrying shortly." };
        break;
      }
    }
    const badge = autoControls.badge;
    if (stale) {
      badge.hidden = false;
      const dot = badge.querySelector(".dot");
      if (dot) dot.className = "dot dot--warn";
      if (autoControls.badgeText) autoControls.badgeText.textContent = stale.label;
      badge.title = stale.title;
    } else {
      badge.hidden = true;
      badge.title = "";
    }
    if (autoControls.btn) {
      autoControls.btn.title = lastOk
        ? "Refresh data — last updated " + FH.relTime(lastOk)
        : "Refresh data";
    }
  }

  // Back in view: bring every active poller due so the next tick (≤1s) refreshes.
  function autoVisibility() {
    if (document.hidden) return;
    const now = Date.now();
    for (let i = 0; i < pollers.length; i++) {
      const p = pollers[i];
      if (!p.seconds) continue;
      if (p.nextAt > now) p.nextAt = now;
    }
    autoBadge();
  }
  document.addEventListener("visibilitychange", autoVisibility);

  function autoShowControl() {
    if (!autoControls || !autoControls.wrap) return;
    autoControls.wrap.hidden = false;
    const p = pollers[0]; // one poller per page; reflect its stored interval
    if (p && autoControls.select) autoControls.select.value = String(p.seconds);
  }

  function autoSetSeconds(seconds) {
    if (AUTOREFRESH_OPTIONS.indexOf(seconds) === -1) seconds = AUTOREFRESH_DEFAULT;
    const now = Date.now();
    for (let i = 0; i < pollers.length; i++) {
      const p = pollers[i];
      p.seconds = seconds;
      p.fails = 0;
      p.lastError = null;
      p.nextAt = now + seconds * 1000;
      autoStore(p.id, seconds);
    }
    autoBadge();
  }

  FH.autoRefresh = {
    // register({ id, fetch, apply }): fetch() -> Promise<payload>; apply(payload)
    // swaps the payload into the DOM in place. Id keys the persisted interval.
    register: function (poller) {
      const seconds = autoStored(poller.id);
      const p = {
        id: poller.id,
        fetch: poller.fetch,
        apply: poller.apply,
        seconds: seconds,
        nextAt: Date.now() + seconds * 1000,
        busy: false,
        fails: 0,
        lastOk: 0,
        lastError: null,
      };
      pollers.push(p);
      autoShowControl();
      if (!autoTick) autoTick = setInterval(autoStep, 1000);
      autoBadge();
      return p;
    },
    // The topbar refresh button just ran the page's own reload: keep pollers from
    // double-firing and clear any stale posture.
    noteManual: function () {
      const now = Date.now();
      for (let i = 0; i < pollers.length; i++) {
        const p = pollers[i];
        p.fails = 0;
        p.lastError = null;
        p.lastOk = now;
        p.nextAt = now + p.seconds * 1000;
      }
      autoBadge();
    },
  };

  // In-place data swap for background refresh. The fresh markup is built into
  // a detached template; every [data-body="name"] region in the live DOM is
  // replaced only when its innerHTML actually differs, so unchanged panels are
  // never touched (no flicker, focus and scroll preserved). A region holding
  // the focused element is skipped — the poll defers to the next tick rather
  // than pulling the user out of what they are doing. Returns the swapped
  // names so the caller can rewire/rebind exactly those regions.
  FH.softSwap = function (root, html) {
    const tpl = document.createElement("template");
    tpl.innerHTML = html;
    const changed = [];
    tpl.content.querySelectorAll("[data-body]").forEach(function (el) {
      const name = el.getAttribute("data-body");
      const live = root.querySelector('[data-body="' + name + '"]');
      if (!live || live.innerHTML === el.innerHTML) return;
      const active = document.activeElement;
      if (active && active !== document.body && live.contains(active)) return;
      live.innerHTML = el.innerHTML;
      changed.push(name);
    });
    return changed;
  };

  // ---------- shell ----------
  const NAV = [
    { section: "Overview" },
    { page: "dashboard", href: "index.html", icon: "dashboard", label: "Dashboard" },
    { page: "toplists", href: "top-lists.html", icon: "rank", label: "Top lists" },
    { section: "Operations" },
    { page: "querylog", href: "query-log.html", icon: "log", label: "Query log" },
    { page: "config", href: "config.html", icon: "config", label: "Configuration" },
    { page: "records", href: "records.html", icon: "hosts", label: "Records" },
    { section: "Plugins" },
    { page: "plugins", href: "plugins.html", icon: "plugins", label: "All plugins", countable: true },
    { plugins: true }, // per-plugin entries render here once the registry loads
  ];

  // Pages with live data set their nav badge after loading (e.g. plugin count).
  FH.setNavCount = function (key, n) {
    const el = document.querySelector('[data-navcount="' + key + '"]');
    if (!el) return;
    el.textContent = String(n);
    el.hidden = !(n > 0);
  };

  // ---------- sidebar plugin list ----------
  // GET /api/v1/plugins/ui drives one nav entry per plugin under PLUGINS,
  // showing its title plus the muted "kind · name" identity. Loaded once per
  // page boot (cached like FH.caps); the topbar refresh invalidates and
  // refetches. Pages holding the registry push it through FH.setNavPlugins.
  let navPlugins = [];
  let navPluginsPromise = null;

  function loadNavPlugins() {
    if (!navPluginsPromise) {
      navPluginsPromise =
        FH.api && FH.api.json
          ? FH.api.json("/api/v1/plugins/ui").then(
              function (d) {
                navPlugins = d && Array.isArray(d.items) ? d.items : [];
                return navPlugins;
              },
              function () {
                navPlugins = []; // registry unreachable: sidebar simply lists nothing
                return navPlugins;
              }
            )
          : Promise.resolve((navPlugins = []));
    }
    return navPluginsPromise;
  }

  FH.invalidateNavPlugins = function () {
    navPluginsPromise = null;
  };

  FH.setNavPlugins = function (items) {
    navPlugins = Array.isArray(items) ? items : [];
    renderNavPlugins();
  };

  function renderNavPlugins() {
    const box = document.querySelector("[data-navplugins]");
    if (!box) return;
    const page = (document.body.dataset && document.body.dataset.page) || "";
    const activeP =
      page === "plugin" ? new URLSearchParams(location.search).get("p") || "" : "";
    let html = "";
    for (const it of navPlugins) {
      const name = it && typeof it.name === "string" ? it.name.trim() : "";
      if (!name) continue;
      // The icon carries the plugin type; the meta line is the instance id,
      // which is what tells same-titled plugins apart. Kind text here would
      // just repeat the label above it.
      html +=
        '<a class="nav-item nav-item--plugin" href="plugin.html?p=' + encodeURIComponent(name) + '"' +
        (activeP && activeP === name ? ' aria-current="page"' : "") + ">" +
        FH.pluginIcon(it) +
        '<span class="nav-item__label">' + FH.esc(it.title || name) + "</span>" +
        '<span class="nav-item__meta">' + FH.esc(name) + "</span>" +
        "</a>";
    }
    box.innerHTML = html;
    box.hidden = !html;
  }

  function buildShell() {
    const body = document.body;
    const page = body.dataset.page || "dashboard";
    const title = body.dataset.title || "Foghorn";
    const meta = body.dataset.meta || "";
    const crumbs = body.dataset.crumbs || "";

    const app = document.querySelector(".app") || document.createElement("div");
    app.className = "app";
    document.body.textContent = "";
    document.body.appendChild(app);

    // sidebar
    let nav = '<nav class="nav" aria-label="Primary">';
    for (const item of NAV) {
      if (item.section) {
        nav += '<p class="nav__section" id="nav-' + item.section.replace(/\W/g, "") + '">' + item.section + "</p>";
        continue;
      }
      if (item.plugins) {
        nav += '<div data-navplugins hidden></div>';
        continue;
      }
      const current =
        item.page === page ||
        (item.page === "plugins" && (page === "plugins" || page === "plugin"));
      nav +=
        '<a class="nav-item" href="' + item.href + '"' +
        (current ? ' aria-current="page"' : "") + ">" +
        FH.icons[item.icon] + "<span>" + item.label + "</span>" +
        (item.countable ? '<span class="nav-item__count" data-navcount="' + item.page + '" hidden></span>' : "") +
        "</a>";
    }
    nav += "</nav>";

    const m = FH.meta;
    const sidebar =
      '<aside class="sidebar" id="app-sidebar">' +
      '<a class="brand" href="index.html" aria-label="foghorn home">' +
      '<img class="brand__mark" src="./assets/foghorn-mark.png" alt="" width="34" height="24" aria-hidden="true">' +
      '<span class="brand__name">foghorn</span>' +
      (m.version ? '<span class="brand__version">v' + FH.esc(m.version) + "</span>" : '<span class="brand__version" data-brandversion hidden></span>') +
      "</a>" +
      nav +
      '<div class="sidebar__footer">' +
      '<span class="server-status" id="fh-server-status" role="status"><span class="dot dot--muted" aria-hidden="true"></span><span data-statustext>Checking…</span></span>' +
      "<span>" + FH.esc(m.hostname) + "</span>" +
      "</div></aside>";

    // topbar
    const topbar =
      '<header class="topbar">' +
      '<button class="btn btn--ghost topbar__menu" type="button" id="fh-menu" aria-label="Navigation menu" aria-controls="app-sidebar" aria-expanded="false">' +
      FH.icons.menu +
      "</button>" +
      '<h1 class="topbar__title">' + FH.esc(title) + "</h1>" +
      (crumbs ? '<nav class="crumbs" aria-label="Breadcrumb">' + crumbs + "</nav>" : "") +
      (meta ? '<span class="topbar__meta num">' + FH.esc(meta) + "</span>" : "") +
      '<div class="topbar__actions">' +
      '<span class="fh-stale" id="fh-stale" role="status" hidden>' +
      '<span class="dot dot--warn" aria-hidden="true"></span>' +
      '<span data-staletext>stale</span></span>' +
      '<span class="fh-autorefresh" id="fh-autorefresh-wrap" hidden>' +
      '<select class="select fh-autorefresh__select" id="fh-autorefresh" aria-label="Auto-refresh interval" title="Refresh live data in the background">' +
      AUTOREFRESH_OPTIONS.map(function (s) {
        return '<option value="' + s + '">' + (s === 0 ? "Off" : s < 60 ? s + "s" : s / 60 + "m") + "</option>";
      }).join("") +
      "</select></span>" +
      '<button class="btn btn--ghost" type="button" id="fh-token" aria-label="API credentials" title="Set or clear the Foghorn API token, or Basic credentials as user:pass">' + FH.icons.key + "</button>" +
      '<button class="btn btn--ghost" type="button" id="fh-refresh" aria-label="Refresh data" title="Refresh data">' + FH.icons.refresh + "</button>" +
      "</div></header>";

    app.innerHTML = sidebar + '<div class="main">' + topbar + '<main class="content" id="content"></main>' +
      '<footer class="site-footer">foghorn admin</footer></div>';

    // Scrim between page and the open drawer (≤899px). The hidden attribute
    // keeps it out of the layout until the drawer opens.
    const scrim = document.createElement("div");
    scrim.className = "scrim";
    scrim.id = "fh-scrim";
    scrim.hidden = true;
    document.body.appendChild(scrim);

    // Data-driven styling pass: pages assign innerHTML inside their render(),
    // so re-apply data-* styles after every content mutation. The observer
    // fires as a microtask — before the next paint — so nothing flashes.
    const content = document.getElementById("content");
    if (window.MutationObserver && content) {
      new MutationObserver(function () {
        FH.applyDynamic(content);
      }).observe(content, { childList: true, subtree: true });
    }

    // ---------- off-canvas nav drawer (≤899px) ----------
    // The sidebar is a fixed sheet below 899px (styles.css); the topbar
    // hamburger toggles it. It closes on pick, Escape or scrim tap; focus
    // travels into the sheet on open and back to the trigger on close;
    // crossing the breakpoint always closes it so state cannot leak.
    const drawer = document.querySelector(".sidebar");
    const menuBtn = document.getElementById("fh-menu");
    const scrimEl = document.getElementById("fh-scrim");

    function setDrawer(open) {
      drawer.classList.toggle("sidebar--open", open);
      scrimEl.hidden = !open;
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
      document.body.classList.toggle("drawer-open", open);
      if (open) {
        const first = drawer.querySelector(".nav-item") || drawer.querySelector(".brand");
        if (first) first.focus();
      } else if (drawer.contains(document.activeElement)) {
        menuBtn.focus();
      }
    }

    menuBtn.addEventListener("click", function () {
      setDrawer(!drawer.classList.contains("sidebar--open"));
    });
    scrimEl.addEventListener("click", function () {
      setDrawer(false);
    });
    drawer.addEventListener("click", function (ev) {
      if (ev.target.closest("a")) setDrawer(false);
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && drawer.classList.contains("sidebar--open")) {
        setDrawer(false);
      }
    });
    const narrowMq = window.matchMedia("(max-width: 899px)");
    const onNarrowChange = function () {
      if (!narrowMq.matches) setDrawer(false);
    };
    if (narrowMq.addEventListener) narrowMq.addEventListener("change", onNarrowChange);
    else narrowMq.addListener(onNarrowChange);

    // Auto-refresh controls: the interval select is revealed when a page
    // registers a poller (FH.autoRefresh.register); the badge tracks freshness.
    autoControls = {
      wrap: document.getElementById("fh-autorefresh-wrap"),
      select: document.getElementById("fh-autorefresh"),
      badge: document.getElementById("fh-stale"),
      badgeText: document.querySelector("#fh-stale [data-staletext]"),
      btn: document.getElementById("fh-refresh"),
    };
    if (autoControls.select) {
      autoControls.select.addEventListener("change", function () {
        autoSetSeconds(Number(autoControls.select.value));
      });
    }

    document.getElementById("fh-refresh").addEventListener("click", function () {
      FH.invalidateCaps();
      FH.invalidateNavPlugins();
      loadNavPlugins().then(renderNavPlugins);
      loadAbout();
      loadHealth();
      FH.autoRefresh.noteManual();
      for (const fn of refreshHooks) {
        try {
          fn();
        } catch (e) {
          console.error(e);
        }
      }
      rerenderAll();
    });

    const tokBtn = document.getElementById("fh-token");
    if (tokBtn) {
      tokBtn.addEventListener("click", function () {
        if (!FH.api) return;
        FH.api.token.prompt("set credentials").then(function () {
          rerenderAll();
        });
      });
    }

    loadAbout();
    loadHealth();
    loadNavPlugins().then(renderNavPlugins);

    return content;
  }

  // ---------- popover (for + Add filter) ----------
  FH.popover = function (wrap, items, onPick) {
    const btn = wrap.querySelector("[data-popover-trigger]");
    let pop = wrap.querySelector(".popover");
    if (!pop) {
      pop = document.createElement("div");
      pop.className = "popover";
      pop.hidden = true;
      pop.setAttribute("role", "menu");
      wrap.appendChild(pop);
    }
    function close() {
      pop.hidden = true;
      btn.setAttribute("aria-expanded", "false");
      document.removeEventListener("click", onDoc, true);
      document.removeEventListener("keydown", onKey, true);
    }
    function open() {
      pop.innerHTML =
        '<p class="popover__title">Add filter</p>' +
        items
          .map((it, i) => {
            return (
              '<button class="popover__item" type="button" role="menuitem" data-i="' + i + '"' +
              (it.disabled ? " disabled" : "") + ">" +
              (it.icon || "") + "<span>" + FH.esc(it.label) + "</span>" +
              (it.disabled ? '<span class="push-right dim">active</span>' : "") +
              "</button>"
            );
          })
          .join("");
      pop.hidden = false;
      btn.setAttribute("aria-expanded", "true");
      pop.querySelectorAll(".popover__item").forEach((b) => {
        b.addEventListener("click", function () {
          const it = items[Number(b.dataset.i)];
          if (it && !it.disabled) {
            close();
            onPick(it);
          }
        });
      });
      setTimeout(function () {
        document.addEventListener("click", onDoc, true);
        document.addEventListener("keydown", onKey, true);
      }, 0);
    }
    function onDoc(e) {
      if (!wrap.contains(e.target)) close();
    }
    function onKey(e) {
      if (e.key === "Escape") close();
    }
    btn.addEventListener("click", function (e) {
      e.stopPropagation();
      if (pop.hidden) open();
      else close();
    });
    return { close: close };
  };

  // Fetch live server metadata (version) from the unauthenticated about
  // endpoint. Degrades silently when unreachable — the sidebar simply shows
  // no version chip.
  function loadAbout() {
    if (!FH.api || !FH.api.json) return;
    FH.api
      .json("/api/v1/about")
      .then(function (d) {
        const v = d && d.version ? String(d.version) : "";
        if (!v) return;
        FH.meta.version = v;
        FH.meta.serverTime = String((d && d.server_time) || FH.meta.serverTime);
        const el =
          document.querySelector("[data-brandversion]") ||
          document.querySelector(".brand__version");
        if (el) {
          el.textContent = "v" + v;
          el.removeAttribute("hidden");
        }
      })
      .catch(function () {
        /* about unreachable: no version chip */
      });
  }

  // ---------- live server health (sidebar status dot) ----------
  // Best-effort, same posture as the upstream health dots in config.js: a
  // failure updates the dot but never blocks the page. Polled on boot and on
  // topbar refresh; /health is public, so no credential prompt is allowed.
  let healthInFlight = null;
  function setServerStatus(tone, text) {
    const el = document.getElementById("fh-server-status");
    if (!el) return;
    const dot = el.querySelector(".dot");
    const label = el.querySelector("[data-statustext]");
    if (dot) dot.className = "dot" + (tone === "ok" ? "" : " dot--" + tone);
    if (label) label.textContent = text;
  }
  function loadHealth() {
    if (!FH.api || !FH.api.fetch || healthInFlight) return healthInFlight;
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, 5000);
    healthInFlight = FH.api
      .fetch("/health", { cache: "no-store", signal: ctrl.signal }, false)
      .then(function (resp) {
        return resp.json().then(
          function (body) {
            const st = body && typeof body.status === "string" ? body.status : "";
            if (!resp.ok) setServerStatus("danger", "Down");
            else if (st === "ok") setServerStatus("ok", "Running");
            else if (st) setServerStatus("warn", st);
            else setServerStatus("warn", "Degraded");
          },
          function () {
            // Responded but not JSON: fall back to the status code alone.
            setServerStatus(resp.ok ? "warn" : "danger", resp.ok ? "Degraded" : "Down");
          }
        );
      })
      .catch(function () {
        setServerStatus("danger", "Down");
      })
      .then(function () {
        clearTimeout(timer);
        healthInFlight = null;
      });
    return healthInFlight;
  }

  // ---------- boot ----------
  let booted = null;
  FH.boot = function () {
    if (booted && document.contains(booted)) return booted;
    booted = buildShell();
    return booted;
  };

  // auto-boot on DOM ready unless the page defines FH.page first
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      if (!FH.page) {
        FH.boot();
      }
    });
  }
})();
