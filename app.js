// IT News Digest: show the day's stories, most widely reported first.
// All feed text is rendered with textContent; links are limited to http(s).
(() => {
  "use strict";

  const LS_VIEW = "ind.view";
  const LS_LAYOUT = "ind.layout"; // "cards" or "list" (compact, one row per story)
  const LS_SCENE = "ind.scene"; // true = header animation on (sun by day, moon by night, local clock); off until then
  const LS_THEME = "ind.theme"; // "dark", "medium", "light", "chrome" or "newspaper"; unset = chrome (the first-visit default)
  const THEMES = ["dark", "medium", "light", "chrome", "newspaper"]; // the colour-mode match steps through these in order
  const LS_CLIPPY = "ind.clippy"; // true = paperclip on: only Microsoft/Windows stories, CVEs and sources are shown
  const LS_APPLE = "ind.apple"; // true = apple on: only Apple / Mac stories, CVEs and sources are shown
  const LS_TUX = "ind.tux"; // true = Tux on: only open-source stories, CVEs and sources are shown
  const LS_OFF = "ind.sourcesOff"; // sources switched off on the Sources tab (hidden here, still fetched)
  const VIEWS = ["news", "cves", "kev", "sources", "history"];
  const HIGH_CVSS = 7.0; // badge stories that mention a CVE scored High (7.0+) or Critical (9.0+)
  const SOURCE_CAP = 8; // single-source stories shown per source before the rest fold away
  const SECTION_CAP = 7; // stories shown per News section before the rest fold into "N more stories"
  // History tab: "week" and "all" combine several day files; any other value is one date
  const WEEK = "week";
  const ALL = "all";
  const WEEK_DAYS = 7;
  const HIST_CAP_RANGE = 15; // per-day rows shown when several days are listed; the rest fold away
  const HIST_CAP_DAY = 60; // rows shown for a single day, or for any day while searching

  const state = {
    days: [],
    day: null, // the latest day: the News, CVEs and Sources tabs always show it
    clippy: false, // paperclip toggle (ind.clippy): hide everything that isn't about Microsoft or Windows
    apple: false, // apple toggle (ind.apple): hide everything that isn't about Apple, Mac, iPhone or iPad
    tux: false, // Tux toggle (ind.tux): hide everything that isn't about open-source software
    dayData: null,
    hist: { range: WEEK, query: "", topic: "", kind: "news" }, // History tab picks
    kev: { data: null, dates: [], loading: false, range: "30", query: "", vendor: "", ransomware: false, showAll: false }, // KEV tab
    view: "news",
    topic: "",
    source: "",
    query: "",
    cveQuery: "",
    srcQuery: "", // Sources tab search: filters the sources and suggested-sources tables
    layout: "list",
    catalog: [], // every configured source, from sources.json
    suggest: null, // data/source_candidates.json, loaded the first time the Sources tab opens
    off: new Set(),
  };

  const $ = (sel) => document.querySelector(sel);
  const el = (tag, props = {}, ...kids) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    }
    for (const kid of kids) if (kid != null) node.append(kid);
    return node;
  };
  const safeUrl = (u) => (/^https?:\/\//i.test(u || "") ? u : "#");
  const link = (url, text) => el("a", { href: safeUrl(url), target: "_blank", rel: "noopener noreferrer", text });

  const store = {
    get(key, fallback) {
      try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch { return fallback; }
    },
    set(key, value) {
      try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* ignore */ }
    },
  };

  // ---------- data ----------
  async function loadIndex() {
    const res = await fetch(`data/index.json?t=${Date.now()}`, { cache: "no-store" });
    state.days = res.ok ? (await res.json()).days || [] : [];
  }
  async function loadCatalog() {
    const res = await fetch(`sources.json?t=${Date.now()}`, { cache: "no-store" });
    state.catalog = res.ok ? await res.json() : [];
    ossCache = null;
    msCache = null;
    appleCache = null;
    advCache = null;
    weightCache = null;
    firehoseCache = null;
  }
  async function loadSuggestions() {
    try {
      const res = await fetch(`data/source_candidates.json?t=${Date.now()}`, { cache: "no-store" });
      state.suggest = res.ok ? await res.json() : { candidates: [] };
    } catch { state.suggest = { candidates: [] }; }
    renderSuggestions();
  }
  async function fetchDay(day) {
    const res = await fetch(`data/days/${day}.json`, { cache: "no-store" });
    return res.ok ? await res.json() : { date: day, items: [], sources: [] };
  }
  // The News, CVEs and Sources tabs read the front page (data/latest.json: the last 24 hours across
  // midnight, with scores); the day file is the fallback if it's missing or from another day
  async function loadDay(day) {
    let front = null;
    try {
      const res = await fetch("data/latest.json", { cache: "no-store" });
      if (res.ok) front = await res.json();
    } catch { /* fall back to the day file */ }
    state.dayData = front && front.date === day ? front : await fetchDay(day);
    state.day = day;
  }

  // Past day files for the History tab, fetched once per page load. The latest day reuses the
  // News tab's copy. A failed fetch is dropped from the cache so the next visit retries it.
  const dayCache = new Map();
  function historyDay(date) {
    if (date === state.day && state.dayData && !state.dayData.front_page) return Promise.resolve(state.dayData);
    if (!dayCache.has(date)) {
      dayCache.set(date, fetchDay(date).catch((e) => { dayCache.delete(date); throw e; }));
    }
    return dayCache.get(date);
  }
  const histDates = (range) => (range === WEEK ? state.days.slice(0, WEEK_DAYS)
    : range === ALL ? state.days
    : state.days.filter((d) => d.date === range)).map((d) => d.date);

  const sourcesOf = (it) => [it.source, ...(it.also_covered_by || []).map((c) => c.source)];
  const coverage = (it) => 1 + (it.also_covered_by || []).length;

  // Most-reported first; ties go to the most recent
  // Weighted outlets, the same rule the fetcher uses for the front page: one vote per outlet,
  // sister publications ("publisher") once, link aggregators ("aggregator") half. Front-page stories
  // carry it (and a recency score); day files in History are weighted here from the catalog.
  let weightCache = null;
  function weightedOutlets(it) {
    if (it.outlets != null) return it.outlets;
    if (!weightCache) {
      weightCache = new Map(state.catalog.map((s) => [s.name, { group: s.publisher || s.name, w: s.aggregator ? 0.5 : 1 }]));
    }
    const groups = new Map();
    for (const name of sourcesOf(it)) {
      const { group, w } = weightCache.get(name) || { group: name, w: 1 };
      groups.set(group, Math.max(groups.get(group) || 0, w));
    }
    return [...groups.values()].reduce((a, b) => a + b, 0);
  }
  // Front page: by recency score. History (a finished day, where recency within it means little):
  // by weighted outlets, then newest
  const rank = (a, b) => (b.score ?? weightedOutlets(b)) - (a.score ?? weightedOutlets(a)) || (b.published || "").localeCompare(a.published || "");
  const isTop = (it) => weightedOutlets(it) >= 2;
  // High-volume update streams ("firehose": true: release notes, advisory feeds) that rarely overlap
  // with other coverage; on the unfiltered front page their single-outlet posts get their own block
  let firehoseCache = null;
  const isFirehose = (it) => {
    if (!firehoseCache) firehoseCache = new Set(state.catalog.filter((s) => s.firehose).map((s) => s.name));
    return firehoseCache.has(it.source);
  };

  const isCve = (it) => it.kind === "cve";
  // Tux mode keeps a story or CVE when a source that covered it is an open-source project or community
  // ("oss": true in sources.json), or when its title or summary names open-source software
  const OSS_RE = /\b(linux|gnu|foss|open[- ]source[ds]?|libreoffice|libre ?ssl|ubuntu|debian|fedora|centos|almalinux|rocky linux|red hat|rhel|opensuse|freebsd|openbsd|netbsd|kubernetes|k8s|kubevirt|openshift|proxmox|xcp-ng|xen|kvm|qemu|openstack|incus|lxc|lxd|podman|containerd|docker|moby|istio|envoy proxy|cncf|postgres(ql)?|mysql|mariadb|sqlite|valkey|python|pypi|rust(lang)?|golang|node\.?js|npm|php|perl|ruby on rails|apache|nginx|haproxy|traefik|openssl|openssh|wireguard|firefox|thunderbird|mozilla|chromium|gnome|kde|wayland|systemd|godot|blender|ansible|opentofu|jenkins|git|wordpress|drupal|joomla|zephyr|risc-v|raspberry pi|aosp|mastodon|fediverse|openjdk|grafana|prometheus|elasticsearch|opensearch|vlc|ffmpeg|curl|samba|bind 9|postfix|exim|roundcube)\b/i;
  const ossSources = () => new Set(state.catalog.filter((s) => s.oss).map((s) => s.name));
  let ossCache = null;
  const isOss = (it) => {
    if (!ossCache) ossCache = ossSources();
    return sourcesOf(it).some((s) => ossCache.has(s)) || OSS_RE.test(`${it.title || ""} ${it.summary || ""}`);
  };
  // Clippy mode keeps a story or CVE when a source that covered it is Microsoft's own or Microsoft-focused
  // ("ms": true in sources.json), or when its headline names Microsoft or a Microsoft product. Only the
  // headline is checked: summaries mention Windows or Azure in passing too often (supported platforms, etc.)
  const MS_RE = /\b(microsoft|msft|windows|win32|winget|azure|entra|intune|autopilot|office 365|microsoft 365|m365|exchange (server|online)|sharepoint|onedrive|power bi|power platform|power apps|power automate|dynamics 365|copilot|xbox|bing|hyper-v|active directory|group policy|powershell|asp\.net|visual studio|vs ?code|sql server|msrc|patch tuesday|defender|sysinternals|wsl|directx|nadella|redmond)\b|(?<![\w.])\.net\b/i;
  let msCache = null;
  const isMs = (it) => {
    if (!msCache) msCache = new Set(state.catalog.filter((s) => s.ms).map((s) => s.name));
    return sourcesOf(it).some((s) => msCache.has(s)) || MS_RE.test(it.title || "");
  };
  // Apple mode works the same way: "apple": true sources (Apple-only ones; 9to5Mac is left unflagged because it
  // also covers general tech news) or a headline naming Apple or its products. iOS is matched case-sensitively
  // so Cisco IOS / IOS XE advisories don't count; "Mac" alone isn't matched because of MAC addresses.
  const APPLE_RE = /\b(apple|macos|mac ?os|macbook( air| pro)?|imac|mac (mini|studio|pro)|macs|iphones?|ipads?|ipados|watchos|visionos|tvos|vision pro|airpods|airtag|apple watch|safari|xcode|swiftui|swift (\d|language|programming)|app store|icloud|facetime|imessage|siri|tim cook|cupertino|homepod|webkit|jamf|mosyle|kandji|filevault|gatekeeper|xprotect)\b/i;
  const IOS_RE = /\biOS\b/;
  let appleCache = null;
  const isApple = (it) => {
    if (!appleCache) appleCache = new Set(state.catalog.filter((s) => s.apple).map((s) => s.name));
    const t = it.title || "";
    return sourcesOf(it).some((s) => appleCache.has(s)) || APPLE_RE.test(t) || IOS_RE.test(t);
  };
  // "Vendor advisories" entry under All topics: stories and CVEs from any source in that category of
  // sources.json (vendor PSIRTs and bulletins, plus national CERTs), i.e. one place to see what to patch
  const ADVISORIES = "Vendor advisories";
  let advCache = null;
  const isAdvisory = (it) => {
    if (!advCache) advCache = new Set(state.catalog.filter((s) => s.category === ADVISORIES).map((s) => s.name));
    return sourcesOf(it).some((s) => advCache.has(s));
  };
  const advisoryInfo = () => {
    const n = state.catalog.filter((s) => s.category === ADVISORIES).length;
    return ["Vendor security advisories", `Security advisories and bulletins straight from ${n} vendors and CERTs: Cisco, Fortinet, Palo Alto Networks, SonicWall, Ivanti, Zoom, Veeam, Red Hat, Ubuntu, Debian, Apple, Chrome, Adobe ColdFusion and more. Check here for what needs patching.`];
  };
  // A story stays visible while at least one source that covered it is switched on (and, in Tux mode, it's
  // open source; in Clippy mode, it's about Microsoft; in Apple mode, it's about Apple)
  const isOn = (it) => sourcesOf(it).some((s) => !state.off.has(s)) && (!state.tux || isOss(it)) && (!state.clippy || isMs(it))
    && (!state.apple || isApple(it));
  const newsItems = () => (state.dayData?.items || []).filter((it) => !isCve(it) && isOn(it));
  const cveItems = () => (state.dayData?.items || []).filter((it) => isCve(it) && isOn(it));

  // The News tab's topic, source and search filters, shared by stories and CVE records
  function matchesFilters(it) {
    const q = state.query.toLowerCase();
    if (state.topic === ADVISORIES) { if (!isAdvisory(it)) return false; }
    else if (state.topic && !(it.topics || []).includes(state.topic)) return false;
    if (state.source && !sourcesOf(it).includes(state.source)) return false;
    if (q && !`${it.title} ${it.summary} ${it.cve || ""}`.toLowerCase().includes(q)) return false;
    return true;
  }

  function visibleItems() {
    return newsItems().filter(matchesFilters).sort(rank);
  }

  // CVE records matching a News-tab search (only while searching), highest score first
  const byScore = (a, b) => b.cvss.score - a.cvss.score || (b.published || "").localeCompare(a.published || "");
  function searchedCves() {
    return state.query ? cveItems().filter(matchesFilters).sort(byScore) : [];
  }

  function visibleCves() {
    const q = state.cveQuery.toLowerCase();
    return cveItems().filter((it) => !q || `${it.title} ${it.summary}`.toLowerCase().includes(q)).sort(byScore);
  }

  // ---------- rendering ----------
  const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "");

  function render() {
    for (const tab of document.querySelectorAll(".tabs button")) {
      const on = tab.dataset.view === state.view;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1; // roving tab stop: Tab lands on the open tab, arrow keys move between tabs
    }
    for (const v of VIEWS) $(`#view-${v}`).hidden = state.view !== v;
    for (const b of document.querySelectorAll("[data-layout]")) b.setAttribute("aria-pressed", String(b.dataset.layout === state.layout));
    $("#cve-tab-count").textContent = cveItems().length ? String(cveItems().length) : "";
    const generated = state.dayData?.generated;
    $("#updated").textContent = generated ? `Updated ${fmtTime(generated)}` : "";
    $("#updated").title = generated ? `Last fetch for this day: ${new Date(generated).toLocaleString()}` : "";
    if (state.view === "news") renderNews();
    else if (state.view === "cves") renderCves();
    else if (state.view === "kev") renderKev();
    else if (state.view === "sources") renderSources();
    else renderHistory();
  }

  // Full name and a one-line description for each topic pill, shown above the stories when it's picked.
  // Must match the TOPICS keys in scripts/fetch_news.py; an unknown topic falls back to its pill text.
  const TOPIC_INFO = {
    "Accessibility": ["Accessibility", "Digital accessibility: WCAG, ADA Title II and Section 508, VPATs, screen readers and assistive technology, captions, and accessibility features in products."],
    "Agile & delivery": ["Agile and delivery", "Agile, Scrum, Kanban and Lean, product and project management, team practices and flow of work."],
    "AI": ["Artificial intelligence", "AI, machine learning, large language models and AI assistants."],
    "Backup & recovery": ["Backup and recovery", "Backups, disaster recovery, restores and business continuity."],
    "Cloud & infrastructure": ["Cloud and infrastructure", "Public cloud, virtualization, Kubernetes and data centers."],
    "Cloud status": ["Cloud service status and outages", "Incidents posted on cloud and SaaS status pages (Microsoft 365, Azure, AWS, Google, Cloudflare, Zoom, Canvas and others) and news about service outages. Planned maintenance notices are left out."],
    "Databases": ["Databases", "SQL Server, Oracle, PostgreSQL, MySQL and other database platforms."],
    "DevOps & SRE": ["DevOps and site reliability", "CI/CD, infrastructure as code, containers and Kubernetes, observability, platform engineering and incident practice."],
    "Development": ["Software development", "Programming languages, developer tools, source control and CI/CD."],
    "Embedded & IoT": ["Embedded systems and IoT", "Microcontrollers, firmware, RTOS, single-board computers and connected devices."],
    "Endpoint management": ["Endpoint management", "Intune, Configuration Manager, Autopilot, Jamf, device management and patching."],
    "Forensics & IR": ["Digital forensics and incident response", "Investigations, evidence collection, memory and disk analysis, IR write-ups."],
    "Game development": ["Game development", "Game engines, graphics APIs and GPU tech, game platforms and consoles, and the games industry: studios, publishers and releases."],
    "General IT": ["General IT", "Stories that don't match any of the other topics."],
    "Hardware": ["Hardware", "CPUs, GPUs, storage, servers, firmware and data center hardware."],
    "Higher education": ["Higher education", "Universities, campus IT, education technology and student data."],
    "ICS / OT": ["Industrial control systems and operational technology", "SCADA, PLCs, industrial networks, critical infrastructure and OT security."],
    "Identity & access": ["Identity and access", "Authentication, MFA, passkeys, SSO, SAML/OAuth and credentials."],
    "ITSM": ["IT service management", "ITIL, service desks, incident, problem and change management, CMDB and IT asset management, and ITSM tools such as ServiceNow and Jira Service Management."],
    "Linux & open source": ["Linux and open source", "Linux distributions, the kernel, open-source projects and tools."],
    "Microsoft & Windows": ["Microsoft and Windows", "Windows, Microsoft 365, Azure, Entra, Exchange, SQL Server and Defender."],
    "Networking": ["Networking", "Routers, firewalls, VPN, Wi-Fi, DNS and network vendors."],
    "Pen testing & red team": ["Penetration testing and red teaming", "Offensive security, exploits, C2 frameworks and bug bounties."],
    "Policy & regulation": ["Policy and regulation", "Laws, regulators, government action, lawsuits and fines."],
    "Ransomware & breaches": ["Ransomware and data breaches", "Ransomware attacks, breaches, leaks and extortion."],
    "Reverse engineering": ["Reverse engineering", "Decompiling, disassembly, fuzzing and malware analysis."],
    "Supply chain security": ["Software supply chain security", "Malicious packages, dependencies, SBOMs and open-source ecosystem security."],
    "System administration": ["System administration", "Running Windows, Microsoft 365 and Linux systems: AD, Group Policy, PowerShell, patching, releases and end-of-support dates."],
    "TLS & PKI": ["TLS, PKI and cryptography", "TLS and certificates, certificate authorities and root programs, ACME and Let's Encrypt, revocation, post-quantum cryptography and crypto libraries such as OpenSSL."],
    "Threats & malware": ["Threats and malware", "Malware, phishing, botnets, threat actors and campaigns."],
    "Vulnerabilities & patches": ["Vulnerabilities and patches", "CVEs, zero-days, exploits, security updates and advisories."],
  };

  // Says what the story list is showing: the picked topic in full, plus any source or search filter
  function renderFilterHead(count, cveCount = 0) {
    const head = $("#filter-head");
    const filtered = state.topic || state.source || state.query || state.tux || state.clippy || state.apple;
    if (!filtered) { head.hidden = true; head.dataset.mode = ""; return; }
    const [name, desc] = state.topic === ADVISORIES ? advisoryInfo()
      : state.topic ? (TOPIC_INFO[state.topic] || [state.topic, ""]) : ["All topics", ""];
    const extra = [
      state.tux ? "about open-source software (Tux is on)" : "",
      state.clippy ? "about Microsoft and Windows (Clippy is on)" : "",
      state.apple ? "about Apple and the Mac (Apple is on)" : "",
      state.source ? `from ${state.source}` : "",
      state.query ? `matching "${state.query}"` : "",
    ].filter(Boolean).join(", ");
    const cveNote = cveCount ? ` and ${cveCount} ${cveCount === 1 ? "CVE" : "CVEs"}` : "";
    const note = `${count} ${count === 1 ? "story" : "stories"}${cveNote}${extra ? ` ${extra}` : ""}`;
    const onlyTux = state.tux && !state.topic && !state.source && !state.query;
    const onlyClippy = state.clippy && !state.topic && !state.source && !state.query;
    const onlyApple = state.apple && !state.topic && !state.source && !state.query;
    const clear = () => {
      if (onlyTux) { setTux(false); return; }
      if (onlyClippy) { setClippy(false); return; }
      if (onlyApple) { setApple(false); return; }
      Object.assign(state, { topic: "", source: "", query: "" });
      $("#search").value = "";
      syncSearchClear();
      $("#source-filter").value = "";
      syncUrl(true);
      render();
    };
    // Clippy / Tux / Apple on: a big copy of its header icon (same on-state look and animation) beside the text,
    // and with no other filter the mode name becomes the large line and "All topics" the smaller one under it
    const mode = state.clippy ? "clippy" : state.tux ? "tux" : state.apple ? "apple" : "";
    const mascot = mode ? $(`#${mode}-toggle svg`)?.cloneNode(true) : null;
    head.classList.toggle("mode-only", onlyTux || onlyClippy || onlyApple);
    // the icon pops in only when a mode is switched on (or changed), not on every re-render while it stays on
    const popIn = mode && head.dataset.mode !== mode;
    head.dataset.mode = mode;
    head.replaceChildren(
      ...(mascot ? [el("span", { class: `filter-mascot ${mode}-toggle${popIn ? " pop" : ""}`, "aria-pressed": "true", "aria-hidden": "true" }, mascot)] : []),
      el("div", { class: "filter-head-text" },
        el("span", { class: "filter-kicker", text: state.topic ? `Topic: ${state.topic}` : onlyTux ? "Open source only" : onlyClippy ? "Microsoft only" : onlyApple ? "Apple only" : "Filtered" }),
        el("h2", { text: name }),
        ...(desc ? [el("p", { class: "muted filter-desc", text: desc })] : []),
        el("p", { class: "muted filter-note", text: note })),
      el("button", { class: "filter-clear", type: "button", onclick: clear, text: onlyTux || onlyClippy || onlyApple ? "Show everything" : state.topic && !state.source && !state.query ? "Show all topics" : "Clear filters" }));
    head.hidden = false;
  }

  // Topic name in front, story count quieter beside it
  const navLabel = (label, n) => [el("span", { class: "nav-label", text: label }), el("span", { class: "nav-n", text: String(n) })];

  function setTopic(topic) {
    state.topic = topic;
    syncUrl(true);
    toggleTopicPanel(false);
    render();
    // Start the new list from its top when the user had scrolled down into the old one
    const top = $(".news-main").getBoundingClientRect().top;
    if (top < 0) window.scrollTo({ top: window.scrollY + top - topbarHeight() });
  }

  // One A-Z list of every known topic (TOPIC_INFO) plus any other topic found in the data,
  // so a topic newly added to fetch_news.py shows up even before it gets a TOPIC_INFO entry
  function renderTopicNav(items) {
    const counts = {};
    for (const it of items) for (const t of it.topics) counts[t] = (counts[t] || 0) + 1;
    const topics = [...new Set([...Object.keys(TOPIC_INFO), ...Object.keys(counts)])]
      .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
    const item = (label, topic, n) => el("li", {},
      el("button", {
        type: "button",
        class: `nav-item${n ? "" : " empty"}`,
        "aria-current": state.topic === topic ? "true" : "false",
        title: topic === ADVISORIES ? advisoryInfo()[1] : topic ? (TOPIC_INFO[topic] || [topic, ""])[1] || topic : "Show every topic",
        onclick: () => setTopic(topic),
      }, ...navLabel(label, n)));
    const advCount = items.filter(isAdvisory).length;
    $("#topic-nav").replaceChildren(
      el("div", { class: "nav-sheet-head" },
        el("span", { text: "Topics" }),
        el("button", { type: "button", class: "nav-close", text: "Close", onclick: () => toggleTopicPanel(false) })),
      el("ul", { class: "nav-list nav-all" }, item("All topics", "", items.length), item(ADVISORIES, ADVISORIES, advCount)),
      el("ul", { class: "nav-list nav-topics" }, ...topics.map((t) => item(t, t, counts[t] || 0))));
    $("#topics-toggle").textContent = state.topic ? `Topic: ${state.topic}` : "Topics";
  }

  // Follow-up pieces (follow_up_of: a big story's id, set by the fetcher) listed under that story;
  // filled by renderNews, read by row() and card()
  let followUps = new Map();

  function renderNews() {
    const items = newsItems();
    renderTopicNav(items);
    followUps = new Map();

    const list = visibleItems();
    const cves = searchedCves();
    renderFilterHead(list.length, cves.length);
    const box = $("#news");
    if (!list.length && !cves.length) {
      box.replaceChildren(el("p", { class: "empty", text: items.length ? "Nothing matches these filters." : "No stories for this day yet." }));
      renderJump(box);
      return;
    }
    // A source picked in the drop-down: one flat list of that outlet's own articles, newest first
    if (state.source) {
      const own = list.map(asSourceArticle).sort((a, b) => (b.published || "").localeCompare(a.published || ""));
      const cveFirst = /cve-\d/i.test(state.query);
      box.replaceChildren(...[
        cves.length && cveFirst ? cveSection(cves) : null,
        own.length ? section(`From ${state.source}`, `${own.length} ${own.length === 1 ? "article" : "articles"}, newest first`, own) : null,
        cves.length && !cveFirst ? cveSection(cves) : null,
      ].filter(Boolean));
      addMoreToggles(box);
      renderJump(box);
      return;
    }
    // Follow-ups move under their story while it's on the list; a search shows them as stories again
    const ids = new Set(list.map((it) => it.id));
    const main = state.query ? list : list.filter((it) => {
      if (!it.follow_up_of || !ids.has(it.follow_up_of)) return true;
      followUps.set(it.follow_up_of, [...(followUps.get(it.follow_up_of) || []), it]);
      return false;
    });
    const top = main.filter(isTop);
    // Every story with a CVSS badge, highest score first. Single-source ones move here from
    // "Other stories"; multi-source ones also stay in "Most reported".
    const vulns = main.filter(hasCvssBadge)
      .sort((a, b) => b.cves[0].score - a.cves[0].score || (b.published || "").localeCompare(a.published || ""));
    // Keep busy sources from crowding the list: show each source's newest few, fold the rest.
    // Picking that source or searching shows everything.
    const capped = !state.source && !state.query;
    // Stories about an organization being breached or attacked, newest first. Like vulnerabilities,
    // single-source ones move here from "Other stories"; multi-source ones also stay in "Most reported".
    const incidents = main.filter(isIncident)
      .sort((a, b) => (b.published || "").localeCompare(a.published || ""));
    const single = main.filter((it) => !isTop(it) && !hasCvssBadge(it) && !isIncident(it));
    // Update streams go to their own collapsed block unless a topic, source or search is picked
    const streamed = capped && !state.topic ? single.filter(isFirehose) : [];
    const rest = streamed.length ? single.filter((it) => !isFirehose(it)) : single;
    const byStream = new Map();
    for (const it of streamed) byStream.set(it.source, [...(byStream.get(it.source) || []), it]);
    const streams = [...byStream].sort((a, b) => a[0].localeCompare(b[0])).map(([src, items]) => el("details", { class: "more", ontoggle: (e) => addMoreToggles(e.target) },
      el("summary", { text: `${items.length} from ${src}` }),
      storyList(items)));
    const shown = [], folded = new Map(), perSource = {};
    for (const it of rest) {
      perSource[it.source] = (perSource[it.source] || 0) + 1;
      if (!capped || perSource[it.source] <= SOURCE_CAP) shown.push(it);
      else folded.set(it.source, [...(folded.get(it.source) || []), it]);
    }
    const more = [...folded].map(([src, items]) => el("details", { class: "more", ontoggle: (e) => addMoreToggles(e.target) },
      el("summary", { text: `${items.length} more from ${src}` }),
      storyList(items)));
    const cveBlock = cves.length ? cveSection(cves) : null;
    // A search that looks like a CVE ID puts the CVE matches first; otherwise they follow the stories
    const cveFirst = /cve-\d/i.test(state.query);
    // Section sizes for the jump links
    const counted = (n, sec) => { sec.dataset.count = n; return sec; };
    const vulnSection = vulns.length ? counted(vulns.length, section("Current vulnerabilities",
      `${vulns.length} ${vulns.length === 1 ? "story mentions" : "stories mention"} a CVE scored High (7.0+) or Critical (9.0+), highest score first`, vulns, [], capped)) : null;
    const incidentSection = incidents.length ? counted(incidents.length, section("Breaches & attacks",
      `${incidents.length} ${incidents.length === 1 ? "story" : "stories"} about an organization being breached, hacked or hit by a cyberattack, newest first`, incidents, [], capped)) : null;
    // Side by side on wide screens (style.css). List layout only, and not for a search, whose
    // uncapped lists can differ a lot in length.
    const paired = vulnSection && incidentSection && capped && state.layout === "list";
    // replaceChildren() turns a null argument into the text "null", so drop the empty section
    box.replaceChildren(...[
      cveFirst ? cveBlock : null,
      top.length ? counted(top.length, section("Most reported", state.dayData?.front_page
        ? `${top.length} ${top.length === 1 ? "story" : "stories"} reported by two or more outlets in the last 24 hours, most widely and most recently covered first`
        : `${top.length} ${top.length === 1 ? "story" : "stories"} covered by more than one source`, top, [], capped)) : null,
      ...(paired ? [el("div", { class: "news-pair" }, vulnSection, incidentSection)] : [vulnSection, incidentSection]),
      rest.length ? counted(rest.length, section(top.length || vulns.length || incidents.length ? "Other stories" : "Stories",
        `${rest.length} from a single outlet${state.dayData?.front_page ? " (or one outlet and a link aggregator)" : ""}, newest first${folded.size ? `; at most ${SOURCE_CAP} per source shown, the rest are folded below` : ""}`,
        shown, more, capped)) : null,
      streams.length ? counted(streamed.length, el("section", { class: "news-section" },
        el("div", { class: "section-head" }, el("h2", { text: "Release notes and advisories" }),
          el("span", { class: "muted", text: `${streamed.length} posts from high-volume update feeds, newest first; picking a topic or source lists them with the other stories` })),
        ...streams)) : null,
      cveFirst ? null : cveBlock,
    ].filter(Boolean));
    addMoreToggles(box);
    renderJump(box);
  }

  // The picked source's own version of a story: as-is when it is the lead outlet, otherwise its own
  // headline and link, with the lead outlet moved into "also covered by" (no summary of its own)
  function asSourceArticle(it) {
    if (it.source === state.source) return it;
    const also = it.also_covered_by || [];
    const mine = also.find((c) => c.source === state.source);
    if (!mine) return it;
    return {
      ...it, id: mine.id || it.id, title: mine.title, url: mine.url, source: mine.source, summary: "",
      also_covered_by: [{ id: it.id, source: it.source, title: it.title, url: it.url }, ...also.filter((c) => c !== mine)],
    };
  }

  // Summaries are clamped to 3 lines by CSS; add a More/Less toggle only where text is cut off.
  // Hidden cards (inside a closed <details>) measure 0 and are checked when opened.
  function addMoreToggles(root) {
    for (const p of root.querySelectorAll(".summary.clamp:not([data-checked])")) {
      if (!p.clientHeight) continue;
      p.dataset.checked = "1";
      if (p.scrollHeight <= p.clientHeight + 2) continue;
      const btn = el("button", { class: "more-toggle", type: "button", text: "More", "aria-expanded": "false" });
      btn.addEventListener("click", () => {
        const open = p.classList.toggle("clamp") === false;
        btn.textContent = open ? "Less" : "More";
        btn.setAttribute("aria-expanded", String(open));
      });
      p.after(btn);
    }
  }

  function renderCves() {
    const all = cveItems();
    const cves = visibleCves();
    const nvd = (state.dayData?.sources || []).find((s) => s.source === "NVD new CVEs");
    const hours = state.dayData?.window_hours || 36;
    $("#cves-meta").textContent = nvd?.error
      ? `The NVD fetch failed for this day: ${nvd.error}`
      : `${all.length} CVEs published to NIST's NVD in the ${hours} hours before this fetch with a CVSS score of 9.0 or higher, highest first. EPSS is the estimated chance of exploitation in the next 30 days; "Exploited" means CISA lists it as known exploited. Earlier days are on the History tab.`;
    $("#cves-list").replaceChildren(cves.length
      ? el("ul", { class: "cve-list" }, ...cves.map(cveRow))
      : el("p", { class: "empty", text: all.length ? "Nothing matches this search." : "No critical CVEs for this day." }));
    addMoreToggles($("#cves-list"));
  }

  function cveRow(it) {
    const c = it.cvss || {};
    return el("li", { class: "cve" },
      el("span", { class: `score sev-${(c.severity || "").toLowerCase()}`, title: `CVSS ${c.version} base score, scored by ${c.scored_by}`, text: Number(c.score).toFixed(1) }),
      el("div", { class: "cve-body" },
        el("div", { class: "meta" },
          link(it.url, it.cve),
          link(it.cve_org_url, "cve.org"),
          kevBadge(it),
          epssBadge(it),
          el("span", { text: `CVSS ${c.version} · ${c.severity} · scored by ${c.scored_by}` }),
          el("span", { text: fmtTime(it.published) }),
        ),
        el("p", { class: "summary clamp", text: it.summary }),
      ),
    );
  }

  // Critical CVE records matching a News-tab search, in the same rows as the CVEs tab
  const CVE_SEARCH_CAP = 10;
  function cveSection(cves) {
    const first = cves.slice(0, CVE_SEARCH_CAP), rest = cves.slice(CVE_SEARCH_CAP);
    return el("section", { class: "news-section" },
      el("div", { class: "section-head" },
        el("h2", { text: "Matching CVEs" }),
        el("span", { class: "muted", text: `${cves.length} critical ${cves.length === 1 ? "CVE" : "CVEs"} (CVSS 9.0+) from NIST's NVD, highest score first` })),
      el("ul", { class: "cve-list" }, ...first.map(cveRow)),
      ...(rest.length ? [el("details", { class: "more", ontoggle: (e) => addMoreToggles(e.target) },
        el("summary", { text: `${rest.length} more matching CVEs` }),
        el("ul", { class: "cve-list" }, ...rest.map(cveRow)))] : []));
  }

  // ---------- KEV tab ----------
  // CISA's Known Exploited Vulnerabilities catalog (data/kev_catalog.json, written by the fetch when the
  // catalog changes), newest additions first, grouped by the day CISA added them. Loaded the first time
  // the tab opens. Filters: time range, search, vendor, ransomware only.
  const KEV_CAP = 150; // rows built at first; the rest wait behind a "Show N more" button
  async function loadKev() {
    if (state.kev.data || state.kev.loading) return;
    state.kev.loading = true;
    try {
      const res = await fetch(`data/kev_catalog.json?t=${Date.now()}`, { cache: "no-store" });
      state.kev.data = res.ok ? await res.json() : { vulns: [], error: `HTTP ${res.status}` };
    } catch (err) {
      state.kev.data = { vulns: [], error: String(err) };
    }
    state.kev.loading = false;
    const sel = $("#kev-vendor");
    const counts = new Map();
    for (const v of state.kev.data.vulns) counts.set(v.vendor, (counts.get(v.vendor) || 0) + 1);
    sel.replaceChildren(el("option", { value: "", text: "All vendors" }),
      ...[...counts].sort((a, b) => a[0].localeCompare(b[0])).map(([name, n]) => el("option", { value: name, text: `${name} (${n})` })));
    sel.value = state.kev.vendor;
    if (state.view === "kev") renderKev();
    syncKevTabCount();
  }
  const daysAgoIso = (n) => { const d = new Date(); d.setDate(d.getDate() - n); return d.toLocaleDateString("en-CA"); };
  // The tab count needs only the dates CISA added each entry, so it reads the small data/kev.json at page
  // load; the full catalog (over 1 MB) still waits until the tab opens.
  async function loadKevCount() {
    try {
      const res = await fetch(`data/kev.json?t=${Date.now()}`, { cache: "no-store" });
      if (res.ok) state.kev.dates = Object.values((await res.json()).cves || {}).map((c) => c.added);
    } catch { /* no count until the tab is opened */ }
    syncKevTabCount();
  }
  // The tab shows how many entries CISA added in the last 7 days
  function syncKevTabCount() {
    const vulns = state.kev.data?.vulns || [];
    const dates = vulns.length ? vulns.map((v) => v.added) : state.kev.dates;
    const since = daysAgoIso(7);
    const n = dates.filter((added) => added >= since).length;
    $("#kev-tab-count").textContent = n ? String(n) : "";
    $("#kev-tab-count").title = n ? `${n} added in the last 7 days` : "";
  }
  // CVE IDs mentioned in the current News stories, so a KEV row can link to the coverage
  function newsCveIds() {
    const ids = new Set();
    for (const it of state.dayData?.items || []) {
      if (it.cve) continue;
      for (const c of it.cves || []) ids.add(c.id);
      for (const k of it.exploit?.kev || []) ids.add(k.id);
    }
    return ids;
  }
  function kevMatches(v) {
    const k = state.kev;
    if (k.range !== "all" && v.added < daysAgoIso(Number(k.range))) return false;
    if (k.ransomware && !v.ransomware) return false;
    if (k.vendor && v.vendor !== k.vendor) return false;
    const q = k.query.trim().toLowerCase();
    if (!q) return true;
    return q.split(/\s+/).every((w) => [v.id, v.vendor, v.product, v.name, v.desc, ...(v.cwes || [])].some((f) => (f || "").toLowerCase().includes(w)));
  }
  function renderKev() {
    const k = state.kev;
    for (const b of document.querySelectorAll("[data-kevrange]")) b.setAttribute("aria-pressed", String(b.dataset.kevrange === k.range));
    $("#kev-ransomware").checked = k.ransomware;
    if (!k.data) {
      $("#kev-meta").textContent = "Loading the CISA catalog…";
      $("#kev-list").replaceChildren();
      loadKev();
      return;
    }
    const all = k.data.vulns;
    const since7 = daysAgoIso(7), since30 = daysAgoIso(30);
    $("#kev-meta").replaceChildren(k.data.error
      ? `The KEV catalog couldn't be loaded: ${k.data.error}`
      : `${all.length} vulnerabilities CISA knows are being exploited (catalog ${k.data.catalog_version || "?"}); ${all.filter((v) => v.added >= since7).length} added in the last 7 days, ${all.filter((v) => v.added >= since30).length} in the last 30. Newest first, grouped by the day CISA added them. The due date is the deadline for US federal civilian agencies; `,
      k.data.error ? "" : link("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA's catalog"), k.data.error ? "" : ".");
    const shown = all.filter(kevMatches);
    if (!shown.length) {
      $("#kev-list").replaceChildren(el("p", { class: "empty", text: "Nothing in the catalog matches these filters." }));
      return;
    }
    const inNews = newsCveIds();
    const limit = k.showAll ? shown.length : KEV_CAP;
    const groups = new Map();
    for (const v of shown.slice(0, limit)) groups.set(v.added, [...(groups.get(v.added) || []), v]);
    const total = new Map();
    for (const v of shown) total.set(v.added, (total.get(v.added) || 0) + 1);
    const parts = [el("p", { class: "muted kev-count", text: `${plural(shown.length, "entry", "entries")} match${shown.length === 1 ? "es" : ""}${shown.filter((v) => v.ransomware).length ? `, ${shown.filter((v) => v.ransomware).length} used in ransomware campaigns` : ""}` })];
    for (const [day, vulns] of groups) {
      parts.push(el("section", { class: "news-section kev-day" },
        el("div", { class: "section-head" },
          el("h2", { text: fmtDay(day, { weekday: "short", month: "short", day: "numeric", year: "numeric" }) }),
          el("span", { class: "muted", text: `${plural(total.get(day), "added", "added")}` })),
        el("ul", { class: "cve-list" }, ...vulns.map((v) => kevRow(v, inNews.has(v.id))))));
    }
    if (shown.length > limit) {
      parts.push(el("button", { type: "button", class: "kev-more", text: `Show ${shown.length - limit} more`, onclick: () => { k.showAll = true; renderKev(); } }));
    }
    $("#kev-list").replaceChildren(...parts);
    addMoreToggles($("#kev-list"));
  }
  // "Label: https://..." or a bare URL, separated by " ; "
  function kevNoteLinks(notes) {
    return (notes || "").split(/\s*;\s*/).map((n) => {
      const m = n.match(/^(.*?):?\s*(https?:\/\/\S+)$/);
      if (!m) return null;
      let label = m[1].trim();
      if (!label) { try { label = new URL(m[2]).hostname.replace(/^www\./, ""); } catch { label = "link"; } }
      return link(m[2], label);
    }).filter(Boolean);
  }
  function kevRow(v, inNews) {
    const today = new Date().toLocaleDateString("en-CA");
    const daysLeft = v.due ? Math.round((new Date(`${v.due}T12:00:00`) - new Date(`${today}T12:00:00`)) / 86400000) : null;
    const due = !v.due ? null : el("span", {
      class: daysLeft !== null && daysLeft >= 0 && daysLeft <= 7 ? "kev-due soon" : "kev-due",
      title: "Deadline for US federal civilian agencies to remediate (CISA binding operational directive)",
      text: daysLeft !== null && daysLeft >= 0 ? `Due ${v.due} (${daysLeft === 0 ? "today" : plural(daysLeft, "day", "days")})` : `Due ${v.due}`,
    });
    const notes = kevNoteLinks(v.notes);
    return el("li", { class: "cve kev-row" },
      el("div", { class: "cve-body" },
        el("div", { class: "meta" },
          link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.id)}`, v.id),
          link(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.id)}`, "CISA"),
          v.ransomware ? el("span", { class: "kev", title: "CISA lists known use in ransomware campaigns", text: "Ransomware" }) : null,
          el("span", { class: "kev-vendor", text: `${v.vendor} · ${v.product}` }),
          due,
          inNews ? el("a", {
            href: `?q=${encodeURIComponent(v.id)}`, class: "kev-news", title: "Stories in today's news that mention this CVE",
            onclick: (e) => { e.preventDefault(); state.query = v.id; $("#search").value = v.id; syncSearchClear(); syncUrl(true); setView("news"); },
            text: "In the news",
          }) : null,
        ),
        el("p", { class: "kev-name", text: v.name }),
        el("p", { class: "summary clamp", text: v.desc }),
        el("details", { class: "kev-detail" },
          el("summary", { text: "Required action and references" }),
          el("p", { text: v.action }),
          v.cwes?.length ? el("p", { class: "muted", text: v.cwes.join(", ") }) : null,
          notes.length ? el("p", { class: "kev-notes" }, ...notes.flatMap((a, i) => (i ? [" · ", a] : [a]))) : null),
      ),
    );
  }

  // ---------- History tab ----------
  // Every earlier day file: pick a day (or the last 7 days, or all of them) in the left list, then
  // search, filter by topic, and switch between stories and critical CVEs. One section per day.
  const fmtDay = (date, opts) => new Date(`${date}T12:00:00`).toLocaleDateString(undefined, opts);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  function renderDayNav() {
    const sum = (list) => list.reduce((n, d) => n + d.count, 0);
    const item = (label, value, n, title) => el("li", {},
      el("button", {
        type: "button", class: "nav-item", title,
        "aria-current": state.hist.range === value ? "true" : "false",
        onclick: () => { state.hist.range = value; renderHistory(); window.scrollTo({ top: 0 }); },
      }, ...navLabel(label, n)));
    // Dates grouped under their month, newest first
    const months = new Map();
    for (const d of state.days) {
      const m = fmtDay(d.date, { month: "long", year: "numeric" });
      if (!months.has(m)) months.set(m, []);
      months.get(m).push(d);
    }
    const week = state.days.slice(0, WEEK_DAYS);
    $("#day-nav").replaceChildren(
      el("ul", { class: "nav-list nav-all" },
        item(`Last ${week.length} days`, WEEK, sum(week), "Every story from the last seven day files"),
        item(`All ${state.days.length} days`, ALL, sum(state.days), "Every day the digest has kept; loads every day file")),
      ...[...months].flatMap(([m, days]) => [
        el("div", { class: "nav-group-title", text: m }),
        el("ul", { class: "nav-list" }, ...days.map((d) => item(
          `${fmtDay(d.date, { weekday: "short", month: "short", day: "numeric" })}${d.date === state.day ? " (today)" : ""}`,
          d.date, d.count, d.date)))]));
  }

  const histMatch = (it, q) => !q || `${it.title} ${it.summary} ${it.cve || ""} ${sourcesOf(it).join(" ")}`.toLowerCase().includes(q);

  let histToken = 0; // ignores a slow load that finishes after the user has picked something else
  async function renderHistory() {
    renderDayNav();
    for (const b of document.querySelectorAll("[data-hkind]")) b.setAttribute("aria-pressed", String(b.dataset.hkind === state.hist.kind));
    const { range, kind } = state.hist;
    const dates = histDates(range);
    const box = $("#hist-list");
    $("#hist-title").textContent = range === WEEK ? `Last ${dates.length} days` : range === ALL ? `All ${dates.length} days`
      : fmtDay(range, { weekday: "long", month: "long", day: "numeric", year: "numeric" });
    if (!dates.length) {
      $("#hist-meta").textContent = "";
      box.replaceChildren(el("p", { class: "empty", text: "No days to show yet." }));
      return;
    }
    const token = ++histToken;
    const pending = dates.filter((d) => !dayCache.has(d) && !(d === state.day && !state.dayData?.front_page)).length;
    if (pending) {
      $("#hist-meta").textContent = `Loading ${plural(pending, "day", "days")}...`;
      box.replaceChildren();
    }
    let days;
    try {
      days = await Promise.all(dates.map(historyDay));
    } catch (e) {
      if (token === histToken) box.replaceChildren(el("p", { class: "empty", text: `Couldn't load history: ${e.message}` }));
      return;
    }
    if (token !== histToken) return;

    // Topic drop-down: every topic in the loaded days, A-Z
    const topics = [...new Set(days.flatMap((d) => (d.items || []).flatMap((it) => it.topics || [])))]
      .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
    const topicSel = $("#hist-topic");
    if (state.hist.topic && !topics.includes(state.hist.topic)) topics.unshift(state.hist.topic);
    topicSel.replaceChildren(el("option", { value: "", text: "All topics" }), ...topics.map((t) => el("option", { value: t, text: t })));
    topicSel.value = state.hist.topic;
    topicSel.disabled = kind === "cves";

    const q = state.hist.query.trim().toLowerCase();
    const searching = Boolean(q || (kind === "news" && state.hist.topic));
    const cap = dates.length === 1 || searching ? HIST_CAP_DAY : HIST_CAP_RANGE;
    let total = 0;
    const sections = days.map((d, i) => {
      const items = (d.items || []).filter((it) => (kind === "cves" ? isCve(it) : !isCve(it)) && isOn(it)
        && histMatch(it, q) && (kind === "cves" || !state.hist.topic || (it.topics || []).includes(state.hist.topic)))
        .sort(kind === "cves" ? byScore : rank);
      total += items.length;
      if (!items.length) return null;
      const list = (xs) => (kind === "cves" ? el("ul", { class: "cve-list" }, ...xs.map(cveRow)) : el("ul", { class: "rows" }, ...xs.map(row)));
      const first = items.slice(0, cap), rest = items.slice(cap);
      // The folded rows are only built when opened, so a long range stays quick to draw
      let built = false;
      const more = rest.length ? el("details", {
        class: "more",
        ontoggle: (e) => { if (!built) { e.target.append(list(rest)); built = true; } addMoreToggles(e.target); },
      }, el("summary", { text: `${rest.length} more from this day` })) : null;
      const one = kind === "cves" ? "critical CVE" : "story", many = kind === "cves" ? "critical CVEs" : "stories";
      return el("section", { class: "news-section" },
        el("div", { class: "section-head" },
          el("h2", { text: fmtDay(dates[i], { weekday: "long", month: "long", day: "numeric" }) }),
          el("span", { class: "muted", text: `${plural(items.length, one, many)}${kind === "cves" ? ", highest score first" : ", most reported first"}` })),
        list(first), more);
    }).filter(Boolean);

    const what = kind === "cves" ? plural(total, "critical CVE", "critical CVEs") : plural(total, "story", "stories");
    const filters = [state.hist.topic && kind === "news" ? `in ${state.hist.topic}` : "", q ? `matching "${state.hist.query.trim()}"` : ""].filter(Boolean).join(" ");
    $("#hist-meta").textContent = `${what}${filters ? ` ${filters}` : ""}. Each day lists the stories first fetched that day; sources switched off on the Sources tab stay hidden here too.`;
    box.replaceChildren(...(sections.length ? sections
      : [el("p", { class: "empty", text: searching ? "Nothing matches these filters." : "Nothing for these days." })]));
    addMoreToggles(box);
  }

  // ---------- Jump links ----------
  // One button per section on the News tab, inside the sticky filter bar. The section being read is
  // highlighted; two sections side by side (.news-pair) are highlighted together.
  const JUMP_LABELS = { "Current vulnerabilities": "Vulnerabilities", "Breaches & attacks": "Breaches", "Release notes and advisories": "Release notes" };
  let jumps = []; // [{ section, button }]

  // Lower edge of the bars that stay pinned while scrolling (on phones only the filter bar does)
  function pinnedBottom() {
    const bar = $(".news-main .filters");
    return (parseFloat(getComputedStyle(bar).top) || 0) + bar.getBoundingClientRect().height;
  }

  function renderJump(box) {
    const nav = $("#jump-nav");
    const sections = [...box.querySelectorAll(".news-section")];
    jumps = sections.length < 2 ? [] : sections.map((section) => {
      const h2 = section.querySelector("h2");
      const button = el("button", { type: "button", class: "jump" }, JUMP_LABELS[h2.textContent] || h2.textContent,
        section.dataset.count ? el("span", { class: "jump-n", text: section.dataset.count }) : "");
      button.addEventListener("click", () => {
        window.scrollTo({ top: window.scrollY + section.getBoundingClientRect().top - pinnedBottom() - 8 });
        h2.tabIndex = -1;
        h2.focus({ preventScroll: true }); // keyboard and screen-reader users continue from the section
      });
      return { section, button };
    });
    nav.hidden = !jumps.length;
    nav.replaceChildren(...jumps.map((j) => j.button));
    markJump();
  }

  function markJump() {
    if (!jumps.length || $("#view-news").hidden) return;
    const line = pinnedBottom() + 16;
    const tops = jumps.map((j) => j.section.getBoundingClientRect().top);
    let at = 0;
    tops.forEach((t, i) => { if (t <= line) at = i; });
    const page = document.documentElement;
    if (window.scrollY > 0 && window.scrollY + window.innerHeight >= page.scrollHeight - 2) at = jumps.length - 1;
    jumps.forEach((j, i) => {
      if (Math.abs(tops[i] - tops[at]) < 2) j.button.setAttribute("aria-current", "true");
      else j.button.removeAttribute("aria-current");
    });
  }
  let jumpFrame = 0;
  const queueMarkJump = () => { jumpFrame ||= requestAnimationFrame(() => { jumpFrame = 0; markJump(); }); };
  window.addEventListener("scroll", queueMarkJump, { passive: true });
  window.addEventListener("resize", queueMarkJump);

  // With cap set, the first SECTION_CAP stories show and the rest fold into a "N more stories" drop-down
  function section(title, note, items, extra = [], cap = false) {
    const first = cap ? items.slice(0, SECTION_CAP) : items, over = cap ? items.slice(SECTION_CAP) : [];
    return el("section", { class: "news-section" },
      el("div", { class: "section-head" }, el("h2", { text: title }), el("span", { class: "muted", text: note })),
      storyList(first),
      ...(over.length ? [el("details", { class: "more", ontoggle: (e) => addMoreToggles(e.target) },
        el("summary", { text: `${over.length} more ${over.length === 1 ? "story" : "stories"}` }),
        storyList(over))] : []),
      ...extra,
    );
  }

  const storyList = (items) => (state.layout === "list"
    ? el("ul", { class: "rows" }, ...items.map(row))
    : el("div", { class: "cards" }, ...items.map(card)));

  // Every outlet covering a story, each linked to its own article (lead source first); starts hidden
  function sourcesPanel(it, fu = []) {
    const all = [{ source: it.source, title: it.title, url: it.url }, ...(it.also_covered_by || []), ...(it.extra_articles || [])];
    const ul = el("ul", { class: "also-list source-list" }, ...all.map(sourceLine),
      ...(fu.length ? [el("li", { class: "also-head follow-head", text: "Follow-ups" }), ...fu.map(sourceLine)] : []));
    ul.hidden = true;
    return ul;
  }


  // One outlet's coverage: the whole "Source: headline" line links to that outlet's article
  const sourceLine = (c) => el("li", {},
    el("a", { href: safeUrl(c.url), target: "_blank", rel: "noopener noreferrer", title: `Open ${c.source}'s article` },
      el("span", { class: "source", text: `${c.source}: ` }), c.title));

  // Source-count pill colour: green for a few outlets, through teal and sky, up to blue for many
  const heat = (n) => (n >= 6 ? "heat-4" : n >= 4 ? "heat-3" : n === 3 ? "heat-2" : "heat-1");

  // The "N sources" pill in List layout: a button that shows or hides the sources panel
  function sourcesToggle(n, panel, fuCount = 0) {
    const label = `${n} sources${fuCount ? ` · ${fuCount} follow-up${fuCount === 1 ? "" : "s"}` : ""}`;
    const btn = el("button", { class: `count count-btn ${heat(n)}`, type: "button", "aria-expanded": "false", title: "Show the sources reporting this", text: `${label} ▾` });
    btn.addEventListener("click", () => {
      const open = panel.hidden;
      panel.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
      btn.textContent = `${label} ${open ? "▴" : "▾"}`;
    });
    return btn;
  }

  // Compact layout: one line per story; the summary is in the headline's tooltip
  function row(it) {
    const also = it.also_covered_by || [];
    const n = coverage(it);
    const fu = followUps.get(it.id) || [];
    const panel = n > 1 ? sourcesPanel(it, fu) : null;
    const badges = [n > 1 ? sourcesToggle(n, panel, fu.length) : null, kevBadge(it), cvssBadge(it), epssBadge(it)].filter(Boolean);
    return el("li", { class: `row${n > 1 ? " multi" : ""}` },
      el("div", { class: "row-main" },
        badges.length ? el("span", { class: "meta row-badges" }, ...badges) : null,
        el("a", { class: "row-title", href: safeUrl(it.url), target: "_blank", rel: "noopener noreferrer", title: it.summary || it.title, text: it.title }),
      ),
      el("span", {
        class: "row-meta",
        title: also.length ? `Also covered by: ${also.map((c) => c.source).join(", ")}` : "",
        text: `${it.source}${also.length ? ` +${also.length}` : ""} · ${fmtTime(it.published)}`,
      }),
      panel,
    );
  }

  // EPSS: FIRST.org's estimated probability of exploitation in the next 30 days
  const fmtPct = (p) => (p >= 0.01 ? `${Math.round(p * 100)}%` : p >= 0.001 ? `${(p * 100).toFixed(1)}%` : "<0.1%");
  function epssBadge(it) {
    const e = it.exploit?.epss;
    if (!e) return null;
    const level = e.score >= 0.1 ? "high" : e.score >= 0.01 ? "mid" : "low";
    return el("a", {
      class: `epss epss-${level}`, href: "https://www.first.org/epss/", target: "_blank", rel: "noopener noreferrer",
      title: `${e.id}: EPSS ${fmtPct(e.score)} chance of exploitation in the next 30 days, higher than ${(e.percentile * 100).toFixed(1)}% of all CVEs (FIRST.org, ${e.date})`,
      text: `EPSS ${fmtPct(e.score)}`,
    });
  }

  // KEV: CISA's catalog of vulnerabilities known to be exploited
  function kevBadge(it) {
    const kev = it.exploit?.kev || [];
    if (!kev.length) return null;
    const ransomware = kev.some((k) => k.ransomware);
    return el("a", {
      class: "kev", target: "_blank", rel: "noopener noreferrer",
      href: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(kev[0].id)}`,
      title: kev.map((k) => `${k.id}: in CISA's Known Exploited Vulnerabilities catalog since ${k.added}${k.ransomware ? ", used in ransomware campaigns" : ""}`).join("\n"),
      text: `Exploited${ransomware ? " · ransomware" : ""}`,
    });
  }

  const hasCvssBadge = (it) => ((it.cves || [])[0]?.score || 0) >= HIGH_CVSS;

  // "Breaches & attacks": a headline about a real organization being breached, hacked or hit by a
  // cyberattack. INCIDENT_NOT_RE drops research, advisories, explainers, stats, court cases and policy.
  // Any headline of a story counts (lead or another outlet's), so one clear headline is enough.
  const INCIDENT_RE = new RegExp("\\b(" + [
    "cyber ?attack\\b", "cyber[- ]?incidents?", "ransomware (attack|gang|group|hit|strike)s?",
    "data breach(es)?", "security breach(es)?", "breach(ed|es)?",
    "hack(ed|ers?) (into|stole|steal|breach|hit|leak)", "(was|got|been) hacked", "compromised",
    "data (theft|leak|stolen|exposed)", "stolen data", "leaked data", "exposes? (data|records|customer|personal)",
    "extort(ion|s|ed)", "claims? (attack|breach|responsibility)", "systems? (offline|down) (after|amid|following)",
    "(attacks?|incidents?|breach(es)?) (hits?|disrupts?|knocks?|takes? down|forces?|affects?|impacts?)",
    "hit by (a |an )?(cyber|ransomware|attack|breach|hack)", "confirms? (cyber|breach|attack|incident|hack|data)",
    "discloses? (breach|attack|incident|hack)", "notif(y|ies|ying) .{0,30}(breach|customers|patients|victims)",
  ].join("|") + ")\\b", "i");
  const INCIDENT_NOT_RE = new RegExp("\\b(" + [
    "vulnerabilit(y|ies)", "cve-\\d", "patch(es|ed)?", "flaws?", "exploit (kit|chain)", "proof[- ]of[- ]concept", "poc",
    "how", "what is", "guide", "tips", "webinar", "podcast", "report finds", "survey", "study",
    "research(ers)? (find|show|warn)", "predictions?", "trends?", "could be", "may be", "might", "ways to",
    "best practices", "lessons", "sentenced", "pleads? guilty", "arrested", "charged", "indicted", "extradited",
    "fined", "settle(s|ment)", "lawsuit", "class action", "sues", "awareness", "tabletop", "training", "framework",
    "action plan", "strategy", "(license|licence|contract|policy|terms) breach(es)?", "breach of (contract|trust|duty)",
    "drives?", "advisory", "what to test", "likens", "buy this", "stocks?", "shares", "bans?", "paying",
    "newsbites", "uses new", "fake records", "protect (yourself|your)", "prevent", "week in", "weekly",
    "roundup", "recap", "newsletter", "this week",
  ].join("|") + ")\\b|\\d+%|^[A-Z]{2,6}\\d+:", "i");
  const incidentTitle = (t) => INCIDENT_RE.test(t || "") && !INCIDENT_NOT_RE.test(t || "");
  const isIncident = (it) => !it.cve && [it.title, ...(it.also_covered_by || []).map((c) => c.title)].some(incidentTitle);
  function cvssBadge(it) {
    if (!hasCvssBadge(it)) return null;
    const top = it.cves[0];
    const detail = it.cves.map((c) => `${c.id}: CVSS ${c.version} ${c.score.toFixed(1)} ${c.severity}, scored by ${c.scored_by}`).join("\n");
    return el("a", {
      class: `cvss sev-${top.score >= 9 ? "critical" : "high"}`,
      href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(top.id)}`,
      target: "_blank", rel: "noopener noreferrer", title: detail,
      text: `CVSS ${top.score.toFixed(1)}${it.cves.length > 1 ? ` · ${it.cves.length} CVEs` : ""}`,
    });
  }

  function card(it) {
    // Other outlets, then follow-up articles from outlets already listed (not counted as sources)
    const also = [...(it.also_covered_by || []), ...(it.extra_articles || [])];
    const fu = followUps.get(it.id) || [];
    const n = coverage(it);
    return el("article", { class: `card${n > 1 ? " multi" : ""}` },
      el("div", { class: "meta" },
        n > 1 ? el("span", { class: `count ${heat(n)}`, text: `${n} sources` }) : null,
        kevBadge(it),
        cvssBadge(it),
        epssBadge(it),
        el("span", { class: "source", text: it.source }),
        el("span", { text: fmtTime(it.published) }),
      ),
      el("h3", {}, link(it.url, it.title)),
      it.summary ? el("p", { class: "summary clamp", text: it.summary }) : null,
      also.length ? el("div", { class: "also-head", text: "Also reported by" }) : null,
      also.length ? el("ul", { class: "also-list" }, ...also.map(sourceLine)) : null,
      fu.length ? el("div", { class: "also-head", text: "Follow-ups" }) : null,
      fu.length ? el("ul", { class: "also-list" }, ...fu.map(sourceLine)) : null,
      el("div", { class: "tags" }, ...it.topics.map((t) => el("span", { class: "tag", text: t }))),
    );
  }

  // Sources-tab search: every word must appear in one of the given fields (case-insensitive)
  function srcMatch(...fields) {
    const words = state.srcQuery.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return true;
    const hay = fields.filter(Boolean).join(" ").toLowerCase();
    return words.every((w) => hay.includes(w));
  }

  // How a source is read (Sources tab "Type" column): [label, tooltip]
  function sourceType(s) {
    if (s.type === "page") return ["Page", `Listing page read by the ${s.parser || ""} parser in scripts/page_sources.py (the site has no usable feed)`];
    if (s.type === "api") return ["API", `Data API queried by the ${s.fetcher || ""} fetcher in scripts/page_sources.py`];
    if (s.category === "Removed") return ["", ""];
    return ["Feed", s.title_include ? `RSS/Atom feed, only titles matching ${s.title_include}` : "RSS/Atom feed"];
  }

  function renderSources() {
    const d = state.dayData || {};
    $("#sources-meta").textContent = !d.generated ? ""
      : `Fetched ${fmtTime(d.generated)}, window ${d.window_hours} hours. ${(d.items || []).length} stories after merging duplicates.`;
    // Every configured source, one row each; sources dropped from sources.json still show if this day fetched them
    const status = new Map((d.sources || []).map((s) => [s.source, s]));
    const all = [...state.catalog];
    for (const name of status.keys()) if (!all.some((c) => c.name === name)) all.push({ name, category: "Removed" });
    all.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));

    const onCount = all.filter((s) => !state.off.has(s.name)).length;
    $("#sources-switches").replaceChildren(
      el("span", { text: `${onCount} of ${all.length} sources shown on the News and CVEs tabs. Switched-off sources are still fetched; this only hides their stories in this browser.` }),
      ...(onCount < all.length ? [el("button", { class: "chip", text: "Show all", onclick: () => setOff(all.map((s) => s.name), false) })] : []),
    );

    // Tux mode lists only the open-source project and community sources; Clippy mode only the Microsoft ones;
    // Apple mode only the Apple ones
    const shown = all.filter((s) => (!state.tux || s.oss) && (!state.clippy || s.ms) && (!state.apple || s.apple)
      && srcMatch(s.name, s.category, s.site, s.url));
    if (state.tux) {
      $("#sources-switches").append(el("span", { class: "src-count", text: `Tux is on: showing the ${all.filter((s) => s.oss).length} open-source sources. Stories from other sources still show on the News tab when they're about open-source software.` }));
    }
    if (state.clippy) {
      $("#sources-switches").append(el("span", { class: "src-count", text: `Clippy is on: showing the ${all.filter((s) => s.ms).length} Microsoft and Windows sources. Stories from other sources still show on the News tab when their headline is about Microsoft.` }));
    }
    if (state.apple) {
      $("#sources-switches").append(el("span", { class: "src-count", text: `Apple is on: showing the ${all.filter((s) => s.apple).length} Apple and Mac sources. Stories from other sources still show on the News tab when their headline is about Apple.` }));
    }
    if (state.srcQuery.trim()) {
      $("#sources-switches").append(el("span", { class: "src-count", text: `${shown.length} of ${all.length} match "${state.srcQuery.trim()}".` }));
    }
    $("#sources-body").replaceChildren(...(shown.length ? [] : [el("tr", {}, el("td", { colspan: "7", class: "muted", text: "No source matches this search." }))]), ...shown.map((s) => {
      const st = status.get(s.name);
      const on = !state.off.has(s.name);
      return el("tr", { class: on ? "" : "off" },
        el("td", { class: "sw" }, toggle(on, `Show ${s.name}`, (v) => setOff([s.name], !v))),
        el("td", {}, s.site ? link(s.site, s.name) : s.name), // the outlet's own site, not its feed
        el("td", { class: "muted", text: s.category || "" }),
        el("td", { class: "muted", text: sourceType(s)[0], title: sourceType(s)[1] }),
        el("td", { text: st ? String(st.fetched) : "" }),
        el("td", { text: st ? String(st.recent) : "" }),
        st ? el("td", { class: st.error ? "bad" : "good", text: st.error || "OK" })
          : el("td", { class: "muted", text: "Not in this fetch" }),
      );
    }));
    if (state.suggest) renderSuggestions(); else loadSuggestions();
  }

  // Add button: opens a pre-filled "Add source" issue; the add-source workflow test-fetches the feed and,
  // if it works, adds it to sources.json (only for issues the repository owner opens).
  const REPO = "Giles-de-Streel/it-news-digest";
  function addSourceUrl(c) {
    const feed = (c.feed && c.feed.url) || "";
    const src = { name: c.key, site: c.home || `https://${c.key}/`, url: feed, category: "IT industry" };
    const body = [
      `Suggested source: ${c.key}, linked ${c.mentions.length} times.`,
      "",
      "Check the JSON below before submitting: give it a proper `name`, pick a `category`"
        + (feed ? ", and confirm the feed `url`." : ", and put the site's RSS/Atom feed in `url` (no working feed was found automatically)."),
      "The Add source workflow test-fetches the feed and adds it to sources.json if it returns stories. Edit the issue to retry.",
      "",
      "```json", JSON.stringify(src, null, 2), "```",
    ].join("\n");
    return `https://github.com/${REPO}/issues/new?` + new URLSearchParams({ title: `Add source: ${c.key}`, body });
  }

  // Sites the aggregators (sources with "discover" in sources.json) link to often but no source covers yet
  const SUGGEST_MAX = 30;
  function renderSuggestions() {
    const s = state.suggest || {}, min = s.min_mentions || 3;
    const names = state.catalog.filter((c) => c.discover).map((c) => c.name);
    const via = names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0] || "the aggregator sources";
    // Only sites whose latest linked article was checked and found free to read
    const all = (s.candidates || []).filter((c) => c.mentions.length >= min && c.access === "free").slice(0, SUGGEST_MAX);
    const list = all.filter((c) => srcMatch(c.key, c.home, c.feed && c.feed.url, ...c.examples.map((e) => e.title)));
    $("#suggested").hidden = !s.generated;
    $("#suggested-meta").textContent = all.length && !list.length ? `None of the ${all.length} suggested sites match "${state.srcQuery.trim()}".`
      : list.length
      ? `Sites that ${via} linked to ${min} or more times in the last ${s.window_days} days, that no source covers yet and that are free to read (paywalled sites are left out), most-linked first. Nothing is added automatically: Add opens a pre-filled GitHub issue, and the Add source workflow test-fetches the feed and adds it to sources.json if it works.`
      : `No free-to-read site has been linked ${min} or more times yet. The list fills in as each fetch records links from ${via}.`;
    $("#suggested-body").replaceChildren(...list.map((c) => {
      const ex = c.examples[0];
      const feed = c.feed || {};
      return el("tr", {},
        el("td", {}, link(c.home, c.key)),
        el("td", { text: String(c.mentions.length) }),
        el("td", { class: "muted", text: [...new Set(c.mentions.map((m) => m[2]))].join(", ") }),
        el("td", {}, ex ? link(ex.url, ex.title) : ""),
        feed.url ? el("td", {}, link(feed.url, `Feed (${feed.items} items)`))
          : el("td", { class: "muted", text: feed.error || "Not checked yet" }),
        el("td", { class: "add" }, el("a", { class: "add-btn", href: addSourceUrl(c), target: "_blank", rel: "noopener noreferrer",
          text: "Add", title: feed.url ? `Open a GitHub issue to add ${c.key} with its feed` : `Open a GitHub issue to add ${c.key} (you'll need to supply its feed URL)` })),
      );
    }));
  }

  function toggle(checked, label, onchange) {
    const input = el("input", { type: "checkbox", role: "switch", class: "switch", "aria-label": label, title: label });
    input.checked = checked;
    input.addEventListener("change", () => onchange(input.checked));
    return input;
  }

  function setOff(names, off) {
    for (const n of names) off ? state.off.add(n) : state.off.delete(n);
    store.set(LS_OFF, [...state.off]);
    populateFilters();
    render();
  }

  function populateFilters() {
    const sources = [...new Set(newsItems().flatMap(sourcesOf))].filter((s) => !state.off.has(s)).sort();
    const srcSel = $("#source-filter");
    srcSel.replaceChildren(el("option", { value: "", text: "All sources" }), ...sources.map((s) => el("option", { value: s, text: s })));
    srcSel.value = sources.includes(state.source) ? state.source : "";
    state.source = srcSel.value;
  }

  function setView(view) {
    state.view = view;
    store.set(LS_VIEW, view);
    history.replaceState(null, "", `${location.pathname}${location.search}${view === "news" ? "" : `#${view}`}`);
    render();
    window.scrollTo(0, 0);
  }

  // ---------- URL state ----------
  // The topic, source and search live in the address (?topic=AI&source=...&q=...), so a view
  // can be bookmarked or shared and the Back button steps through topic changes.
  function syncUrl(push) {
    const params = new URLSearchParams();
    if (state.topic) params.set("topic", state.topic);
    if (state.source) params.set("source", state.source);
    if (state.query) params.set("q", state.query);
    const qs = params.toString();
    const url = `${location.pathname}${qs ? `?${qs}` : ""}${location.hash}`;
    if (url === `${location.pathname}${location.search}${location.hash}`) return;
    if (push) history.pushState(null, "", url);
    else history.replaceState(null, "", url);
  }

  function readUrl() {
    const params = new URLSearchParams(location.search);
    state.topic = params.get("topic") || "";
    state.source = params.get("source") || "";
    state.query = params.get("q") || "";
    $("#search").value = state.query;
    syncSearchClear();
  }
  // The X at the left of each search box (News, CVEs, Sources, History) shows only while the box has text
  const syncSearchClear = () => document.querySelectorAll(".search-wrap").forEach((w) => {
    w.querySelector(".search-clear").hidden = !w.querySelector("input").value;
  });

  // ---------- small-screen topic panel and sticky offsets ----------
  // Height the sticky topbar covers; 0 on phones, where the topbar scrolls away (see style.css)
  const topbarHeight = () => {
    const bar = $(".topbar");
    return bar && getComputedStyle(bar).position === "sticky" ? bar.getBoundingClientRect().height : 0;
  };

  function toggleTopicPanel(open) {
    const nav = $("#topic-nav");
    const show = open ?? !nav.classList.contains("open");
    nav.classList.toggle("open", show);
    $("#topics-toggle").setAttribute("aria-expanded", String(show));
  }

  // The topbar wraps to two or three rows on narrow screens; sticky elements sit just below it
  function trackTopbar() {
    const set = () => document.documentElement.style.setProperty("--topbar-h", `${Math.ceil($(".topbar")?.getBoundingClientRect().height || 0)}px`);
    set();
    if ("ResizeObserver" in window) new ResizeObserver(set).observe($(".topbar"));
    else window.addEventListener("resize", set);
  }

  // The IT NEWS logo is "home": a full reset and reload (fresh data, a new random set of header trees).
  // Every saved ind.* setting is cleared except the colour mode (ind.theme): Clippy/Apple/Tux, the Sources
  // tab on/off switches, Cards/List, the saved tab and the header animation all go back to their defaults,
  // and the reload drops ?topic/source/q and #tab. Ctrl/Cmd/Shift/middle-click keep the browser's default.
  function goHome(e) {
    if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    try {
      const keys = [];
      for (let i = 0; i < localStorage.length; i++) keys.push(localStorage.key(i));
      keys.filter((k) => k && k.startsWith("ind.") && k !== LS_THEME).forEach((k) => localStorage.removeItem(k));
    } catch { /* storage blocked: the reload still clears the URL filters */ }
    location.assign(location.pathname); // drops ?filters and #tab
  }

  // Header animation on/off (sun/moon icon). On shows the sun by day and the moon by night (local clock,
  // html[data-scene], kept current by the scenery code below). html.scene-off is set before first paint.
  const sceneOn = () => !document.documentElement.classList.contains("scene-off");
  function syncSceneToggle() {
    const on = sceneOn();
    const b = $("#scene-toggle");
    b.setAttribute("aria-pressed", String(on));
    b.title = "Walk, don't run"; // same tooltip on and off
  }
  function setScene(on) {
    document.documentElement.classList.toggle("scene-off", !on);
    store.set(LS_SCENE, on);
    syncSceneToggle();
  }

  // Colour mode (second match). html[data-theme] is set before first paint by a script in <head>.
  const themeNow = () => {
    const t = document.documentElement.getAttribute("data-theme");
    return THEMES.includes(t) ? t : "light";
  };
  function syncThemeToggle() {
    const t = themeNow(), next = THEMES[(THEMES.indexOf(t) + 1) % THEMES.length];
    const b = $("#theme-toggle");
    b.dataset.mode = t;
    b.title = `${t[0].toUpperCase()}${t.slice(1)} mode: click for ${next} mode`;
    b.setAttribute("aria-label", `Colour mode: ${t}. Switch to ${next} mode`);
  }
  function setTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    syncThemeToggle();
  }

  // Paperclip (right of the two matches): Microsoft/Windows-only filter, saved as ind.clippy.
  // Clippy, Apple and Tux are one-at-a-time: switching one on switches the others off.
  const MODES = { clippy: LS_CLIPPY, apple: LS_APPLE, tux: LS_TUX };
  function soloMode(keep) {
    for (const [m, key] of Object.entries(MODES)) {
      if (m !== keep && state[m]) { state[m] = false; store.set(key, false); }
    }
    syncClippyToggle(); syncAppleToggle(); syncTuxToggle();
  }
  function syncClippyToggle() {
    const b = $("#clippy-toggle");
    b.setAttribute("aria-pressed", String(state.clippy));
    b.title = state.clippy ? "Showing Microsoft and Windows only. Click to show everything again" : "Microsoft only: hide everything that isn't about Microsoft or Windows";
  }
  function setClippy(on) {
    state.clippy = on;
    store.set(LS_CLIPPY, on);
    if (on) soloMode("clippy");
    syncClippyToggle();
    populateFilters();
    render();
  }

  // Apple (right of the paperclip): Apple / Mac-only filter on/off, saved as ind.apple
  function syncAppleToggle() {
    const b = $("#apple-toggle");
    b.setAttribute("aria-pressed", String(state.apple));
    b.title = state.apple ? "Showing Apple and Mac only. Click to show everything again" : "Apple only: hide everything that isn't about Apple, Mac, iPhone or iPad";
  }
  function setApple(on) {
    state.apple = on;
    store.set(LS_APPLE, on);
    if (on) soloMode("apple");
    syncAppleToggle();
    populateFilters();
    render();
  }

  // Tux (right of the apple): open-source-only filter on/off, saved as ind.tux
  function syncTuxToggle() {
    const b = $("#tux-toggle");
    b.setAttribute("aria-pressed", String(state.tux));
    b.title = state.tux ? "Showing open source only. Click to show everything again" : "Open source only: hide everything that isn't about open-source software";
  }
  function setTux(on) {
    state.tux = on;
    store.set(LS_TUX, on);
    if (on) soloMode("tux");
    syncTuxToggle();
    populateFilters();
    render();
  }

  // ---------- events ----------
  function wire() {
    $("#home").addEventListener("click", goHome);
    syncSceneToggle();
    syncThemeToggle();
    syncClippyToggle();
    $("#clippy-toggle").addEventListener("click", () => setClippy(!state.clippy));
    syncAppleToggle();
    $("#apple-toggle").addEventListener("click", () => setApple(!state.apple));
    syncTuxToggle();
    $("#tux-toggle").addEventListener("click", () => setTux(!state.tux));
    $("#theme-toggle").addEventListener("click", () => {
      const next = THEMES[(THEMES.indexOf(themeNow()) + 1) % THEMES.length];
      store.set(LS_THEME, next);
      setTheme(next);
    });
    $("#scene-toggle").addEventListener("click", () => setScene(!sceneOn()));
    document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
    // Tab list keyboard pattern: Left/Right (wrapping), Home and End open and focus a tab
    $(".tabs").addEventListener("keydown", (e) => {
      const tabs = [...document.querySelectorAll(".tabs button")];
      const i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      const j = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
      if (j === undefined) return;
      e.preventDefault();
      setView(tabs[j].dataset.view);
      tabs[j].focus();
    });
    // Skip link: move focus to the main content without putting #main in the address (the hash names the tab)
    $(".skip-link").addEventListener("click", (e) => { e.preventDefault(); $("#main").focus(); });
    window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (VIEWS.includes(v) && v !== state.view) setView(v); });
    $("#cve-search").addEventListener("input", (e) => { state.cveQuery = e.target.value; render(); });
    $("#src-search").addEventListener("input", (e) => { state.srcQuery = e.target.value; renderSources(); });
    $("#search").addEventListener("input", (e) => { state.query = e.target.value; syncUrl(false); render(); });
    // Every search box: keep its X in step with the text; clicking the X empties the box and runs the
    // box's own input handler (so state, the link and the list update as if the text had been deleted)
    document.querySelectorAll(".search-wrap").forEach((w) => {
      const input = w.querySelector("input");
      input.addEventListener("input", syncSearchClear);
      w.querySelector(".search-clear").addEventListener("click", () => {
        input.value = "";
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.focus();
      });
    });
    $("#source-filter").addEventListener("change", (e) => { state.source = e.target.value; syncUrl(true); render(); window.scrollTo({ top: 0 }); });
    $("#topics-toggle").addEventListener("click", () => toggleTopicPanel());
    // A tap outside the open topic sheet closes it
    document.addEventListener("click", (e) => {
      if ($("#topic-nav").classList.contains("open") && !e.target.closest("#topic-nav, #topics-toggle")) toggleTopicPanel(false);
    });
    window.addEventListener("popstate", () => { readUrl(); populateFilters(); render(); });
    // "/" jumps to the search box (unless already typing somewhere); Escape closes the topic panel
    document.addEventListener("keydown", (e) => {
      const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName || "");
      if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        // On the Sources tab it searches the sources; everywhere else it jumps to the News search
        if (state.view === "sources") { $("#src-search").focus(); return; }
        if (state.view === "history") { $("#hist-search").focus(); return; }
        if (state.view === "kev") { $("#kev-search").focus(); return; }
        if (state.view !== "news") setView("news");
        $("#search").focus();
      } else if (e.key === "Escape") {
        toggleTopicPanel(false);
      }
    });
    document.querySelectorAll("[data-layout]").forEach((b) => b.addEventListener("click", () => {
      state.layout = b.dataset.layout;
      store.set(LS_LAYOUT, state.layout);
      render();
    }));
    $("#hist-search").addEventListener("input", (e) => { state.hist.query = e.target.value; renderHistory(); });
    $("#kev-search").addEventListener("input", (e) => { state.kev.query = e.target.value; state.kev.showAll = false; renderKev(); });
    $("#kev-vendor").addEventListener("change", (e) => { state.kev.vendor = e.target.value; state.kev.showAll = false; renderKev(); });
    $("#kev-ransomware").addEventListener("change", (e) => { state.kev.ransomware = e.target.checked; state.kev.showAll = false; renderKev(); });
    document.querySelectorAll("[data-kevrange]").forEach((b) => b.addEventListener("click", () => {
      state.kev.range = b.dataset.kevrange;
      state.kev.showAll = false;
      renderKev();
    }));
    $("#hist-topic").addEventListener("change", (e) => { state.hist.topic = e.target.value; renderHistory(); });
    document.querySelectorAll("[data-hkind]").forEach((b) => b.addEventListener("click", () => {
      state.hist.kind = b.dataset.hkind;
      renderHistory();
    }));
  }

  async function init() {
    state.clippy = store.get(LS_CLIPPY, false) === true;
    state.apple = store.get(LS_APPLE, false) === true;
    state.tux = store.get(LS_TUX, false) === true;
    wire();
    trackTopbar();
    readUrl();
    loadKevCount(); // not awaited: the stories don't wait for it
    // A link like ...#cves opens that tab; otherwise reopen the last tab used
    const fromHash = location.hash.slice(1);
    const saved = store.get(LS_VIEW, "news");
    state.view = VIEWS.includes(fromHash) ? fromHash : VIEWS.includes(saved) ? saved : "news";
    state.layout = store.get(LS_LAYOUT, "list") === "cards" ? "cards" : "list";
    const off = store.get(LS_OFF, []);
    state.off = new Set(Array.isArray(off) ? off : []);
    await Promise.all([loadIndex(), loadCatalog()]);
    if (state.days.length) await loadDay(state.days[0].date);
    populateFilters();
    render();
  }

  init().catch((e) => { $("#news").replaceChildren(el("p", { class: "empty", text: `Couldn't load data: ${e.message}` })); });
})();

// Header scenery: replace the fixed extra trees with a fresh random set on every page load.
// The middle tree (no inline style) stays put: the dog stops there.
(() => {
  "use strict";
  const track = document.querySelector(".runner-track");
  const home = track && track.querySelector(".tree:not([style])");
  if (!track || !home) return;
  const SVG = {
    conifer: '<svg viewBox="0 0 12 24"><rect class="trunk" x="5.2" y="19" width="1.6" height="5" rx=".4"/><path class="leaves" d="M6 0 9.5 6.5H7.8l3 5H8.9L12 19.5H0l3.1-8H1.2l3-5H2.5z"/></svg>',
    round: '<svg viewBox="0 0 16 22"><rect class="trunk" x="7" y="13" width="2" height="9" rx=".6"/><path class="leaves" d="M8 1.5a4.2 4.2 0 0 1 4 3 3.6 3.6 0 0 1 2.2 6 3.4 3.4 0 0 1-3.4 4H5.2a3.4 3.4 0 0 1-3.4-4 3.6 3.6 0 0 1 2.2-6 4.2 4.2 0 0 1 4-3z"/></svg>',
  };
  const rand = (lo, hi) => lo + Math.random() * (hi - lo);
  // Season (html[data-season], set in <head> from the viewer's date) picks the leaf colours and the extras.
  // Clicking the sun or moon in the sky moves to the next season (see cycleSeason below).
  let season = document.documentElement.dataset.season || "summer";
  const roundColour = (t) => ({
    spring: t < 0.22 ? "blossom" : t < 0.34 ? "blossom2" : t < 0.47 ? "blossom3" : t < 0.6 ? "blossom4" : t < 0.82 ? "green2" : "",
    summer: t < 0.35 ? "green2" : t < 0.6 ? "green3" : "",
    autumn: t < 0.25 ? "yellow" : t < 0.5 ? "orange" : t < 0.7 ? "red" : t < 0.85 ? "brown" : "green3",
    winter: "", // snow-covered in CSS whatever the colour
  })[season] ?? "";
  const count = 9 + Math.floor(Math.random() * 6); // 9-14 trees
  const xs = [];
  for (let tries = 0; xs.length < count && tries < 500; tries++) {
    const x = rand(2, 98);
    // keep clear of the middle tree, and don't stack two trees on the same spot
    if (Math.abs(x - 50) < 3.5 || xs.some((o) => Math.abs(o - x) < 2.2)) continue;
    xs.push(x);
  }
  track.querySelectorAll(".tree[style]").forEach((t) => t.remove());
  for (const x of xs) {
    const conifer = Math.random() < 0.5;
    const tint = Math.random();
    // colour: round trees follow the season (blossom, greens, autumn colours); conifers take one of the greens
    const colour = conifer ? (tint < 0.25 ? "green2" : tint < 0.5 ? "green3" : "") : roundColour(tint);
    const cls = ["tree", conifer ? "conifer" : "", colour, Math.random() < 0.4 ? "far" : ""];
    const t = document.createElement("div");
    t.className = cls.filter(Boolean).join(" ");
    t.style.setProperty("--x", `${x.toFixed(1)}%`);
    t.style.setProperty("--h", `${Math.round(rand(12, 26))}px`);
    if (!conifer) t.dataset.tint = tint.toFixed(3); // kept so a season change can recolour the tree
    t.innerHTML = conifer ? SVG.conifer : SVG.round; // constant markup, no feed data
    track.insertBefore(t, home);
  }

  // Sky: either a sun or a moon somewhere along the top, plus 1-3 slowly drifting clouds (behind the trees)
  const NS = "http://www.w3.org/2000/svg";
  const sky = (cls, viewBox, inner, styles) => {
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("class", cls);
    s.setAttribute("viewBox", viewBox);
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = inner; // constant markup, no feed data
    Object.entries(styles).forEach(([k, v]) => s.style.setProperty(k, v));
    track.prepend(s);
    return s;
  };
  // Sun by day, moon by night (viewer's local time). Both are drawn and html[data-scene] picks which one
  // shows (the header sun/moon icon follows the same attribute). The body crosses the sky as the day or
  // night goes on, rising at the left and setting at the right (day 06:00-19:00, night 19:00-06:00).
  // Rechecked every minute, so an open page switches over at 06:00 and 19:00.
  const rays = Array.from({ length: 8 }, (_, i) => { const a = (i * Math.PI) / 4; return `M${(6 * Math.cos(a)).toFixed(1)} ${(6 * Math.sin(a)).toFixed(1)}L${(8.6 * Math.cos(a)).toFixed(1)} ${(8.6 * Math.sin(a)).toFixed(1)}`; }).join("");
  const sun = sky("sky-sun", "-9 -9 18 18", `<path class="ray" d="${rays}"/><circle r="4.2"/>`, { "--s": `${Math.round(rand(11, 15))}px` });
  const moon = sky("sky-moon", "-6 -6 12 12", '<path d="M2.2-5.2A5.6 5.6 0 1 0 5.4 2.6 4.4 4.4 0 0 1 2.2-5.2z"/>', { "--s": `${Math.round(rand(9, 12))}px` });
  const followClock = () => {
    const now = new Date();
    const hrs = now.getHours() + now.getMinutes() / 60;
    const isDay = hrs >= 6 && hrs < 19;
    const progress = isDay ? (hrs - 6) / 13 : ((hrs + 24 - 19) % 24) / 11;
    (isDay ? sun : moon).style.setProperty("--x", `${(6 + progress * 88).toFixed(1)}%`);
    document.documentElement.setAttribute("data-scene", isDay ? "sun" : "moon");
  };
  followClock();
  setInterval(followClock, 60000);
  const clouds = 1 + Math.floor(Math.random() * 3);
  for (let i = 0; i < clouds; i++) {
    sky("sky-cloud", "0 0 24 10", '<path d="M5 9.5h14.5a3.6 3.6 0 0 0 .4-7.2 4.6 4.6 0 0 0-8.6-.9A3.4 3.4 0 0 0 6.6 4 2.8 2.8 0 0 0 5 9.5z"/>',
      { "--x": `${rand(0, 92).toFixed(1)}%`, "--w": `${Math.round(rand(16, 28))}px`, "--y": `${rand(0, 5).toFixed(1)}px`,
        "--drift": `${Math.round(rand(10, 30)) * (Math.random() < 0.5 ? -1 : 1)}px`, "--dur": `${Math.round(rand(18, 40))}s` });
  }

  // Shrubs: a few low bushes in assorted colours, in front of the trees and behind the grass
  const pet1 = track.querySelector(".pet");
  const SHRUB = '<path d="M.6 9a3.4 3.4 0 0 1 2.9-5.3A4.4 4.4 0 0 1 11.4 2.4a3.5 3.5 0 0 1 4 6.6z"/>';
  const shrubs = 3 + Math.floor(Math.random() * 5); // 3-7
  for (let i = 0; i < shrubs; i++) {
    const s = document.createElementNS(NS, "svg");
    const w = Math.round(rand(8, 17));
    s.setAttribute("class", `shrub s${1 + Math.floor(Math.random() * 6)}${Math.random() < 0.35 ? " far" : ""}`);
    s.setAttribute("viewBox", "0 0 16 9");
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = SHRUB; // constant markup
    s.style.setProperty("--x", `${rand(1, 99).toFixed(1)}%`);
    s.style.setProperty("--w", `${w}px`);
    s.style.setProperty("--flip", Math.random() < 0.5 ? "-1" : "1");
    track.insertBefore(s, pet1);
  }

  // Grass: random tufts and patches along the ground line, in front of the trees but behind the dogs and runners
  const before = track.querySelector(".pet") || null;
  const patches = 5 + Math.floor(Math.random() * 6); // 5-10
  for (let i = 0; i < patches; i++) {
    const w = Math.round(rand(6, 36));
    const h = rand(3.5, 6.5);
    let d = "";
    for (let x = 0.8; x < w; x += rand(1.3, 2.6)) {
      const bh = h * rand(0.55, 1), lean = rand(-1.4, 1.4);
      d += `M${x.toFixed(1)} ${h.toFixed(1)}q${(lean * 0.3).toFixed(1)} ${(-bh * 0.6).toFixed(1)} ${lean.toFixed(1)} ${(-bh).toFixed(1)}`;
    }
    const g = document.createElementNS(NS, "svg");
    g.setAttribute("class", `grass g${1 + Math.floor(Math.random() * 3)}${Math.random() < 0.35 ? " far" : ""}`);
    g.setAttribute("viewBox", `0 0 ${w} ${h.toFixed(1)}`);
    g.setAttribute("aria-hidden", "true");
    g.style.setProperty("--x", `${rand(0, 100).toFixed(1)}%`);
    g.style.setProperty("--w", `${w}px`);
    g.style.setProperty("--h", `${h.toFixed(1)}px`);
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    g.appendChild(p);
    track.insertBefore(g, before);
  }

  // Rocks: small irregular stones of assorted sizes and colours, in front of the grass
  const rocks = 3 + Math.floor(Math.random() * 6); // 3-8
  for (let i = 0; i < rocks; i++) {
    const w = rand(3, 9);
    const h = w * rand(0.45, 0.75);
    // a lumpy dome: flat bottom, 5-7 random points over the top
    const n = 5 + Math.floor(Math.random() * 3);
    let d = `M0 ${h.toFixed(1)}`;
    for (let k = 0; k <= n; k++) {
      const a = Math.PI * (1 - k / n);
      d += `L${((w / 2) * (1 + Math.cos(a)) * rand(0.92, 1.0)).toFixed(1)} ${(h - h * Math.sin(a) * rand(0.75, 1.05)).toFixed(1)}`;
    }
    d += "Z";
    const r = document.createElementNS(NS, "svg");
    r.setAttribute("class", `rock r${1 + Math.floor(Math.random() * 5)}${Math.random() < 0.35 ? " far" : ""}`);
    r.setAttribute("viewBox", `0 0 ${w.toFixed(1)} ${h.toFixed(1)}`);
    r.setAttribute("aria-hidden", "true");
    r.style.setProperty("--x", `${rand(1, 99).toFixed(1)}%`);
    r.style.setProperty("--w", `${w.toFixed(1)}px`);
    r.style.setProperty("--h", `${h.toFixed(1)}px`);
    const rp = document.createElementNS(NS, "path");
    rp.setAttribute("d", d);
    r.appendChild(rp);
    track.insertBefore(r, pet1);
  }

  // Birds: 1-4 little flapping birds crossing the sky at their own speed, height and direction
  const firstTree = track.querySelector(".tree");
  const birds = 1 + Math.floor(Math.random() * 4);
  for (let i = 0; i < birds; i++) {
    const b = document.createElement("div");
    b.className = "bird";
    b.setAttribute("aria-hidden", "true");
    b.innerHTML = '<svg viewBox="0 0 10 4"><path d="M.5 3Q2.6.4 5 2.8 7.4.4 9.5 3"/></svg>'; // constant markup
    const dur = Math.round(rand(14, 32));
    b.style.setProperty("--y", `${rand(1, 11).toFixed(1)}px`);
    b.style.setProperty("--bw", `${Math.round(rand(5, 9))}px`);
    b.style.setProperty("--dur", `${dur}s`);
    b.style.setProperty("--delay", `${(-rand(0, dur)).toFixed(1)}s`); // already mid-flight on load
    b.style.setProperty("--dir", Math.random() < 0.5 ? "normal" : "reverse");
    b.style.setProperty("--flap", `${rand(0.22, 0.4).toFixed(2)}s`);
    track.insertBefore(b, firstTree);
  }

  // Seasonal extras, in front of the scenery: snow (winter), drifting blossom petals (spring), butterflies
  // by day and fireflies by night (summer), falling leaves (autumn). Butterflies reuse the birds' flight.
  home.dataset.tint = Math.random().toFixed(3);
  const SEASON_COLOURS = ["yellow", "brown", "orange", "red", "blossom", "blossom2", "blossom3", "blossom4", "green2", "green3"];
  // Ground-level extras (snow piles, wildflowers) sit in front of the grass but behind the dogs and runners
  const ground = (cls, viewBox, inner, styles) => {
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("class", cls);
    s.setAttribute("viewBox", viewBox);
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = inner; // generated shapes, no feed data
    Object.entries(styles).forEach(([k, v]) => s.style.setProperty(k, v));
    track.insertBefore(s, track.querySelector(".pet"));
  };
  // Winter: lumpy snow piles from small drifts to big mounds
  const snowPiles = () => {
    const n = 6 + Math.floor(Math.random() * 6); // 6-11
    for (let i = 0; i < n; i++) {
      const big = Math.random() < 0.3;
      const w = big ? rand(18, 34) : rand(5, 16);
      const h = w * rand(0.22, big ? 0.42 : 0.5);
      const bumps = 2 + Math.floor(w / 9);
      // a soft mound: flat base, a few rounded bumps over the top
      let d = `M0 ${h.toFixed(1)}`;
      for (let k = 0; k < bumps; k++) {
        const x1 = (w * (k + 0.5)) / bumps, x2 = (w * (k + 1)) / bumps;
        const peak = h * (1 - rand(0.65, 1) * Math.sin(Math.PI * (k + 0.5) / bumps));
        const end = k === bumps - 1 ? h : h * (1 - rand(0.45, 0.8) * Math.sin(Math.PI * (k + 1) / bumps));
        d += `Q${x1.toFixed(1)} ${(peak - h * 0.25).toFixed(1)} ${x2.toFixed(1)} ${end.toFixed(1)}`;
      }
      d += "Z";
      ground(`snowpile${!big && Math.random() < 0.35 ? " far" : ""}`, `0 0 ${w.toFixed(1)} ${h.toFixed(1)}`, `<path d="${d}"/>`,
        { "--x": `${rand(0, 100).toFixed(1)}%`, "--w": `${w.toFixed(1)}px`, "--h": `${h.toFixed(1)}px` });
    }
  };
  // Spring: little wildflowers on stems along the grass, in mixed colours
  const wildflowers = () => {
    const n = 12 + Math.floor(Math.random() * 10); // 12-21
    for (let i = 0; i < n; i++) {
      const h = rand(4, 7.5);
      const petals = Array.from({ length: 5 }, (_, k) => {
        const a = (k * 2 * Math.PI) / 5;
        return `<circle class="petals" cx="${(3 + 1.25 * Math.cos(a)).toFixed(2)}" cy="${(2.5 + 1.25 * Math.sin(a)).toFixed(2)}" r="1.05"/>`;
      }).join("");
      ground(`wildflower f${1 + Math.floor(Math.random() * 5)}${Math.random() < 0.35 ? " far" : ""}`, `0 0 6 ${(h + 2.5).toFixed(1)}`,
        `<path class="stem" d="M3 2.5V${(h + 2.5).toFixed(1)}"/>${petals}<circle class="centre" cx="3" cy="2.5" r=".75"/>`,
        { "--x": `${rand(1, 99).toFixed(1)}%`, "--h": `${(h + 2.5).toFixed(1)}px` });
    }
  };
  const fx = (cls, styles, html = "") => {
    const e = document.createElement("div");
    e.className = cls;
    e.setAttribute("aria-hidden", "true");
    if (html) e.innerHTML = html; // constant markup, no feed data
    Object.entries(styles).forEach(([k, v]) => e.style.setProperty(k, v));
    track.appendChild(e);
    return e;
  };
  const faller = (cls, n, size, durLo, durHi) => {
    for (let i = 0; i < n; i++) {
      const dur = rand(durLo, durHi);
      fx(`fall ${cls}`, { "--x": `${rand(0, 100).toFixed(1)}%`, "--sz": `${rand(size[0], size[1]).toFixed(1)}px`,
        "--dur": `${dur.toFixed(1)}s`, "--delay": `${(-rand(0, dur)).toFixed(1)}s`,
        "--sway": `${(rand(4, 14) * (Math.random() < 0.5 ? -1 : 1)).toFixed(1)}px`, "--spin": `${Math.round(rand(180, 540))}deg` });
    }
  };
  // (Re)paints the current season: round-tree colours from each tree's saved tint, then fresh extras
  const paintSeason = () => {
    track.querySelectorAll(".tree:not(.conifer)").forEach((t) => {
      t.classList.remove(...SEASON_COLOURS);
      const c = roundColour(parseFloat(t.dataset.tint ?? Math.random()));
      if (c) t.classList.add(c);
    });
    track.querySelectorAll(".fall, .butterfly, .firefly, .snowpile, .wildflower").forEach((e) => e.remove());
    if (season === "winter") { snowPiles(); faller("snow", 18 + Math.floor(Math.random() * 10), [1.6, 3.2], 5, 11); }
    if (season === "spring") { wildflowers(); faller("petal", 9 + Math.floor(Math.random() * 6), [2.4, 3.6], 7, 13); }
    if (season === "autumn") faller("leaf", 7 + Math.floor(Math.random() * 5), [3.2, 4.6], 6, 11);
    if (season === "summer") {
      const WINGS = '<svg viewBox="0 0 10 8"><path class="wing" d="M5 4C3.6 .4.6.2.6 2.4.6 4.2 2.6 4.6 5 4Zm0 0C6.4.4 9.4.2 9.4 2.4 9.4 4.2 7.4 4.6 5 4ZM5 4C3.8 5 1.8 7.4 3.2 7.6 4.2 7.8 4.8 5.6 5 4Zm0 0C6.2 5 8.2 7.4 6.8 7.6 5.8 7.8 5.2 5.6 5 4Z"/></svg>';
      const butterflies = 2 + Math.floor(Math.random() * 2);
      for (let i = 0; i < butterflies; i++) {
        const dur = Math.round(rand(26, 44));
        fx(`bird butterfly b${1 + (i % 3)}`, { "--y": `${rand(13, 22).toFixed(1)}px`, "--bw": `${Math.round(rand(6, 8))}px`,
          "--dur": `${dur}s`, "--delay": `${(-rand(0, dur)).toFixed(1)}s`, "--dir": Math.random() < 0.5 ? "normal" : "reverse",
          "--flap": `${rand(0.12, 0.2).toFixed(2)}s` }, WINGS);
      }
      for (let i = 0; i < 7; i++) {
        fx("firefly", { "--x": `${rand(2, 98).toFixed(1)}%`, "--y": `${rand(8, 26).toFixed(1)}px`,
          "--dur": `${rand(2.2, 4.2).toFixed(1)}s`, "--delay": `${(-rand(0, 4)).toFixed(1)}s`,
          "--drift": `${(rand(4, 12) * (Math.random() < 0.5 ? -1 : 1)).toFixed(1)}px` });
      }
    }
  };
  paintSeason();
  // Hidden season switch: clicking the sun or moon steps winter -> spring -> summer -> autumn; four clicks
  // come back to the real season. The override lasts for this tab only (sessionStorage, read in <head>).
  const SEASONS = ["winter", "spring", "summer", "autumn"];
  const realSeason = SEASONS[Math.floor(((new Date().getMonth() + 1) % 12) / 3)];
  const cycleSeason = () => {
    season = SEASONS[(SEASONS.indexOf(season) + 1) % SEASONS.length];
    document.documentElement.dataset.season = season;
    try {
      if (season === realSeason) sessionStorage.removeItem("ind.season");
      else sessionStorage.setItem("ind.season", season);
    } catch { /* storage blocked: the change still applies until reload */ }
    paintSeason();
  };
  sun.addEventListener("click", cycleSeason);
  moon.addEventListener("click", cycleSeason);

  // ---- Dogs: each picks a random tree to pee on, the grey dog on the way right and the pup on the way back
  // left, from any tree not too near either end (those trees are kept visible on phones too). The grey dog's tree is
  // kept left of ~62% because it jumps at 30% of the lap at a fixed spot (~70% across).
  const dog = track.querySelector(".pet:not(.pup)");
  const pup = track.querySelector(".pet.pup");
  // every tree, including the fixed one in the middle (no inline --x: CSS puts it at 50%)
  const allTrees = [...track.querySelectorAll(".tree")].map((t) => ({ t, x: parseFloat(t.style.getPropertyValue("--x")) || 50 }));
  if (!dog || !pup || !allTrees.length) return;
  const pick = (list) => list[Math.floor(Math.random() * list.length)];
  const poolFor = (lo, hi) => {
    const inRange = allTrees.filter((o) => o.x >= lo && o.x <= hi);
    const list = inRange.length ? inRange : allTrees;
    list.forEach((o) => o.t.classList.remove("far")); // a tree a dog can pick must be there on phones too
    return [...list].sort((p, q) => p.x - q.x);
  };
  const POOLS = { dog: poolFor(12, 62), pup: poolFor(12, 88) };
  const f2 = (n) => +n.toFixed(2);
  const nods = (from, to) => { let s = ""; for (let p = from, up = true; p < to; p += 0.4, up = !up) s += `${p.toFixed(1)}% { transform: rotate(${up ? 62 : 72}deg); } `; return s; };
  const dogStyle = document.createElement("style");
  document.head.appendChild(dogStyle);
  let chosen = {};
  // Picks both dogs' trees and writes their keyframes; returns when each one starts peeing (% of the lap)
  const pickTrees = () => {
    chosen = { dog: pick(POOLS.dog), pup: pick(POOLS.pup) };
    // grey dog: steady pace from the left (~2%) to its jump spot (~70%) by 30% of the lap, with a 7% stop
    const dx = Math.min(62, Math.max(12, chosen.dog.x));
    const a1 = f2(Math.max(3, ((dx - 2) / 68) * 23)), b1 = f2(a1 + 7), p1 = f2(a1 + 2.5);
    // pup: runner turns at 46% and is back at the left by 86%: the pup runs left 46-84% with a 6% pee stop
    const x = Math.min(88, Math.max(12, chosen.pup.x));
    const a = f2(46 + 32 * (100 - x) / 100), b = f2(a + 6);
    dogStyle.textContent = `
@keyframes pet-pace {
  0% { left: 24px; transform: scaleX(1); }
  ${a1}%, ${b1}% { left: calc(${dx}% + 1px); transform: scaleX(1); }
  30% { left: calc(71.43% - 17.43px); transform: scaleX(1); }
  38%, 45.99% { left: calc(100% - 42px); transform: scaleX(1); }
  46% { left: calc(100% - 42px); transform: scaleX(-1); }
  86%, 99.99% { left: 24px; transform: scaleX(-1); }
  100% { left: 24px; transform: scaleX(1); }
}
@keyframes pet-show-run { 0% { visibility: visible; } ${a1}% { visibility: hidden; } ${b1}% { visibility: visible; } 38% { visibility: hidden; } 46% { visibility: visible; } 86% { visibility: hidden; } }
@keyframes pet-show-stand { 0% { visibility: hidden; } ${a1}% { visibility: visible; } ${p1}% { visibility: hidden; } 38% { visibility: visible; } 46% { visibility: hidden; } 86% { visibility: visible; } }
@keyframes pet-show-pee { 0% { visibility: hidden; } ${p1}% { visibility: visible; } ${b1}% { visibility: hidden; } }
@keyframes pet-sniff { 0%, ${a1}% { transform: rotate(0deg); } ${nods(a1 + 0.3, a1 + 2.3)} ${f2(a1 + 2.4)}%, 39% { transform: rotate(0deg); } ${nods(39.5, 45)} 45.5%, 96% { transform: rotate(0deg); } ${nods(96.5, 99)} 99.7%, 100% { transform: rotate(0deg); } }
@keyframes pup-pace {
  0% { left: 4px; transform: scaleX(1); }
  36%, 45.99% { left: calc(100% - 60px); transform: scaleX(1); }
  46% { left: calc(100% - 60px); transform: scaleX(-1); }
  ${a}%, ${b}% { left: calc(${x}% - 12px); transform: scaleX(-1); }
  84%, 99.99% { left: 4px; transform: scaleX(-1); }
  100% { left: 4px; transform: scaleX(1); }
}
@keyframes pup-show-run { 0% { visibility: visible; } 36% { visibility: hidden; } 46% { visibility: visible; } ${a}% { visibility: hidden; } ${b}% { visibility: visible; } 84% { visibility: hidden; } }
@keyframes pup-show-stand { 0% { visibility: hidden; } 36% { visibility: visible; } 46% { visibility: hidden; } ${a}% { visibility: visible; } ${f2(a + 1)}% { visibility: hidden; } ${f2(b - 0.5)}% { visibility: visible; } ${b}% { visibility: hidden; } 84% { visibility: visible; } }
@keyframes pup-show-pee { 0% { visibility: hidden; } ${f2(a + 1)}% { visibility: visible; } ${f2(b - 0.5)}% { visibility: hidden; } }
@keyframes pup-sniff { 0%, 36.8% { transform: rotate(0deg); } ${nods(37, 44.6)} 45%, 85.8% { transform: rotate(0deg); } ${nods(86, 98)} 98.6%, 100% { transform: rotate(0deg); } }`;
    return { dog: p1, pup: f2(a + 1) };
  };
  let peeAt = pickTrees();
  pup.classList.add("ready");

  // ---- Hidden dice game (dice icon right of Tux): bet a treat on which tree a dog will pee on. Treats are
  // pretend points saved in this browser (ind.treats). While the window is open every lap is a round: at the
  // lap start the dogs pick new trees and the current picks are locked in; a lost bet costs 1 treat and a
  // correct pick pays the odds (one tree out of N wins N-1 treats). At 0 treats it's game over until "Play
  // again". Trees are counted left to right; no numbers are drawn in the scenery.
  const diceBtn = document.getElementById("dice-toggle");
  const wrap = diceBtn && diceBtn.closest(".updated-wrap");
  if (!diceBtn || !wrap) return;
  const LAP = 16000, DOG_DELAY = 15500; // ms: lap length, and the grey dog's head start (animation-delay -15.5s)
  const NAMES = { dog: "grey dog", pup: "brown pup" };
  // trees 1..N = every tree you can see, left to right (some faint ones are hidden on phones); the ones a dog
  // never visits (near either end) are greyed out in its row
  const visibleTrees = () => allTrees.filter((o) => getComputedStyle(o.t).display !== "none").sort((p, q) => p.x - q.x);
  const numOf = (o) => visibleTrees().indexOf(o) + 1;
  const getTreats = () => { try { const v = JSON.parse(localStorage.getItem("ind.treats") || "10"); return Number.isFinite(v) ? v : 10; } catch { return 10; } };
  const setTreats = (v) => { try { localStorage.setItem("ind.treats", JSON.stringify(v)); } catch { /* not saved */ } };
  // picks: the tree bet on for each dog (null = no bet on that dog)
  // picks: the trees chosen for the next round (kept round to round); locked: the bets of the round being
  // watched; net/rounds: running total since the page loaded
  const bet = { picks: { dog: null, pup: null }, locked: null, lap: null, round: 0, results: [], net: 0, rounds: 0 };
  const make = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const pop = make("div", "dice-pop");
  pop.hidden = true;
  pop.setAttribute("role", "dialog");
  pop.setAttribute("aria-label", "Dog betting");
  // a small floating window: fixed on screen, dragged by its title bar, closed with its X, the dice or Escape.
  // It lives in <body> so the header's own layering can't clip it or hold it behind the page.
  document.body.appendChild(pop);
  const plural = (n) => `${n} ${Math.abs(n) === 1 ? "treat" : "treats"}`;

  const sceneOn = () => !document.documentElement.classList.contains("scene-off");
  // Where the window sits: under the dice the first time, then wherever it was dragged to (kept for this tab).
  // Always kept inside the screen with an 8px margin, title bar reachable.
  let pos = null;
  try { pos = JSON.parse(sessionStorage.getItem("ind.dicePos") || "null"); } catch { /* none saved */ }
  const clampPos = (l, t) => {
    const vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight;
    return { l: Math.round(Math.min(Math.max(8, l), Math.max(8, vw - pop.offsetWidth - 8))),
      t: Math.round(Math.min(Math.max(8, t), Math.max(8, vh - 44))) };
  };
  const place = () => {
    if (pop.hidden) return;
    let p = pos;
    if (!p) { const d = diceBtn.getBoundingClientRect(); p = { l: d.right - pop.offsetWidth, t: d.bottom + 8 }; }
    const c = clampPos(p.l, p.t);
    pop.style.left = `${c.l}px`;
    pop.style.top = `${c.t}px`;
  };
  pop.addEventListener("pointerdown", (e) => {
    if (!e.target.closest(".dice-bar") || e.target.closest(".dice-close") || e.button !== 0) return;
    const r = pop.getBoundingClientRect(), dx = e.clientX - r.left, dy = e.clientY - r.top;
    pop.classList.add("dragging");
    pop.setPointerCapture(e.pointerId);
    const move = (ev) => {
      pos = clampPos(ev.clientX - dx, ev.clientY - dy);
      pop.style.left = `${pos.l}px`;
      pop.style.top = `${pos.t}px`;
    };
    const up = () => {
      pop.classList.remove("dragging");
      pop.removeEventListener("pointermove", move);
      pop.removeEventListener("pointerup", up);
      pop.removeEventListener("pointercancel", up);
      try { sessionStorage.setItem("ind.dicePos", JSON.stringify(pos)); } catch { /* not kept */ }
    };
    pop.addEventListener("pointermove", move);
    pop.addEventListener("pointerup", up);
    pop.addEventListener("pointercancel", up);
    e.preventDefault();
  });
  // the lap clock: the pup's run (16 s, no delay) marks lap starts without restarting anything
  const lapTime = () => {
    const an = document.getAnimations().find((x) => x.animationName === "pup-pace");
    return an && an.currentTime != null ? Number(an.currentTime) : null;
  };
  const name = (k) => NAMES[k][0].toUpperCase() + NAMES[k].slice(1);
  const signed = (n) => `${n > 0 ? "+" : ""}${n}`;
  let statusEl = null;
  const statusText = () => {
    if (bet.locked) {
      const on = Object.entries(bet.locked).map(([k, o]) => `${NAMES[k]} on tree ${numOf(o)}`).join(", ");
      return `Round ${bet.round}: ${on}. Watching the dogs...`;
    }
    const t = lapTime();
    const secs = t === null ? "" : ` in ${Math.max(1, Math.ceil((LAP - (t % LAP)) / 1000))}s`;
    return ["dog", "pup"].some((k) => bet.picks[k]) ? `Next round${secs}: your picks go in when the dogs set off.`
      : `Next round${secs}. Pick a tree to join in.`;
  };
  const appendResults = () => {
    bet.results.forEach((r) => pop.appendChild(make("p", `dice-result ${r.win ? "win" : "loss"}`, r.text)));
    if (bet.rounds) pop.appendChild(make("p", "dice-note dice-total", `Total: ${signed(bet.net)} over ${bet.rounds} ${bet.rounds === 1 ? "round" : "rounds"}.`));
  };
  // the trees picked in the window glow in that dog's colour in the scenery (only while the window is open)
  const markTrees = () => {
    allTrees.forEach((o) => {
      o.t.classList.toggle("bet-dog", !pop.hidden && bet.picks.dog === o);
      o.t.classList.toggle("bet-pup", !pop.hidden && bet.picks.pup === o);
    });
  };
  const render = () => {
    pop.replaceChildren();
    statusEl = null;
    markTrees();
    const bar = make("div", "dice-bar");
    bar.title = "Drag to move";
    bar.appendChild(make("span", "dice-title", "Who let the dogs out?"));
    const close = make("button", "dice-close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", () => open(false));
    bar.appendChild(close);
    pop.appendChild(bar);
    if (getTreats() <= 0) {
      pop.appendChild(make("p", "dice-over", "Game over! The dogs got all your treats."));
      appendResults();
      const again = make("button", "dice-go", "Play again with 10 treats");
      again.type = "button";
      again.addEventListener("click", () => {
        setTreats(10);
        Object.assign(bet, { picks: { dog: null, pup: null }, results: [], net: 0, rounds: 0, round: 0 });
        render();
      });
      pop.appendChild(again);
      place();
      return;
    }
    pop.appendChild(make("p", "dice-note", "Pick the tree you think each dog will pee on: one dog or both. Trees are numbered left to right. A new round starts every time the dogs set off."));
    for (const k of ["dog", "pup"]) {
      const pool = POOLS[k];
      const row = make("div", `dice-row dice-dogrow dice-${k}`);
      const label = make("span", "dice-label");
      label.append(make("i", "dice-swatch"), name(k));
      row.appendChild(label);
      const trees = make("span", "dice-trees");
      visibleTrees().forEach((o) => {
        const can = pool.includes(o);
        const b = make("button", "dice-opt dice-tree", String(numOf(o)));
        b.type = "button";
        b.setAttribute("aria-pressed", String(bet.picks[k] === o));
        b.setAttribute("aria-label", `${NAMES[k]}: tree ${numOf(o)}`);
        b.disabled = !can;
        b.title = can ? (bet.picks[k] === o ? "Click again to take this bet back" : `Bet that the ${NAMES[k]} picks tree ${numOf(o)}`)
          : `The ${NAMES[k]} never goes to this tree`;
        b.addEventListener("click", () => {
          bet.picks[k] = bet.picks[k] === o ? null : o; // click the picked tree again to take the bet back
          render();
        });
        trees.appendChild(b);
      });
      row.appendChild(trees);
      row.appendChild(make("span", "dice-pays", `earns ${plural(pool.length - 1)}`));
      pop.appendChild(row);
    }
    pop.appendChild(make("p", "dice-note", `Each lost bet costs 1 treat. You have ${plural(getTreats())}.`));
    statusEl = make("p", "dice-status", statusText());
    pop.appendChild(statusEl);
    appendResults();
    place();
  };
  // rounds: one per lap while the window is open
  let lapTimer = 0, settleTimer = 0, tickTimer = 0;
  const settle = () => {
    const locked = bet.locked;
    bet.locked = null;
    if (!locked) return;
    let change = 0;
    bet.results = Object.entries(locked).map(([k, mine]) => {
      const got = chosen[k], win = got === mine, pays = POOLS[k].length - 1;
      change += win ? pays : -1;
      return { win, text: win ? `${name(k)} picked tree ${numOf(got)}: you win ${plural(pays)}!` : `${name(k)} picked tree ${numOf(got)}, not ${numOf(mine)}: you lose 1 treat.` };
    });
    const now = Math.max(0, getTreats() + change);
    setTreats(now);
    bet.net += change;
    bet.rounds += 1;
    bet.results.push({ win: change > 0, text: `${signed(change)} this round. You have ${plural(now)}.` });
    if (!pop.hidden) render();
  };
  const startRound = (ph) => {
    // new trees at the lap start: both dogs are on the fixed part of their path then, so nothing jumps
    peeAt = pickTrees();
    const ks = ["dog", "pup"].filter((k) => bet.picks[k]);
    if (getTreats() <= 0 || !ks.length) { render(); return; }
    bet.round += 1;
    bet.locked = Object.fromEntries(ks.map((k) => [k, bet.picks[k]]));
    // settle once the last dog bet on has peed (the grey dog runs 15.5 s ahead of the lap start)
    const when = { dog: ((peeAt.dog / 100) * LAP - DOG_DELAY + LAP) % LAP, pup: (peeAt.pup / 100) * LAP };
    clearTimeout(settleTimer);
    settleTimer = setTimeout(settle, Math.max(...ks.map((k) => when[k])) + 700 - ph);
    render();
  };
  const schedule = () => {
    clearTimeout(lapTimer);
    const t = lapTime();
    if (t === null) { lapTimer = setTimeout(schedule, 1000); return; }
    const lap = Math.floor(t / LAP), ph = t % LAP;
    if (ph < 900 && lap !== bet.lap) { bet.lap = lap; startRound(ph); }
    lapTimer = setTimeout(schedule, LAP - ph + 30);
  };
  // no hints: with the animation on the dice has no tooltip; with it off it only says the dogs are asleep
  // and won't open
  const syncDice = () => {
    if (sceneOn()) diceBtn.removeAttribute("title"); else diceBtn.title = "The dogs are asleep.";
    if (!sceneOn() && !pop.hidden) open(false);
  };
  const open = (on) => {
    if (on && !sceneOn()) return;
    pop.hidden = !on;
    diceBtn.setAttribute("aria-expanded", String(on));
    clearTimeout(lapTimer);
    clearTimeout(settleTimer);
    clearInterval(tickTimer);
    bet.locked = null; // closing calls off a round still being watched: no treats change
    if (!on) { markTrees(); return; }
    render();
    schedule();
    tickTimer = setInterval(() => { if (statusEl) statusEl.textContent = statusText(); }, 500);
  };
  diceBtn.setAttribute("aria-expanded", "false");
  diceBtn.addEventListener("click", (e) => { e.stopPropagation(); open(pop.hidden); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !pop.hidden) open(false); });
  window.addEventListener("resize", place);
  // the stick-figure toggle changes whether there is anything to watch
  new MutationObserver(syncDice).observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  syncDice();
})();
