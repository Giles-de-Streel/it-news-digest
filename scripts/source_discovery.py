"""Suggest outlets to add as sources: sites that link aggregators (Hacker News, Lobsters, Techmeme)
point to often but sources.json doesn't cover yet.

Sources opt in with "discover" in sources.json: "item" counts the item's own link (Hacker News,
Lobsters), "summary_link" counts the first outside link in the item's description (Techmeme, whose
item link is its own permalink). Each run records those links per site, keeps the last WINDOW_DAYS
days, and checks a few of the most-linked sites each run. Only sites that are free to read are
suggested: known paywalled outlets are skipped outright, and for the rest the latest linked
article is fetched and must not carry the schema.org paywall marker ("isAccessibleForFree": false)
that publishers add for search engines. A site whose article can't be read stays unlisted. Free
sites then get an RSS/Atom feed lookup. Nothing is added to sources.json automatically; the
Sources tab lists the candidates for a person to review.

Output: data/source_candidates.json
"""
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

WINDOW_DAYS = 30
MIN_MENTIONS = 3          # links in the window before a site is listed and its feed looked up
FEED_CHECKS_PER_RUN = 5   # keeps each hourly run quick and light on the sites
RECHECK_DAYS = 14         # look again for a feed on sites where none was found
EXAMPLES = 3

# Platforms and link hosts rather than outlets
IGNORE = {
    "github.com", "githubusercontent.com", "gitlab.com", "codeberg.org", "sr.ht",
    "youtube.com", "youtu.be", "vimeo.com", "twitter.com", "x.com", "bsky.app", "threads.net",
    "facebook.com", "instagram.com", "linkedin.com", "reddit.com", "redd.it", "tiktok.com",
    "news.ycombinator.com", "ycombinator.com", "lobste.rs", "techmeme.com", "slashdot.org",
    "wikipedia.org", "archive.org", "archive.ph", "archive.is", "google.com", "goo.gl",
    "docs.google.com", "drive.google.com", "apple.com", "apps.apple.com", "play.google.com",
    "arxiv.org", "doi.org", "pdfs.semanticscholar.org", "mastodon.social", "t.co", "bit.ly",
    "feedburner.com", "imgur.com", "dropbox.com", "notion.site", "tangled.org", "stackexchange.com",
}
# Reviewed on the Sources tab and turned down (not IT news, too consumer-focused, or no usable feed);
# never suggested again. Note the reason so a later review doesn't redo the work.
DECLINED = {
    "engadget.com": "consumer gadgets and entertainment",
    "techspot.com": "mostly consumer/gaming news (like Neowin, TechPowerUp)",
    "electrek.co": "electric vehicles",
    "nypost.com": "general tabloid news",
    "yahoo.com": "finance and general news, no feed found",
    "lesswrong.com": "AI-safety forum essays, not news",
    "longreads.com": "general long-form journalism",
    "quantamagazine.org": "science, not IT",
    "cornell.edu": "university research news, mostly non-IT, no feed found",
    "faa.gov": "air traffic status pages, no feed",
    "jefftk.com": "personal blog on mixed, mostly non-IT topics",
    "homeip.net": "retro computing history blog (dfarq.homeip.net), home page times out",
    "artificialanalysis.ai": "AI benchmark site, no feed",
    "ign.com": "consumer gaming and entertainment news (Game development covers the industry side)",
    "andros.dev": "personal hobby blog, about one post a month on mixed topics",
    # Reviewed 2026-11-23
    "mit.edu": "links spread across unrelated subdomains (math, OCW, CSAIL papers), no single news feed",
    "phys.org": "general science news, not IT",
    "kottke.org": "general culture blog",
    "lithub.com": "literature",
    "umich.edu": "law school repository",
    "colossus.com": "investor interviews, one feed item",
    "claude.ai": "product pages, 403 to scripts",
    "borretti.me": "personal essays, mostly non-IT",
    "computer.rip": "computing-history essays, occasional",
    "linebender.org": "niche Rust GUI project blog",
    "alperenkeles.com": "personal testing/verification essays, no feed",
    "pwn.ai": "vulnerability research, no feed (posts reach the digest via Hacker News and Lobsters)",
    "thinkingmachines.ai": "AI lab news, no feed (releases reach the digest via Techmeme and Hacker News)",
    # Reviewed 2026-12-07
    "horizon3.ai": "was a source until 2026-12-07; feed returns 403 to GitHub runners since 2026-12-04",
    "tech.eu": "European startup and funding news; feed works from a workstation but returns 403 to GitHub runners",
    "micjm.com": "personal commentary on AI models, opinion more than news",
    "geohot.github.io": "personal opinion blog, no feed found",
    "adventofcode.com": "yearly puzzle event, no feed",
    "alphaxiv.org": "preprint pages, no feed",
    "chosun.com": "Korean business daily, English pages have no feed",
    "cirg.org": "a single statement page, no feed",
    "consumerrights.wiki": "wiki pages, no feed",
    "contextgeneric.dev": "niche Rust project blog, no feed",
    "coredump.cx": "electronics and maths hobby essays, mostly non-IT",
    "darlinghq.org": "niche project blog (macOS compatibility layer), a few posts a year",
    "deuxfleurs.fr": "project blogs spread across subdomains (Garage, Aerogramme)",
    "dwarkesh.com": "podcast interviews, not news",
    "healeycodes.com": "hobby programming projects (games, puzzles)",
    "itch.io": "individual game pages, no news feed",
    "kadoa.com": "company data-insight marketing pages, no feed",
    "klauria.tech": "personal blog on mixed maths, art and graphics topics",
    "microsoft.ai": "Microsoft AI news, feed is empty (releases reach the digest via Techmeme and Hacker News)",
    "publicdomainreview.org": "art and history essays, not IT",
    "simpleflying.com": "aviation news, not IT",
    "stanford.edu": "links spread across unrelated subdomains, no single news feed",
    "usenix.org": "conference papers, no news feed",
    "worksinprogress.co": "general long-form essays, not IT",
    "worksinprogress.news": "general long-form essays, not IT",
    "xetera.dev": "personal blog on mixed topics",
    "yogthos.net": "niche Clojure blog",
    # Reviewed 2026-12-15
    "cmu.edu": "university news, mostly old papers linked from HN",
    "columbia.edu": "university math pages and PDFs, not IT news",
    "openrouter.ai": "AI model marketplace, no feed",
    "aisi.gov.uk": "UK AI Security Institute, no feed (/feed, /rss.xml, /blog/rss.xml all 404)",
    "ambrook.com": "agriculture magazine, not IT",
    "ashbyhq.com": "job postings (YC hiring ads)",
    "asteriskmag.com": "general long-form essays, not IT",
    "gwern.net": "long essays and PDFs on mixed topics, no feed",
    "iacr.org": "cryptography preprint firehose (ePrint), papers rather than news",
    "maccus.fr": "rewrites of other outlets' headlines",
    "washingtonsun.com": "rewrites of other outlets' headlines",
    "msn.com": "syndicates other outlets' articles",
    "macrumors.com": "Apple rumors and consumer news; 9to5Mac already covers Apple",
    "notebookcheck.net": "consumer device reviews and deals",
    "pewresearch.org": "feed covers all Pew research (religion, politics), mostly not IT",
    "plover.com": "personal blog on mixed, mostly math topics",
    "techfundingnews.com": "startup funding rounds",
    "ventureburn.com": "startup funding rounds",
    "thedrive.com": "car news",
    # Reviewed 2026-12-18
    "carette.xyz": "personal blog on mixed topics",
    "hexagonmath.org": "maths preprint firehose, papers rather than news",
    "maths.org": "maths magazine, not IT; rarely updated",
    "meta.ai": "product site, no feed found; Meta Engineering is already a source",
    "usatoday.com": "general news, no working tech feed found",
    "platformengineering.org": "was a source; its RSS feed was removed in Dec 2026",
    "workers.dev": "shared host (see MULTI_TENANT); this drops the old combined entry, subdomains still count",
    # Reviewed 2026-12-22
    "entrackr.com": "Indian startup funding news",
    "comentr.com": "one-off personal posts, no working feed",
    "openwrt.org": "no news feed; the GitHub releases feed has bare version numbers as titles",
    "theconversation.com": "general-interest essays; its technology feed is mostly not IT",
    "techdirt.com": "mostly opinion, copyright and politics; EFF and Tech Policy Press cover tech policy",
}
# Outlets with a paywall or registration wall on most articles; never suggested or checked
PAYWALLED = {
    "ft.com", "wsj.com", "bloomberg.com", "nytimes.com", "washingtonpost.com", "economist.com",
    "theinformation.com", "barrons.com", "businessinsider.com", "theathletic.com", "newyorker.com",
    "theatlantic.com", "wired.com", "reuters.com", "theverge.com", "fortune.com", "hbr.org",
    "technologyreview.com", "stratechery.com", "nymag.com", "latimes.com", "bostonglobe.com", "telegraph.co.uk",
    "thetimes.co.uk", "thetimes.com", "nikkei.com", "scmp.com", "puck.news", "foreignpolicy.com",
    "newscientist.com", "nature.com", "science.org", "japantimes.co.jp", "afr.com", "theaustralian.com.au",
}
PAYWALL_MARKER = re.compile(r'"isAccessibleForFree"\s*:\s*"?false', re.I)
# Shared hosts where each subdomain is its own site
MULTI_TENANT = (
    "substack.com", "medium.com", "github.io", "gitlab.io", "blogspot.com", "wordpress.com",
    "bearblog.dev", "micro.blog", "tumblr.com", "ghost.io", "netlify.app", "vercel.app",
    "pages.dev", "neocities.org", "svbtle.com", "hashnode.dev", "dev.to", "workers.dev",
)
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or"}
# One outlet under several registrable domains: every alias counts as the canonical site, so a source
# filed under one of them (e.g. BBC Technology: site bbc.com, feed bbci.co.uk) covers links to the others.
DOMAIN_ALIASES = {
    "bbc.co.uk": "bbc.com",
    "bbci.co.uk": "bbc.com",
}
FEED_PATHS = ("/feed", "/rss.xml", "/feed.xml", "/atom.xml", "/index.xml")


def site_key(url):
    """The site a link belongs to: its registrable domain, or the full host on shared hosts."""
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    if not host or re.fullmatch(r"[\d.]+|\[.*\]", host):
        return ""
    if host.endswith(MULTI_TENANT):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        key = ".".join(labels[-3:])  # e.g. bbc.co.uk
    else:
        key = ".".join(labels[-2:])
    return DOMAIN_ALIASES.get(key, key)


class _Links(HTMLParser):
    def __init__(self, want):
        super().__init__()
        self.want, self.found = want, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self.want == "a" and tag == "a" and a.get("href"):
            self.found.append(a["href"])
        elif (self.want == "feed" and tag == "link" and "alternate" in (a.get("rel") or "").lower()
              and re.search(r"(rss|atom)\+xml", a.get("type") or "", re.I) and a.get("href")):
            self.found.append(a["href"])


def first_outside_link(summary_html, own_url):
    """The first link in an item's description that points away from the aggregator itself."""
    p = _Links("a")
    try:
        p.feed(summary_html or "")
    except Exception:
        return None
    own = site_key(own_url)
    return next((h for h in p.found if h.startswith("http") and site_key(h) != own), None)


def _get(url, user_agent, accept, limit=600_000):
    req = Request(url, headers={"User-Agent": user_agent, "Accept": accept})
    with urlopen(req, timeout=10) as resp:
        return resp.geturl(), resp.read(limit)


def find_feed(home, user_agent, robots_allows, parse_feed):
    """Look for a working RSS/Atom feed: the home page's <link rel="alternate">, then common paths.
    Returns {"url", "items"} or {"error"}."""
    tried = []
    try:
        if not robots_allows(home, user_agent):
            return {"error": "robots.txt disallows the home page"}
        final, page = _get(home, user_agent, "text/html")
        p = _Links("feed")
        p.feed(page.decode("utf-8", "replace"))
        tried = [urljoin(final, h) for h in p.found[:2]]
    except Exception as exc:
        return {"error": f"Home page: {type(exc).__name__}: {str(exc)[:120]}"}
    base = f"{urlsplit(final).scheme}://{urlsplit(final).netloc}"
    for url in tried + [base + path for path in FEED_PATHS if base + path not in tried]:
        try:
            if not robots_allows(url, user_agent):
                continue
            _, data = _get(url, user_agent, "application/rss+xml, application/atom+xml, application/xml;q=0.9")
            items = parse_feed(data)
            if items:
                return {"url": url, "items": len(items)}
        except Exception:
            continue
    return {"error": "No working RSS/Atom feed found"}


def check_access(url, user_agent, robots_allows):
    """"free", "paywalled", or "unknown: <why>" for one article page."""
    try:
        if not robots_allows(url, user_agent):
            return "unknown: robots.txt disallows the article"
        _, page = _get(url, user_agent, "text/html", limit=1_500_000)
    except Exception as exc:
        return f"unknown: article {type(exc).__name__}: {str(exc)[:100]}"
    return "paywalled" if PAYWALL_MARKER.search(page.decode("utf-8", "replace")) else "free"


def check_site(c, user_agent, robots_allows, parse_feed):
    """Paywall check on the latest linked article; a feed lookup only for free sites."""
    out = {"access": check_access(c["examples"][0]["url"], user_agent, robots_allows) if c["examples"] else "unknown: no example"}
    if out["access"] == "free" and not (c.get("feed") or {}).get("url"):
        out["feed"] = find_feed(c["home"], user_agent, robots_allows, parse_feed)
    return out


def update(path, sources, results, user_agent, robots_allows, parse_feed):
    """Record this run's aggregator links, prune old ones, look up feeds, write the candidates file.
    Returns a one-line note for the run log."""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    cands = {c["key"]: c for c in state.get("candidates", [])}
    known = {site_key(u) for s in sources for u in (s.get("site", ""), s.get("url", "")) if u}
    today = date.today().isoformat()

    for source, found, _error in results:
        if not source.get("discover"):
            continue
        for it in found:
            link = it.pop("_outlink", None) if source["discover"] == "summary_link" else it["url"]
            key = site_key(link or "")
            if not key or key in IGNORE or key in PAYWALLED or key in DECLINED or key in known:
                continue
            c = cands.setdefault(key, {"key": key, "mentions": [], "examples": []})
            mid = hashlib.sha1(link.encode()).hexdigest()[:12]
            if any(m[0] == mid for m in c["mentions"]):
                continue
            c["mentions"].append([mid, today, source["name"]])
            c["home"] = f"{urlsplit(link).scheme}://{urlsplit(link).netloc}/"
            c["examples"] = ([{"title": it["title"], "url": link, "date": today, "via": source["name"]}]
                             + c["examples"])[:EXAMPLES]
    for source, found, _error in results:  # never store the helper field in day files
        for it in found:
            it.pop("_outlink", None)

    oldest = (date.today() - timedelta(days=WINDOW_DAYS)).isoformat()
    for key in list(cands):
        c = cands[key]
        c["mentions"] = [m for m in c["mentions"] if m[1] >= oldest]
        c["examples"] = [e for e in c["examples"] if e["date"] >= oldest]
        # aged out, added (also under an alias, e.g. an old "bbc.co.uk" entry once bbc.com is a source),
        # or now listed as paywalled, declined or ignored
        if (not c["mentions"] or site_key(f"https://{key}/") in known
                or key in PAYWALLED or key in DECLINED or key in IGNORE):
            del cands[key]

    recheck = (date.today() - timedelta(days=RECHECK_DAYS)).isoformat()

    def needs_check(c):
        access = c.get("access") or ""
        if len(c["mentions"]) < MIN_MENTIONS or access == "paywalled":
            return False
        if not access:
            return True  # never checked
        last = c.get("checked") or ""
        if access.startswith("unknown"):
            return last < recheck
        return not (c.get("feed") or {}).get("url") and last < recheck  # free, no feed found yet
    due = sorted(filter(needs_check, cands.values()), key=lambda c: -len(c["mentions"]))[:FEED_CHECKS_PER_RUN]
    with ThreadPoolExecutor(max_workers=FEED_CHECKS_PER_RUN) as pool:
        for c, found in zip(due, pool.map(lambda c: check_site(c, user_agent, robots_allows, parse_feed), due)):
            c.update(found)
            c["checked"] = today

    ordered = sorted(cands.values(), key=lambda c: (-len(c["mentions"]), c["key"]))
    path.write_text(json.dumps({
        "generated": today, "window_days": WINDOW_DAYS, "min_mentions": MIN_MENTIONS,
        "candidates": ordered,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    listed = sum(len(c["mentions"]) >= MIN_MENTIONS and c.get("access") == "free" for c in ordered)
    return f"source suggestions: {listed} free {'site' if listed == 1 else 'sites'} at {MIN_MENTIONS}+ links ({len(due)} sites checked)"
