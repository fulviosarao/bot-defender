#!/usr/bin/env python3
"""bot-defender — refresh the public lists that extend the hand-written rules.

Usage: update_lists.py <config.yml>
Today one list is supported: AI crawlers from the ai.robots.txt project
(https://github.com/ai-robots-txt/ai.robots.txt, MIT). Every entry is classified
by what the crawler is used for, checked against a set of real browser and
search-engine User-Agents, and cached under /var/lib/bot-defender/lists/.
render.py merges the cached names into rules.ai_trainers, so `apply` never
needs the network. A failed or suspicious download keeps the previous cache.
Exit code 0 when the cache is usable (fresh or previous), 1 otherwise.
"""
import datetime
import json
import os
import re
import sys
import urllib.request

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("python3-yaml is required (apt install python3-yaml)")

STATE = os.environ.get("BOT_DEFENDER_STATE", "/var/lib/bot-defender")
LOG = os.environ.get("BOT_DEFENDER_LISTS_LOG", "/var/log/bot-defender/lists.log")
AI_URL = "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"
KINDS = ("training", "data", "search", "assistant", "agent", "other")
MIN_ENTRIES = 50

# Names that are ordinary words: as a User-Agent token they would hit unrelated clients.
GENERIC = {"bot", "spider", "crawler", "code", "operator", "cursor", "search", "agent",
           "browser", "fetch", "index", "openai", "google", "apple", "amazon", "meta"}

# A list entry that matches one of these is never used: real browsers, search
# engines and link-preview fetchers must keep working whatever the list says.
REFERENCE_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:143.0) Gecko/20100101 Firefox/143.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 OPR/124.0.0.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Googlebot-Image/1.0",
    "AdsBot-Google (+http://www.google.com/adsbot.html)",
    "Mediapartners-Google",
    "Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)",
    "Mozilla/5.0 (Linux; Android 11; moto g power) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 Chrome-Lighthouse",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
    "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
    "Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)",
    "Mozilla/5.0 (compatible; SeznamBot/4.0; +https://o-seznam.cz/napoveda/vyhledavani/en/seznambot-crawler/)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "WhatsApp/2.23.20.0",
    "Twitterbot/1.0",
    "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "TelegramBot (like TwitterBot)",
    "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
    "Pinterest/0.2 (+https://www.pinterest.com/bot.html)",
    "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
)

SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/\-]*")


def token_regex(name):
    """Regex matching `name` as a whole User-Agent token (not inside a longer word)."""
    return r"(^|[^a-z0-9])" + name.replace(".", r"\.") + r"([^a-z0-9]|$)"


def classify(function):
    """What the crawler is used for, from the free-text `function` field of the list."""
    f = (function or "").lower()
    if any(w in f for w in ("assistant", "user-initiated", "user prompt", "user quer", "companion", "live chat")):
        return "assistant"
    if "agent" in f:
        return "agent"
    if any(w in f for w in ("train", "llm", "language model", "machine learning", "ai model", "ai development")):
        return "training"
    if "search" in f:
        return "search"
    if any(w in f for w in ("scrap", "data provider", "data is sold", "dataset", "data set", "data collection", "crawler")):
        return "data"
    return "other"


def check_name(name):
    """Return a reason to skip the name, or None when it can be used as a rule."""
    if not SAFE_NAME.fullmatch(name):
        return "unexpected characters"
    if len(name) < 5 or name.lower() in GENERIC:
        return "too generic"
    rx = re.compile(token_regex(name), re.I)
    for ua in REFERENCE_UAS:
        if rx.search(ua):
            return "matches a browser, search engine or link preview"
    return None


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "bot-defender/1.2"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    if not isinstance(data, dict) or len(data) < MIN_ENTRIES:
        raise RuntimeError(f"unexpected content ({len(data) if hasattr(data, '__len__') else '?'} entries)")
    return data


def build(data):
    entries, skipped, seen = [], [], set()
    for name in sorted(data, key=str.lower):
        meta = data[name] if isinstance(data[name], dict) else {}
        name = str(name).strip()
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        reason = check_name(name)
        if reason:
            skipped.append({"name": name[:80], "reason": reason})
            continue
        entries.append({"name": name, "kind": classify(meta.get("function"))})
    return entries, skipped


def selected(entries, include, exclude):
    ex = {str(e).lower() for e in exclude}
    return sorted((e["name"] for e in entries if e["kind"] in include and e["name"].lower() not in ex), key=str.lower)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as fh:
        cfg = yaml.safe_load(fh) or {}
    ai = ((cfg.get("lists") or {}).get("ai_crawlers") or {})
    if not ai.get("enabled"):
        print("lists.ai_crawlers is not enabled in the config — nothing to do")
        return
    include = ai.get("include") or ["training", "data"]
    exclude = ai.get("exclude") or []
    url = ai.get("url") or AI_URL
    cache = os.path.join(STATE, "lists", "ai_crawlers.json")
    previous = None
    if os.path.isfile(cache):
        try:
            with open(cache) as fh:
                previous = json.load(fh)
        except ValueError:
            previous = None
    try:
        entries, skipped = build(fetch(url))
        if previous and len(entries) < len(previous.get("entries", [])) / 2:
            raise RuntimeError(f"list shrank from {len(previous['entries'])} to {len(entries)} usable entries")
    except Exception as exc:  # network error, bad JSON, suspicious content ...
        if previous:
            print(f"ai_crawlers: download not used ({exc}); keeping the list of {previous.get('fetched', '?')}")
            return
        sys.exit(f"ai_crawlers: download failed and there is no previous list: {exc}")

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    tmp = cache + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"source": url, "fetched": now, "entries": entries, "skipped": skipped}, fh, indent=1)
    os.replace(tmp, cache)

    new = selected(entries, include, exclude)
    old = selected(previous.get("entries", []), include, exclude) if previous else []
    added = [n for n in new if n not in old]
    removed = [n for n in old if n not in new]
    by_kind = {k: sum(1 for e in entries if e["kind"] == k) for k in KINDS}
    print(f"ai_crawlers: {len(entries)} usable entries ({', '.join(f'{k} {v}' for k, v in by_kind.items() if v)}), "
          f"{len(skipped)} skipped")
    print(f"ai_crawlers: {len(new)} names in use (kinds: {', '.join(include)})")
    if added:
        print("  added:   " + ", ".join(added))
    if removed:
        print("  removed: " + ", ".join(removed))
    if added or removed:
        try:
            os.makedirs(os.path.dirname(LOG), exist_ok=True)
            with open(LOG, "a") as fh:
                if added:
                    fh.write(f"{now} ai_crawlers added: {', '.join(added)}\n")
                if removed:
                    fh.write(f"{now} ai_crawlers removed: {', '.join(removed)}\n")
        except OSError as exc:
            print(f"warning: could not write {LOG}: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
