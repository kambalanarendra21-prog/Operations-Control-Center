"""Real, vertical-matched photos for the Tab 8 website generators.

Sources, best first:
  * Pexels API (free key from https://www.pexels.com/api/): ~240 landscape photos per vertical,
    free to use with no attribution required, 200 searches/hour.
  * No key: the bundled library (photo_library.json, built by build_photo_library()) plus live
    Wikimedia Commons searches (no key, no daily limit). Photos whose licence needs a credit
    (CC BY / CC BY-SA) carry one, and the page footer lists it.
  * Openverse (no key): CC0 / public-domain only, about 10 anonymous searches per day, so it is
    used only to top up a thin pool.

Search results are cached on disk (photo_cache/search.json) for 30 days, so a batch of 1000 domains
costs about three searches per vertical, not one per domain. Each domain gets its own selection from
the vertical's pool, spread so that neighbouring sites in a batch do not repeat photos.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time

import requests

_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(_DIR, "photo_cache")
_SEARCH_CACHE_FILE = os.path.join(CACHE_DIR, "search.json")
_LIBRARY_FILE = os.path.join(_DIR, "photo_library.json")
_SEARCH_TTL = 30 * 24 * 3600
_library: dict | None = None
_LOCK = threading.Lock()
_search_cache: dict | None = None
_HTTP = requests.Session()
# Wikimedia only serves automated clients whose User-Agent has a contact URL. Set OCC_CONTACT_URL to your own
# site or email page; the default points at the Wikimedia etiquette page.
USER_AGENT = ("OCC-SiteBuilder/1.0 (+" + (os.environ.get("OCC_CONTACT_URL") or "https://www.mediawiki.org/wiki/API:Etiquette")
              + "; bulk static website generator) python-requests")
_HTTP.headers["User-Agent"] = USER_AGENT

# Hosts whose images we hand out; the S3 deploy copies these into the bucket.
PHOTO_HOSTS = ("images.pexels.com", "cdn.stocksnap.io", "images.rawpixel.com", "live.staticflickr.com",
               "upload.wikimedia.org", "thumb.wikimedia.org")

# Three search phrases per vertical: the scene, the work, the details.
VERTICAL_QUERIES: dict[str, list[str]] = {
    "architecture_urban_design": ["modern architecture building", "architect drawing plans", "interior concrete design"],
    "technology_saas": ["software team office", "laptop code screen", "modern tech workspace"],
    "healthcare": ["doctor patient consultation", "modern clinic interior", "nurse hospital care"],
    "supply_chain_logistics": ["warehouse logistics", "shipping containers port", "delivery truck highway"],
    "legal_services": ["lawyer office meeting", "law books library", "business handshake contract"],
    "finance": ["financial advisor meeting", "business finance documents", "modern office city"],
    "food_restaurant": ["restaurant interior", "chef cooking kitchen", "coffee cafe table"],
    "ecommerce_retail": ["retail store shopping", "product packaging boxes", "online shopping laptop"],
    "education": ["classroom students learning", "university library study", "teacher whiteboard"],
    "clean_energy_systems": ["solar panels roof", "wind turbines", "electric vehicle charging"],
    "real_estate": ["modern house exterior", "bright living room interior", "real estate agent keys"],
    "marketing_agency": ["creative team brainstorming", "marketing strategy meeting", "designer workspace"],
    "travel_hospitality": ["hotel room view", "travel landscape mountains", "beach resort"],
    "fashion_lifestyle": ["fashion clothing store", "fashion model street style", "boutique clothes rack"],
    "nonprofit": ["volunteers community", "charity helping people", "community garden"],
    "personal_portfolio": ["designer studio desk", "creative workspace", "graphic design sketch"],
    "accounting_tax": ["accountant calculator documents", "tax paperwork desk", "business meeting office"],
    "construction_contracting": ["construction site workers", "building construction crane", "carpenter tools"],
    "fitness_wellness": ["gym workout", "yoga class", "healthy lifestyle running"],
    "dental_care": ["dentist clinic", "dental care smile", "dental office"],
    "home_services": ["plumber repair", "home renovation", "electrician work"],
    "manufacturing_engineering": ["factory machinery", "engineer industrial", "manufacturing production line"],
    "hr_recruitment": ["job interview", "team office collaboration", "recruitment meeting"],
    "cybersecurity": ["cyber security server", "data center", "computer security code"],
    "interior_design": ["interior design living room", "modern kitchen interior", "home decor"],
    "photography_media": ["photographer camera", "photo studio", "video production"],
    "agriculture_agritech": ["farm field crops", "farmer tractor", "greenhouse plants"],
    "event_management": ["event conference stage", "wedding celebration", "party event decoration"],
    "insurance_brokerage": ["family home protection", "insurance agent meeting", "car and house"],
    "automotive_services": ["car mechanic garage", "car repair service", "car detailing"],
    "veterinary_pet_care": ["veterinarian dog", "pet cat care", "dog grooming"],
    "consulting_strategy": ["business strategy meeting", "consultant presentation", "office team planning"],
}
# More search phrases per vertical, used only when building the library (the AI review then keeps the good ones).
LIBRARY_EXTRA_QUERIES: dict[str, list[str]] = {
    "architecture_urban_design": ["architect office", "building facade glass", "architectural model", "modern interior architecture"],
    "technology_saas": ["programmer laptop", "developers office", "computer monitor code", "startup team meeting"],
    "healthcare": ["doctor", "nurse patient", "medical examination", "hospital corridor"],
    "supply_chain_logistics": ["forklift warehouse", "cargo truck", "container ship", "delivery packages"],
    "legal_services": ["lawyer", "courthouse", "signing contract", "law office"],
    "finance": ["financial advisor", "calculator finance", "stock market screen", "bank office"],
    "food_restaurant": ["restaurant", "chef plating food", "cafe interior", "dinner table food"],
    "ecommerce_retail": ["shop interior", "shopping bags", "product shelf store", "packing parcel"],
    "education": ["students classroom", "lecture hall", "students studying", "school library"],
    "clean_energy_systems": ["solar panel installation", "wind farm", "solar farm", "electric car charging station"],
    "real_estate": ["house exterior", "living room", "apartment interior", "home for sale"],
    "marketing_agency": ["team brainstorming", "office whiteboard meeting", "laptop analytics", "creative office"],
    "travel_hospitality": ["hotel lobby", "hotel room", "resort pool", "travel suitcase"],
    "fashion_lifestyle": ["clothing store", "fashion model", "clothes rack", "boutique"],
    "nonprofit": ["volunteers", "charity food donation", "community volunteers", "helping hands"],
    "personal_portfolio": ["designer desk", "creative studio", "workspace laptop", "artist studio"],
    "accounting_tax": ["accountant", "calculator documents", "office paperwork", "financial report"],
    "construction_contracting": ["construction worker", "construction site", "building crane", "builder tools"],
    "fitness_wellness": ["gym", "yoga", "fitness training", "personal trainer"],
    "dental_care": ["dentist", "dental clinic", "dental chair", "dentist patient"],
    "home_services": ["plumber", "electrician", "house painter", "handyman tools"],
    "manufacturing_engineering": ["factory", "industrial machine", "engineer factory", "assembly line"],
    "hr_recruitment": ["job interview", "office meeting", "handshake business", "team office"],
    "cybersecurity": ["server room", "data center", "computer security", "network cables"],
    "interior_design": ["living room interior", "kitchen interior", "bedroom interior", "interior design"],
    "photography_media": ["photographer", "camera", "photo studio", "video camera"],
    "agriculture_agritech": ["farm", "tractor field", "greenhouse", "harvest crops"],
    "event_management": ["conference", "wedding reception", "event venue", "concert stage"],
    "insurance_brokerage": ["family home", "insurance agent", "happy family", "car keys"],
    "automotive_services": ["car mechanic", "auto repair shop", "car engine", "car wash"],
    "veterinary_pet_care": ["veterinarian", "dog grooming", "puppy", "cat", "veterinary clinic", "dog portrait"],
    "consulting_strategy": ["business meeting", "consultant", "office presentation", "strategy meeting"],
}
_BUCKET_QUERIES = {
    "saas": ["software team office", "laptop code screen", "modern tech workspace"],
    "ecommerce": ["retail store shopping", "product packaging boxes", "online shopping laptop"],
    "restaurant": ["restaurant interior", "chef cooking kitchen", "coffee cafe table"],
    "portfolio": ["creative workspace", "designer studio desk", "architecture detail"],
    "general": ["community people", "volunteers community", "city people"],
    "business": ["business meeting office", "modern office", "team collaboration"],
}


def queries_for(industry: str, bucket: str = "business", sector_label: str = "") -> list[str]:
    key = vertical_key(industry)
    if key:
        return VERTICAL_QUERIES[key]
    # A custom industry typed by the user: search for it directly, then fall back to the bucket.
    custom = re.sub(r"[^a-z0-9 ]+", " ", (sector_label or industry or "").lower().replace("_", " ")).strip()
    base = _BUCKET_QUERIES.get(bucket, _BUCKET_QUERIES["business"])
    return ([custom] if custom else []) + base[:2]


def _load_cache() -> dict:
    global _search_cache
    if _search_cache is None:
        try:
            with open(_SEARCH_CACHE_FILE, encoding="utf-8") as fh:
                _search_cache = json.load(fh)
        except Exception:
            _search_cache = {}
    return _search_cache


def _save_cache() -> None:
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        tmp = _SEARCH_CACHE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_search_cache or {}, fh)
        os.replace(tmp, _SEARCH_CACHE_FILE)
    except Exception:
        pass


def _search_pexels(query: str, api_key: str) -> tuple[list[dict], str]:
    try:
        r = _HTTP.get(
            "https://api.pexels.com/v1/search",
            params={"query": query, "per_page": 80, "orientation": "landscape"},
            headers={"Authorization": api_key},
            timeout=15,
        )
    except Exception as exc:
        return [], f"Pexels unreachable ({str(exc)[:60]})"
    if r.status_code == 401:
        return [], "Pexels API key rejected (401)"
    if r.status_code == 429:
        return [], "Pexels hourly limit reached (429)"
    if not r.ok:
        return [], f"Pexels HTTP {r.status_code}"
    out = []
    for p in (r.json().get("photos") or []):
        src = p.get("src") or {}
        if not src.get("original"):
            continue
        base = src["original"].split("?")[0]
        out.append({
            "url": f"{base}?auto=compress&cs=tinysrgb&w=1600",
            "thumb": f"{base}?auto=compress&cs=tinysrgb&w=900",
            "alt": (p.get("alt") or query).strip()[:140],
            "credit": f"Photo by {p.get('photographer') or 'Pexels'} on Pexels",
        })
    return out, ""


_ARTWORK_RE = re.compile(
    r"\b(paint(ing|ed)?|oil on|canvas|watercolou?r|engrav|etching|lithograph|illustrat|drawing|sketch|"
    r"vintage|antique|victorian|century|portrait of|artwork|fine art|museum|poster|print|woodcut|chromolithograph|"
    r"earl|lord|duke|duchess|probably|wikimedia|hearing|subcommittee|congress|senator)"
)


def _search_openverse(query: str) -> tuple[list[dict], str]:
    try:
        r = _HTTP.get(
            "https://api.openverse.org/v1/images/",
            params={"q": query, "license": "cc0,pdm", "category": "photograph",
                    "aspect_ratio": "wide", "size": "large", "page_size": 20},
            timeout=15,
        )
    except Exception as exc:
        return [], f"Openverse unreachable ({str(exc)[:60]})"
    if r.status_code == 429:
        return [], "Openverse free daily search limit reached: add a free Pexels API key"
    if not r.ok:
        return [], f"Openverse HTTP {r.status_code}"
    out = []
    for p in (r.json().get("results") or []):
        url = p.get("url") or ""
        if not url.startswith("https://") or not any(h in url for h in PHOTO_HOSTS):
            continue
        # Public-domain archives tag scanned paintings and engravings as photographs: skip them.
        meta = " ".join([p.get("title") or ""] + [str(t.get("name") or "") for t in (p.get("tags") or []) if isinstance(t, dict)]).lower()
        if _ARTWORK_RE.search(meta):
            continue
        out.append({"url": url, "thumb": url, "alt": (p.get("title") or query)[:140], "credit": ""})
    return out, ""


# Commons is full of military, news and archive photos that look wrong on a business site.
_NEWS_RE = re.compile(
    r"\b(army|navy|naval|military|marines?|soldiers?|sailors?|airm[ae]n|air force|troops?|sgt|lt|cmdr|cpl|pvt|"
    r"usaid|usda|nasa|nara|partnership|continuing promise|exercise|deploy|veterans?|wellcome|archives?|"
    r"library of congress|circa|ca\.|19[0-7]\d|18\d\d|pdf|scan|book|page|map|diagram|logo|flag|stamp|"
    r"protest|rally|minister|president|governor|mayor|election|parliament|ceremony|funeral|war|ww[12i]+|"
    r"hospital ship|prison|police|crash|accident|fire department|flood|disaster|refugee)\b"
)
# Press-event and campaign photos (podiums, flags, awareness weeks) look wrong as a business's own photos.
_PRESS_RE = re.compile(r"\b(national|week|awareness|campaign|press|podium|award|ceremony|visit(s|ed)? by|secretary|"
                       r"official|governor|senator|minister|embassy|delegation|launch event)\b")
_WIKI_LICENSES = re.compile(r"^(cc0|public domain|pd|cc by(-sa)? [1-4]\.0)", re.I)


def _strip_tags(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text or "")).strip()


def _search_wikimedia(query: str, retries: int = 1) -> tuple[list[dict], str]:
    """Wikimedia Commons file search: no key and no daily quota (polite use, one request per query)."""
    params = {
        "action": "query", "format": "json", "generator": "search",
        "gsrsearch": query, "gsrnamespace": 6, "gsrlimit": 50,
        "prop": "imageinfo", "iiprop": "url|size|mime|extmetadata", "iiurlwidth": 1600,
        "iiextmetadatafilter": "LicenseShortName|Artist|ImageDescription",
    }
    data = None
    for attempt in range(retries + 1):
        try:
            r = _HTTP.get("https://commons.wikimedia.org/w/api.php", params=params, timeout=20)
        except Exception as exc:
            return [], f"Wikimedia unreachable ({str(exc)[:60]})"
        if r.status_code == 429 or (r.ok and "too-busy" in r.text[:300]):
            if attempt < retries:
                time.sleep(min(30, int(r.headers.get("retry-after") or 5) + 1))
                continue
            return [], "Wikimedia is busy (rate limited), try again in a minute"
        if not r.ok:
            return [], f"Wikimedia HTTP {r.status_code}"
        data = r.json()
        break
    out = []
    for pg in (((data or {}).get("query") or {}).get("pages") or {}).values():
        info = (pg.get("imageinfo") or [{}])[0]
        if info.get("mime") != "image/jpeg":
            continue
        w, h = int(info.get("width") or 0), int(info.get("height") or 0)
        if w < 1400 or w < h * 1.2:  # large landscape photos only
            continue
        meta = info.get("extmetadata") or {}
        lic = _strip_tags((meta.get("LicenseShortName") or {}).get("value", ""))
        if not _WIKI_LICENSES.match(lic):
            continue
        title = re.sub(r"\.(jpe?g)$", "", (pg.get("title") or "")[5:], flags=re.I)
        title = re.sub(r"[_]+", " ", re.sub(r"\s*\(\d+\)$", "", title)).strip()
        desc = _strip_tags((meta.get("ImageDescription") or {}).get("value", ""))[:300]
        blob = f"{title} {desc}".lower()
        if _ARTWORK_RE.search(blob) or _NEWS_RE.search(blob) or _PRESS_RE.search(blob):
            continue
        url = info.get("thumburl") or info.get("url") or ""
        if not url.startswith("https://") or not any(h_ in url for h_ in PHOTO_HOSTS):
            continue
        credit = ""
        if not re.match(r"^(cc0|public domain|pd)", lic, re.I):
            artist = _strip_tags((meta.get("Artist") or {}).get("value", ""))[:60] or "Unknown author"
            credit = f"Photo: {artist} / Wikimedia Commons, {lic}"
        alt = re.sub(r"\s*\(Unsplash[^)]*\)\s*", " ", title).strip()
        out.append({"url": url, "thumb": url, "alt": alt[:140], "credit": credit})
    return out, ""


def vertical_key(industry: str) -> str:
    """The VERTICAL_QUERIES key for an industry name ("veterinary" -> "veterinary_pet_care"), or ""."""
    low = (industry or "").lower()
    if low in VERTICAL_QUERIES:
        return low
    for key in VERTICAL_QUERIES:
        if low and key.startswith(low + "_"):
            return key
    short = low.split("_")[0]
    if len(short) >= 4:
        for key in VERTICAL_QUERIES:
            if key.split("_")[0] == short or key.startswith(short):
                return key
    return ""


def _load_library() -> dict:
    global _library
    if _library is None:
        try:
            with open(_LIBRARY_FILE, encoding="utf-8") as fh:
                _library = json.load(fh)
        except Exception:
            _library = {}
    return _library


MIN_SCORE = 7  # photo_curator.py score (0-10) a library photo needs to be used


def save_library() -> None:
    try:
        tmp = _LIBRARY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_load_library(), fh, indent=1, ensure_ascii=False)
        os.replace(tmp, _LIBRARY_FILE)
    except Exception:
        pass


def _usable(p: dict) -> bool:
    """Library photo check: AI-reviewed photos need a good score; unreviewed ones pass the title filters."""
    if "score" in p:
        return p["score"] >= MIN_SCORE
    return not _PRESS_RE.search((p.get("alt") or "").lower())


def _relevant(photos: list[dict], query: str, source: str) -> list[dict]:
    """Pexels search is curated; Openverse is not, so keep only photos whose title
    names something from the query and does not look like a painting or a news photo."""
    if source == "pexels":
        return photos
    stems = {w[:4] for w in re.findall(r"[a-z]{3,}", query.lower())}
    out = []
    for p in photos:
        alt = (p.get("alt") or "").lower()
        if _ARTWORK_RE.search(alt) or _PRESS_RE.search(alt) or (source == "wikimedia" and _NEWS_RE.search(alt)):
            continue
        if not stems & {w[:4] for w in re.findall(r"[a-z]{3,}", alt)}:
            continue
        out.append(p)
    return out


def _cached_search(source: str, query: str, api_key: str, errors: list[str]) -> list[dict]:
    key = f"{source}::{query}"
    now = time.time()
    with _LOCK:
        hit = _load_cache().get(key)
    if hit and now - hit.get("t", 0) < _SEARCH_TTL and "photos" in hit:
        return hit["photos"]
    if source == "pexels":
        photos, err = _search_pexels(query, api_key)
    elif source == "wikimedia":
        photos, err = _search_wikimedia(query)
    else:
        photos, err = _search_openverse(query)
    if err:
        errors.append(err)
        return (hit or {}).get("photos") or []  # stale but usable
    with _LOCK:
        _load_cache()[key] = {"t": now, "photos": photos}
        _save_cache()
    return photos


_MIN_FREE_POOL = 12


def photo_pool(industry: str, bucket: str = "business", sector_label: str = "", api_key: str = "") -> tuple[list[dict], str]:
    """All photos for a vertical (cached). Returns (photos, error_message)."""
    api_key = (api_key or os.environ.get("PEXELS_API_KEY") or "").strip()
    queries = queries_for(industry, bucket, sector_label)
    pool: list[dict] = []
    errors: list[str] = []
    if api_key:
        for q in queries:
            pool.extend(_cached_search("pexels", q, api_key, errors))
            if errors and ("limit" in errors[-1] or "rejected" in errors[-1]):
                break
    if not pool:
        # Free path: bundled library first, then live Wikimedia, then Openverse to top up.
        vkey = vertical_key(industry)
        if vkey:
            lib = _load_library().get(vkey) or []
            reviewed = any("score" in p for p in lib)
            pool.extend(p for p in lib if _usable(p))
        else:
            reviewed = False
        # AI-reviewed photos are trusted; only top up with unreviewed search results when there are too few.
        if len(pool) < (5 if reviewed else _MIN_FREE_POOL):
            for q in queries:
                pool.extend(_relevant(_cached_search("wikimedia", q, "", errors), q, "wikimedia"))
        if len(pool) < _MIN_FREE_POOL:
            for q in queries:
                pool.extend(_relevant(_cached_search("openverse", q, "", errors), q, "openverse"))
                if errors and "limit" in errors[-1]:
                    break
    seen: set[str] = set()
    uniq = []
    for p in pool:
        if p["url"] not in seen:
            seen.add(p["url"])
            uniq.append(p)
    return uniq, ("" if uniq else (errors[0] if errors else "No photos found for this vertical"))


def _library_queries(queries: list[str]) -> list[str]:
    """Stock-style Unsplash uploads on Commons first, then the plain phrase."""
    out = []
    for q in queries:
        words = q.split()
        out.append(f"{q} intitle:Unsplash")
        if len(words) > 1:
            out.append(f"{words[0]} intitle:Unsplash")
    out += list(queries)
    return list(dict.fromkeys(out))


def build_photo_library(per_vertical: int = 36, only: list[str] | None = None, log=print) -> dict[str, int]:
    """Fill photo_library.json from Wikimedia Commons (no key needed). Slow on purpose: Commons
    rate-limits anonymous clients. Returns the number of photos per vertical."""
    lib = dict(_load_library())
    counts = {}
    for vkey, queries in VERTICAL_QUERIES.items():
        if only and vkey not in only:
            continue
        found: dict[str, dict] = {p["url"]: p for p in lib.get(vkey) or []}
        for q in _library_queries(list(queries) + LIBRARY_EXTRA_QUERIES.get(vkey, [])):
            if len(found) >= per_vertical:
                break
            photos, err = _search_wikimedia(q, retries=4)
            if err:
                log(f"  {q}: {err}")
            base = q.replace(" intitle:Unsplash", "")
            for p in _relevant(photos, base, "wikimedia"):
                found.setdefault(p["url"], p)
            time.sleep(2)
        lib[vkey] = list(found.values())[:per_vertical]
        counts[vkey] = len(lib[vkey])
        log(f"{vkey}: {counts[vkey]}")
        global _library
        _library = lib
        save_library()
    return counts


def _spread(pool: list[dict], domain: str, seed: str, count: int, batch_idx: int) -> list[dict]:
    order = list(range(len(pool)))
    random.Random(seed).shuffle(order)
    # Walk the shuffled pool in blocks of `count` by batch position, then nudge by the domain hash so
    # repeat batches of the same domains still vary when regenerated with a new batch key.
    start = (batch_idx * count + int(hashlib.sha1(domain.encode()).hexdigest()[:6], 16) % max(1, len(pool) // 7)) % len(pool)
    return [pool[order[(start + i) % len(pool)]] for i in range(min(count, len(pool)))]


def _ai_photos(domain: str, industry: str, bucket: str, sector_label: str, count: int,
               batch_idx: int, batch_key: str, ai: dict) -> tuple[list[dict], str]:
    import ai_images
    vkey = vertical_key(industry)
    sector = (sector_label or vkey.replace("_", " ") or industry.replace("_", " ") or bucket).strip()
    queries = queries_for(industry, bucket, sector_label)
    provider, key, model = ai.get("provider", ""), ai.get("key", ""), ai.get("model", "")
    if ai.get("mode") == "unique":
        imgs, err = ai_images.unique_set(provider, key, domain, sector, queries, count=min(count, 4), model=model)
    else:
        pool_key = vkey or re.sub(r"[^a-z0-9]+", "_", sector.lower()).strip("_") or "business"
        imgs, err = ai_images.ai_pool(provider, key, pool_key, sector, queries,
                                      size=max(count, int(ai.get("pool_size") or 10)), model=model)
        imgs = _spread(imgs, domain, f"ai::{pool_key}::{batch_key}", count, batch_idx) if imgs else []
    base = (ai.get("base_url") or "/").rstrip("/") + "/ai-photos/"
    return [{"url": base + i["file"], "thumb": base + i["file"], "alt": i.get("alt") or sector, "credit": ""}
            for i in imgs], err


def pick_photos(domain: str, industry: str, bucket: str = "business", sector_label: str = "",
                api_key: str = "", count: int = 4, batch_idx: int = 0, batch_key: str = "",
                ai: dict | None = None) -> tuple[list[dict], str]:
    """A per-domain selection of `count` photos. Neighbouring batch positions get different photos.

    With `ai` = {"mode": "pool"|"unique", "provider", "key", "model", "base_url", "pool_size"} the
    photos are made by the connected AI; if that fails the stock photos are used and the note says why.
    """
    ai_note = ""
    if ai and ai.get("mode") in ("pool", "unique"):
        photos, err = _ai_photos(domain, industry, bucket, sector_label, count, batch_idx, batch_key, ai)
        if photos:
            return photos, ""
        ai_note = f"AI photos failed: {err[:320]}. Used stock photos instead"
    pool, err = photo_pool(industry, bucket, sector_label, api_key)
    if not pool:
        return [], (ai_note + "; " if ai_note else "") + err
    return _arrange(_spread(pool, domain, f"{industry}::{batch_key}", count, batch_idx)), ai_note


_ROLE_RANK = {"hero": 0, "place": 1, "team": 2, "detail": 3}


def _arrange(photos: list[dict]) -> list[dict]:
    """Page order is hero, about, gallery: put the strongest wide scene first and people second."""
    if not any("role" in p for p in photos):
        return photos
    rest = sorted(photos, key=lambda p: (_ROLE_RANK.get(p.get("role", ""), 4), -p.get("score", 0)))
    hero = rest.pop(0)
    team = next((p for p in rest if p.get("role") == "team"), None)
    if team:
        rest.remove(team)
    rest.sort(key=lambda p: -p.get("score", 0))
    return [hero] + ([team] if team else []) + rest


def download_photo(url: str) -> bytes | None:
    """Photo bytes, cached on disk so a pool shared by many domains is downloaded once."""
    name = hashlib.sha1(url.encode()).hexdigest() + ".jpg"
    path = os.path.join(CACHE_DIR, "img", name)
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        pass
    try:
        for attempt in range(5):
            r = _HTTP.get(url, timeout=25)
            if r.status_code != 429:
                break
            time.sleep(min(30, int(r.headers.get("retry-after") or 5) + 1))  # Wikimedia asks us to slow down
        if not r.ok or not r.headers.get("content-type", "").startswith("image/"):
            return None
        data = r.content
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return data
    except Exception:
        return None


_URL_RE = re.compile(r"https://(?:%s)/[^\"'()\s<>]+" % "|".join(re.escape(h) for h in PHOTO_HOSTS))
# AI-generated photos served by this app at /ai-photos/<file> (absolute or relative URL).
_AI_URL_RE = re.compile(r"(?:https?://[^\"'()\s<>/]+)?/ai-photos/([a-f0-9]{24}\.(?:png|jpg|jpeg|webp))")


def localize_photos(html: str) -> tuple[str, dict[str, bytes]]:
    """Point every photo in the page at a copy inside the site (assets/photo-N.<ext>).

    Returns the new HTML and {s3_key: bytes} to upload, so the live site never depends on another
    site's image links or on this app. Photos that cannot be read keep their original URL.
    """
    files: dict[str, bytes] = {}
    mapping: dict[str, str] = {}
    for m in _AI_URL_RE.finditer(html):
        url, name = m.group(0), m.group(1)
        if url in mapping:
            continue
        path = os.path.join(CACHE_DIR, "ai", name)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        key = f"assets/photo-{len(files) + 1}.{name.rsplit('.', 1)[1]}"
        files[key] = data
        mapping[url] = key
    for url in dict.fromkeys(m.group(0).replace("&amp;", "&") for m in _URL_RE.finditer(html)):
        data = download_photo(url)
        if not data:
            continue
        key = f"assets/photo-{len(files) + 1}.jpg"
        files[key] = data
        mapping[url] = key
    for url, key in sorted(mapping.items(), key=lambda kv: -len(kv[0])):  # longest first: absolute before relative
        html = html.replace(url.replace("&", "&amp;"), key).replace(url, key)
    return html, files
