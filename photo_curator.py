"""Checks stock photos with a vision AI so websites only get realistic, on-topic photos.

The free photo library (photo_library.json) comes from Wikimedia Commons, where a search for
"dentist" also returns shop fronts, news photos and holiday snaps. This module shows each photo
(small preview) to Gemini, which works on a free key because it only reads images, and stores:

  score  0-10  how well it works as a real photo on that kind of business's website
  role   hero | team | place | detail   where it fits on the page
  desc   a short description, used as the photo's alt text

Photos scoring below site_photos.MIN_SCORE are then never used. Run it once (Tab 8 has a button,
or `python photo_curator.py`); results are saved in the library, so it never repeats work.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from urllib.parse import unquote

import requests

import site_photos as sp

_HTTP = requests.Session()
_HTTP.headers["User-Agent"] = sp.USER_AGENT
_GEMINI = "https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent"
VISION_MODELS = ["gemini-3.5-flash-lite", "gemini-flash-lite-latest", "gemini-3.1-flash-lite", "gemini-3.5-flash",
                 "gemini-flash-latest"]
_models_cache: dict[str, list[str]] = {}


def vision_models(key: str) -> list[str]:
    """Text+vision Gemini models this key can use, lite (bigger free quota) first."""
    if key[:12] in _models_cache:
        return _models_cache[key[:12]]
    names: list[str] = []
    try:
        r = _HTTP.get("https://generativelanguage.googleapis.com/v1beta/models", params={"pageSize": 1000},
                      headers={"x-goog-api-key": key}, timeout=20)
        for m in (r.json().get("models") or []) if r.ok else []:
            n = (m.get("name") or "").replace("models/", "")
            if ("generateContent" in (m.get("supportedGenerationMethods") or []) and "flash" in n
                    and not re.search(r"tts|image|live|audio|omni|embed|preview|exp", n)):
                names.append(n)
    except Exception:
        pass

    def score(n: str) -> tuple:
        ver = re.search(r"(\d+(?:\.\d+)?)", n)
        return ("lite" not in n, "latest" in n, -(float(ver.group(1)) if ver else 0))

    names = sorted(set(names), key=score) or list(VISION_MODELS)
    _models_cache[key[:12]] = names
    return names
BATCH = 8
_dead_models: dict[str, set[str]] = {}


def thumb_url(url: str, width: int = 330) -> str:
    """A small Wikimedia thumbnail of the same file (standard size, so the CDN has it ready)."""
    u = url.split("?")[0]
    m = re.match(r"https://(?:upload|thumb)\.wikimedia\.org/wikipedia/commons/thumb/(\w)/(\w\w)/([^/]+)/\d+px-[^/]+$", u)
    if m:
        a, ab, name = m.groups()
        return f"https://upload.wikimedia.org/wikipedia/commons/thumb/{a}/{ab}/{name}/{width}px-{name}"
    m = re.match(r"https://upload\.wikimedia\.org/wikipedia/commons/(\w)/(\w\w)/([^/]+)$", u)
    if m:
        a, ab, name = m.groups()
        return f"https://upload.wikimedia.org/wikipedia/commons/thumb/{a}/{ab}/{name}/{width}px-{name}"
    if "images.pexels.com" in u:
        return f"{u}?auto=compress&cs=tinysrgb&w={width}"
    return url


def _fetch(url: str) -> bytes | None:
    for attempt in range(6):
        try:
            r = _HTTP.get(url, timeout=25)
        except Exception:
            return None
        if r.status_code == 429:
            time.sleep(min(60, int(r.headers.get("retry-after") or 5) + 1))
            continue
        if r.ok and r.headers.get("content-type", "").startswith("image/") and len(r.content) > 2000:
            return r.content
        return None
    return None


def _prompt(sector: str, n: int) -> str:
    return (
        f"You are a photo editor choosing photos for the website of a {sector} business. "
        f"You get {n} photos, numbered 0 to {n - 1} in order. For each, judge whether it would look right as a "
        "real photo on a modern, professional website for that kind of business: realistic, well lit, on topic, "
        "the kind of scene customers of that business would expect.\n"
        "Score low (0-4): off-topic, news or press events, military, politicians, protests, museum or historic "
        "photos, black-and-white, paintings or illustrations, maps, documents, text-heavy signs, street views of a "
        "shop front, blurry or dark photos, holiday snaps, anything odd or upsetting.\n"
        "Score high (8-10): crisp, natural-looking photos of the work, the people, the place or the results that "
        "clearly fit this business.\n"
        "Answer with JSON only, a list with one object per photo: "
        '[{"i": 0, "score": 0-10, "role": "hero|team|place|detail", "desc": "8-14 word description for alt text"}]. '
        "role: hero = striking wide scene that could open the page; team = people working or helping customers; "
        "place = interior/exterior of the workplace; detail = close-up of tools, products or results."
    )


def review(key: str, sector: str, images: list[bytes], model: str = "") -> tuple[list[dict], str, str]:
    """One Gemini call for up to BATCH images. Returns (results, model_used, error)."""
    parts: list[dict] = [{"text": _prompt(sector, len(images))}]
    for b in images:
        mime = "image/png" if b[:4] == b"\x89PNG" else "image/jpeg"
        parts.append({"inline_data": {"mime_type": mime, "data": base64.b64encode(b).decode()}})
    body = {"contents": [{"role": "user", "parts": parts}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"}}
    err = ""
    dead: set[str] = _dead_models.setdefault(key[:12], set())
    for m in ([model] if model else [x for x in vision_models(key) if x not in dead][:4]):
        for attempt in range(3):
            try:
                r = _HTTP.post(_GEMINI.format(m=m), json=body, headers={"x-goog-api-key": key}, timeout=120)
            except Exception as exc:
                err = str(exc)[:120]
                break
            if r.status_code == 429 and "limit: 0" not in r.text:
                delay = re.search(r'"retryDelay":\s*"(\d+)', r.text)
                time.sleep(min(65, int(delay.group(1)) + 2 if delay else 20))
                continue
            if r.status_code in (500, 503):
                time.sleep(8)
                continue
            break
        if not r.ok:
            err = f"{m}: HTTP {r.status_code} {r.text[:160]}"
            if r.status_code == 404 or "limit: 0" in r.text:
                dead.add(m)  # retired or no free quota: skip it from now on
            if r.status_code in (400, 401, 403) and "API key" in r.text:
                return [], m, "Gemini rejected the API key"
            continue
        try:
            txt = "".join(p.get("text", "") for c in r.json().get("candidates", []) for p in c.get("content", {}).get("parts", []))
            data = json.loads(re.sub(r"^```(?:json)?|```$", "", txt.strip()).strip())
            if isinstance(data, dict):
                data = data.get("photos") or data.get("results") or []
            return [d for d in data if isinstance(d, dict)], m, ""
        except Exception as exc:
            err = f"{m}: unreadable answer ({str(exc)[:80]})"
    return [], "", err


def _sector_name(vkey: str) -> str:
    return vkey.replace("_", " ").replace(" systems", "").replace(" strategy", "").strip()


def curate_library(key: str, only: list[str] | None = None, model: str = "", log=print,
                   pause: float = 4.0) -> dict[str, tuple[int, int]]:
    """Score every unscored photo in the library. Returns {vertical: (kept, total)}."""
    lib = sp._load_library()
    out: dict[str, tuple[int, int]] = {}
    for vkey, photos in lib.items():
        if only and vkey not in only:
            continue
        todo = [p for p in photos if "score" not in p]
        sector = _sector_name(vkey)
        for start in range(0, len(todo), BATCH):
            chunk = todo[start:start + BATCH]
            imgs, owners = [], []
            for p in chunk:
                b = _fetch(thumb_url(p["url"]))
                if b:
                    imgs.append(b)
                    owners.append(p)
                time.sleep(1.0)
            if not imgs:
                continue
            res, used, err = review(key, sector, imgs, model)
            if err:
                log(f"  {vkey}: {err}")
                if "rejected" in err:
                    return out
                continue
            for d in res:
                try:
                    p = owners[int(d.get("i"))]
                except (TypeError, ValueError, IndexError):
                    continue
                p["score"] = max(0, min(10, int(d.get("score") or 0)))
                p["role"] = str(d.get("role") or "detail").lower()[:8]
                desc = re.sub(r"\s+", " ", str(d.get("desc") or "")).strip()
                if desc:
                    p["alt"] = desc[:140]
            sp.save_library()
            time.sleep(pause)
        kept = sum(1 for p in photos if p.get("score", 0) >= sp.MIN_SCORE)
        out[vkey] = (kept, len(photos))
        log(f"{vkey}: {kept} of {len(photos)} photos kept")
    return out


def library_status() -> dict:
    lib = sp._load_library()
    total = sum(len(v) for v in lib.values())
    scored = sum(1 for v in lib.values() for p in v if "score" in p)
    kept = sum(1 for v in lib.values() for p in v if p.get("score", 0) >= sp.MIN_SCORE)
    return {"total": total, "reviewed": scored, "kept": kept,
            "per_vertical": {k: sum(1 for p in v if p.get("score", 0) >= sp.MIN_SCORE) for k, v in lib.items()}}


if __name__ == "__main__":
    import sys
    k = os.environ.get("GEMINI_API_KEY", "")
    if not k:
        sys.exit("Set GEMINI_API_KEY first.")
    print(curate_library(k, only=sys.argv[1:] or None))
    print(unquote(json.dumps(library_status())))
