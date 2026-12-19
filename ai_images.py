"""AI-generated photos for the Tab 8 website generators.

Uses the AI connection already set up in Tab 8. Providers that can make images:
  * Google Gemini  (gemini-*-image models via generateContent, or Imagen via predict)
  * OpenAI         (gpt-image-1 family, then dall-e-3)
  * xAI Grok       (grok-2-image)
  * OpenRouter     (image-capable chat models, e.g. google/gemini-2.5-flash-image)
Claude, DeepSeek, Groq and Mistral have no image model; callers fall back to stock photos.

Two modes:
  * "pool"   (default): one set of photos per vertical (e.g. 10 for all vet sites), generated once
             and cached on disk; every site gets its own mix from the set. 1000 domains in 10
             verticals cost about 100 images, not 5000.
  * "unique": fresh photos for every domain (count images each). Slow and costly for big batches.

Images are saved in photo_cache/ai/ and served by the app at /ai-photos/<file>, so previews show
them; site_photos.localize_photos copies them into each S3 bucket on deploy.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

_DIR = os.path.dirname(os.path.abspath(__file__))
AI_DIR = os.path.join(_DIR, "photo_cache", "ai")
_INDEX_FILE = os.path.join(AI_DIR, "index.json")
_INDEX_LOCK = threading.Lock()
_index: dict | None = None
_POOL_LOCKS: dict[str, threading.Lock] = {}
_POOL_LOCKS_GUARD = threading.Lock()
_FAILED: dict[str, tuple[float, str]] = {}  # provider+key prefix -> (time, error): stop retrying a dead key for a while
_HTTP = requests.Session()

IMAGE_PROVIDERS = {"gemini", "openai", "xai", "openrouter"}
FILE_RE = re.compile(r"^[a-f0-9]{24}\.(?:png|jpg|jpeg|webp)$")
_GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta"
_GEMINI_FALLBACK_MODELS = ["gemini-2.5-flash-image", "gemini-3-pro-image-preview", "imagen-4.0-fast-generate-001",
                           "imagen-4.0-generate-001", "gemini-2.0-flash-preview-image-generation"]
_OPENAI_MODELS = ["gpt-image-1-mini", "gpt-image-1", "dall-e-3"]
_XAI_MODELS = ["grok-2-image", "grok-2-image-1212"]
_OPENROUTER_MODELS = ["google/gemini-2.5-flash-image", "google/gemini-2.5-flash-image-preview"]
_gemini_models_cache: dict[str, tuple[float, list[str]]] = {}

_LIGHTS = ["soft morning window light", "bright airy daylight", "warm golden-hour light", "clean even studio lighting",
           "natural overcast daylight", "warm cosy interior light", "crisp cool daylight", "late afternoon sun"]
_FRAMES = ["wide shot", "medium shot", "close-up detail shot", "candid documentary shot", "eye-level shot",
           "over-the-shoulder shot", "three-quarter view", "shallow depth-of-field shot"]


def supports_images(provider: str) -> bool:
    return (provider or "").lower() in IMAGE_PROVIDERS


# --------------------------------------------------------------------------- prompts

def scenes_for(sector: str, queries: list[str]) -> list[str]:
    """Scene descriptions for one vertical: its photo phrases first, then common business scenes."""
    s = (sector or "local business").strip().lower()
    base = [f"{q} in a real, modern {s} setting" for q in queries if q]
    base += [
        f"a friendly team of {s} professionals at work",
        f"a welcoming, modern {s} workspace interior with no people",
        f"close-up of the tools and equipment used in {s}",
        f"a happy customer being helped by a {s} professional",
        f"a {s} professional explaining options to a client",
        f"a calm, tidy {s} reception or front desk",
        f"hands of a {s} professional doing careful, skilled work",
    ]
    return list(dict.fromkeys(base))


def photo_prompt(scene: str, sector: str, variant: int) -> str:
    light = _LIGHTS[variant % len(_LIGHTS)]
    frame = _FRAMES[(variant * 3 + 1) % len(_FRAMES)]
    return (
        f"Professional editorial stock photograph for a {sector or 'business'} company website: {scene}. "
        f"{frame}, {light}, realistic, natural colours, sharp focus, high detail, modern and authentic, "
        "diverse real-looking people where people appear. Landscape 16:9 composition. "
        "No text, no letters, no logos, no watermarks, no signage, no borders, not an illustration."
    )


# --------------------------------------------------------------------------- providers

def _err_text(r: requests.Response) -> str:
    try:
        j = r.json()
        msg = (j.get("error") or {}).get("message") if isinstance(j.get("error"), dict) else j.get("error")
        return str(msg or j)[:1500]
    except Exception:
        return (r.text or "")[:1500]


def _friendly(provider: str, err: str) -> str:
    """Plain-language reasons for the errors people actually hit."""
    e = err or ""
    if provider == "gemini" and re.search(r"free_tier|Free Tier", e) and "limit: 0" in e:
        return ("this Gemini key is on Google's free tier, which allows 0 image generations. Turn on billing for the key's "
                "project in Google AI Studio (about $0.04 per image with gemini-2.5-flash-image), or use an OpenAI key")
    if re.search(r"HTTP 429", e) and re.search(r"quota|billing", e, re.I):
        return f"{provider} image quota used up or billing not enabled for this key: {e[:160]}"
    if re.search(r"HTTP 401|API key not valid|invalid.*key", e, re.I):
        return f"{provider} rejected the API key"
    if provider == "openai" and re.search(r"verif", e, re.I):
        return "OpenAI requires organization verification for gpt-image models (platform.openai.com > Settings > Organization)"
    return e


def _gemini_image_models(key: str) -> list[str]:
    hit = _gemini_models_cache.get(key[:12])
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    found: list[str] = []
    try:
        r = _HTTP.get(f"{_GEMINI_BASE}/models", params={"pageSize": 1000}, headers={"x-goog-api-key": key}, timeout=20)
        if r.ok:
            for m in r.json().get("models") or []:
                name = (m.get("name") or "").replace("models/", "")
                methods = m.get("supportedGenerationMethods") or []
                if ("imagen" in name and "predict" in methods) or ("image" in name and "generateContent" in methods
                                                                   and "gemini" in name):
                    found.append(name)
    except Exception:
        pass

    def score(n: str) -> tuple:
        return ("flash-image" not in n, "imagen" not in n, "preview" in n or "exp" in n, "ultra" in n, n)

    models = sorted(set(found), key=score) or list(_GEMINI_FALLBACK_MODELS)
    _gemini_models_cache[key[:12]] = (time.time(), models)
    return models


def _gemini_generate(key: str, model: str, prompt: str) -> tuple[bytes | None, str, str]:
    headers = {"x-goog-api-key": key, "Content-Type": "application/json"}
    if "imagen" in model:
        body = {"instances": [{"prompt": prompt}], "parameters": {"sampleCount": 1, "aspectRatio": "16:9"}}
        r = _HTTP.post(f"{_GEMINI_BASE}/models/{model}:predict", json=body, headers=headers, timeout=120)
        if not r.ok:
            return None, "", f"HTTP {r.status_code}: {_err_text(r)}"
        for p in r.json().get("predictions") or []:
            if p.get("bytesBase64Encoded"):
                return base64.b64decode(p["bytesBase64Encoded"]), p.get("mimeType") or "image/png", ""
        return None, "", "no image returned (blocked by safety filter?)"
    cfg: dict = {"responseModalities": ["TEXT", "IMAGE"]}
    if "2.0" not in model:
        cfg["imageConfig"] = {"aspectRatio": "16:9"}
    body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}], "generationConfig": cfg}
    r = _HTTP.post(f"{_GEMINI_BASE}/models/{model}:generateContent", json=body, headers=headers, timeout=120)
    if r.status_code == 400 and "imageConfig" in r.text:
        cfg.pop("imageConfig", None)
        r = _HTTP.post(f"{_GEMINI_BASE}/models/{model}:generateContent", json=body, headers=headers, timeout=120)
    if not r.ok:
        return None, "", f"HTTP {r.status_code}: {_err_text(r)}"
    for cand in r.json().get("candidates") or []:
        for part in (cand.get("content") or {}).get("parts") or []:
            inline = part.get("inlineData") or part.get("inline_data")
            if inline and inline.get("data"):
                return base64.b64decode(inline["data"]), inline.get("mimeType") or inline.get("mime_type") or "image/png", ""
    return None, "", "no image returned (blocked by safety filter?)"


def _openai_like_generate(base: str, key: str, model: str, prompt: str) -> tuple[bytes | None, str, str]:
    body: dict = {"model": model, "prompt": prompt, "n": 1}
    if model.startswith("gpt-image"):
        body.update({"size": "1536x1024", "quality": "medium", "output_format": "jpeg", "output_compression": 82})
    elif model.startswith("dall-e"):
        body.update({"size": "1792x1024", "response_format": "b64_json"})
    else:
        body["response_format"] = "b64_json"
    r = _HTTP.post(f"{base}/images/generations", json=body, headers={"Authorization": f"Bearer {key}"}, timeout=180)
    if not r.ok:
        return None, "", f"HTTP {r.status_code}: {_err_text(r)}"
    for d in r.json().get("data") or []:
        if d.get("b64_json"):
            mime = "image/jpeg" if body.get("output_format") == "jpeg" else "image/png"
            return base64.b64decode(d["b64_json"]), mime, ""
        if d.get("url"):
            img = _HTTP.get(d["url"], timeout=60)
            if img.ok:
                return img.content, img.headers.get("content-type", "image/png"), ""
    return None, "", "no image returned"


def _openrouter_generate(key: str, model: str, prompt: str) -> tuple[bytes | None, str, str]:
    body = {"model": model, "modalities": ["image", "text"], "messages": [{"role": "user", "content": prompt}]}
    r = _HTTP.post("https://openrouter.ai/api/v1/chat/completions", json=body,
                   headers={"Authorization": f"Bearer {key}"}, timeout=180)
    if not r.ok:
        return None, "", f"HTTP {r.status_code}: {_err_text(r)}"
    for ch in r.json().get("choices") or []:
        for im in ((ch.get("message") or {}).get("images") or []):
            url = ((im.get("image_url") or {}).get("url") or "")
            m = re.match(r"data:(image/[a-z]+);base64,(.+)$", url, re.S)
            if m:
                return base64.b64decode(m.group(2)), m.group(1), ""
    return None, "", "no image returned"


def _models_for(provider: str, key: str, model: str) -> list[str]:
    if model:
        return [model]
    if provider == "gemini":
        return _gemini_image_models(key)
    return {"openai": _OPENAI_MODELS, "xai": _XAI_MODELS, "openrouter": _OPENROUTER_MODELS}.get(provider, [])


def generate_image(provider: str, key: str, prompt: str, model: str = "") -> tuple[bytes | None, str, str, str]:
    """One image. Returns (bytes, mime, model_used, error). Tries the provider's image models in order."""
    provider = (provider or "").lower()
    if provider not in IMAGE_PROVIDERS:
        return None, "", "", f"{provider or 'This AI'} cannot create images"
    if not key:
        return None, "", "", "no AI API key entered"
    errors = []
    for m in _models_for(provider, key, model)[:4]:
        try:
            if provider == "gemini":
                data, mime, err = _gemini_generate(key, m, prompt)
            elif provider == "openai":
                data, mime, err = _openai_like_generate("https://api.openai.com/v1", key, m, prompt)
            elif provider == "xai":
                data, mime, err = _openai_like_generate("https://api.x.ai/v1", key, m, prompt)
            else:
                data, mime, err = _openrouter_generate(key, m, prompt)
        except Exception as exc:
            data, mime, err = None, "", str(exc)[:160]
        if data and len(data) > 5000:
            return data, mime, m, ""
        friendly = _friendly(provider, err)
        if "free tier" in friendly or "rejected the API key" in friendly:
            return None, "", "", friendly  # same answer for every model
        errors.append(f"{m}: {friendly or 'empty image'}")
        # A bad key or no billing fails the same way on every model: stop early.
        if re.search(r"HTTP (401|403)\b|API key not valid|billing|quota|insufficient", err or "", re.I) and not re.search(
                r"not found|not supported|does not exist|unknown model", err or "", re.I):
            break
    return None, "", "", "; ".join(e[:300] for e in errors)[:600]


# --------------------------------------------------------------------------- cache + pools

def _load_index() -> dict:
    global _index
    if _index is None:
        try:
            with open(_INDEX_FILE, encoding="utf-8") as fh:
                _index = json.load(fh)
        except Exception:
            _index = {}
    return _index


def _save_index() -> None:
    try:
        os.makedirs(AI_DIR, exist_ok=True)
        tmp = _INDEX_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_index or {}, fh, indent=1)
        os.replace(tmp, _INDEX_FILE)
    except Exception:
        pass


def _ext(mime: str) -> str:
    return {"image/jpeg": "jpg", "image/jpg": "jpg", "image/webp": "webp"}.get((mime or "").lower(), "png")


def _make_one(provider: str, key: str, model: str, prompt: str, alt: str, tag: str) -> tuple[dict | None, str]:
    name_hash = hashlib.sha1(f"{provider}|{model}|{tag}|{prompt}".encode()).hexdigest()[:24]
    for ext in ("jpg", "png", "webp"):
        if os.path.exists(os.path.join(AI_DIR, f"{name_hash}.{ext}")):
            return {"file": f"{name_hash}.{ext}", "alt": alt, "prompt": prompt}, ""
    data, mime, used, err = generate_image(provider, key, prompt, model)
    if not data:
        return None, err
    fname = f"{name_hash}.{_ext(mime)}"
    os.makedirs(AI_DIR, exist_ok=True)
    with open(os.path.join(AI_DIR, fname), "wb") as fh:
        fh.write(data)
    return {"file": fname, "alt": alt, "prompt": prompt, "model": used}, ""


def _generate_set(provider: str, key: str, model: str, jobs: list[tuple[str, str, str]], parallel: int = 3) -> tuple[list[dict], str]:
    """jobs: (prompt, alt, tag). Returns (images, first_error). Stops early if the first images all fail."""
    out: list[dict] = []
    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as ex:
        first = list(ex.map(lambda j: _make_one(provider, key, model, *j), jobs[:parallel]))
        for img, err in first:
            (out.append(img) if img else errors.append(err))
        if out:  # the key works: make the rest
            for img, err in ex.map(lambda j: _make_one(provider, key, model, *j), jobs[parallel:]):
                (out.append(img) if img else errors.append(err))
    return out, (errors[0] if errors and not out else "")


def _is_fatal(err: str) -> bool:
    """Errors that will not go away by retrying soon (bad key, no billing, no image model)."""
    return bool(re.search(r"HTTP (400|401|403|404)\b|API key|billing|paid|free tier|not available|not supported|"
                          r"cannot create|not found|verif|organization|rejected", err or "", re.I))


def _fail_key(provider: str, key: str) -> str:
    return f"{provider}:{hashlib.sha1(key.encode()).hexdigest()[:10]}"


def ai_pool(provider: str, key: str, pool_key: str, sector: str, queries: list[str],
            size: int = 10, model: str = "") -> tuple[list[dict], str]:
    """The cached AI photo set for one vertical, generating missing images on first use."""
    provider = (provider or "").lower()
    if not supports_images(provider):
        return [], f"{provider or 'the selected AI'} cannot create images (use Gemini, OpenAI, Grok or OpenRouter)"
    fk = _fail_key(provider, key)
    failed = _FAILED.get(fk)
    if failed and time.time() - failed[0] < 600:
        return [], failed[1]
    idx_key = f"{provider}::{pool_key}"
    with _POOL_LOCKS_GUARD:
        lock = _POOL_LOCKS.setdefault(idx_key, threading.Lock())
    with lock:  # one generator per vertical; other sites of the vertical wait and reuse it
        with _INDEX_LOCK:
            have = [i for i in _load_index().get(idx_key, []) if os.path.exists(os.path.join(AI_DIR, i["file"]))]
        if len(have) >= size:
            return have[:size], ""
        scenes = scenes_for(sector, queries)
        jobs = []
        for v in range(len(have), size):
            scene = scenes[v % len(scenes)]
            jobs.append((photo_prompt(scene, sector, v), f"{sector}: {scene}"[:140], f"pool{v}"))
        made, err = _generate_set(provider, key, model, jobs)
        if not made and not have:
            if _is_fatal(err):
                _FAILED[fk] = (time.time(), err)
            return [], err or "image generation failed"
        with _INDEX_LOCK:
            _load_index()[idx_key] = have + made
            _save_index()
        return have + made, ""


def unique_set(provider: str, key: str, domain: str, sector: str, queries: list[str],
               count: int = 4, model: str = "") -> tuple[list[dict], str]:
    """Fresh photos made only for this domain."""
    provider = (provider or "").lower()
    if not supports_images(provider):
        return [], f"{provider or 'the selected AI'} cannot create images (use Gemini, OpenAI, Grok or OpenRouter)"
    fk = _fail_key(provider, key)
    failed = _FAILED.get(fk)
    if failed and time.time() - failed[0] < 600:
        return [], failed[1]
    scenes = scenes_for(sector, queries)
    rnd = random.Random(domain)
    rnd.shuffle(scenes)
    base = int(hashlib.sha1(domain.encode()).hexdigest()[:4], 16)
    jobs = [(photo_prompt(scenes[i % len(scenes)], sector, base + i), f"{sector}: {scenes[i % len(scenes)]}"[:140],
             f"{domain}#{i}") for i in range(count)]
    made, err = _generate_set(provider, key, model, jobs, parallel=min(3, count))
    if not made and _is_fatal(err):
        _FAILED[fk] = (time.time(), err)
    return made, err


def file_path(name: str) -> str | None:
    """Disk path of a generated image, or None for anything that is not one of ours."""
    if not FILE_RE.match(name or ""):
        return None
    path = os.path.join(AI_DIR, name)
    return path if os.path.isfile(path) else None
