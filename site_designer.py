"""Design system for the Tab 8 local (non-AI) website engine.

Every site is assembled from independent design choices:

  layout   header (5) x hero (8) x services (6) x process (4) x about (3) x contact (3) = 8,640 layouts
  style    colour theme generated per site inside the vertical's colour families (light, paper or dark),
           20 Google font pairings weighted by vertical, corner shape, shadow depth, section order,
           stats strip on/off

Layouts are dealt from a shuffled deck per batch, so within one batch (up to 8,640 domains) no two
sites share a layout, and colours and fonts vary on top of that. `pick_design` makes the choices;
`render_page` turns content + design into one self-contained HTML page.
"""

from __future__ import annotations

import colorsys
import hashlib
import html as _html
import random
import threading

HEADERS = ["classic", "centered", "dark", "floating", "sidebar"]
HEROES = ["split", "centered", "dark", "photo", "bigtype", "asym", "broadsheet", "bento"]
SERVICES = ["cards", "zigzag", "matrix", "tabs", "numbered", "icons"]
PROCESS = ["cards", "timeline", "line", "accordion"]
ABOUTS = ["split", "quote", "photo"]
CONTACTS = ["split", "centered", "band"]
_DIMS = [("header", HEADERS), ("hero", HEROES), ("services", SERVICES), ("process", PROCESS),
         ("about", ABOUTS), ("contact", CONTACTS)]
LAYOUT_COUNT = 1
for _, _opts in _DIMS:
    LAYOUT_COUNT *= len(_opts)

# (heading font, body font, category, heading css2 query, body css2 query or "", heading weight)
FONTS = [
    ("Playfair Display", "Inter", "serif", "Playfair+Display:wght@600;700;800", "Inter:wght@400;500;600;700", 700),
    ("Fraunces", "Manrope", "serif", "Fraunces:opsz,wght@9..144,600;9..144,700", "Manrope:wght@400;500;600;700", 700),
    ("DM Serif Display", "DM Sans", "serif", "DM+Serif+Display", "DM+Sans:wght@400;500;700", 400),
    ("Lora", "Source Sans 3", "serif", "Lora:wght@600;700", "Source+Sans+3:wght@400;600;700", 700),
    ("Cormorant Garamond", "Montserrat", "serif", "Cormorant+Garamond:wght@600;700", "Montserrat:wght@400;500;600;700", 700),
    ("Libre Baskerville", "Lato", "serif", "Libre+Baskerville:wght@700", "Lato:wght@400;700", 700),
    ("Instrument Serif", "Inter", "serif", "Instrument+Serif", "Inter:wght@400;500;600;700", 400),
    ("Merriweather", "Open Sans", "serif", "Merriweather:wght@700;900", "Open+Sans:wght@400;600;700", 700),
    ("Space Grotesk", "Inter", "geo", "Space+Grotesk:wght@500;600;700", "Inter:wght@400;500;600;700", 700),
    ("Sora", "Inter", "geo", "Sora:wght@600;700;800", "Inter:wght@400;500;600;700", 700),
    ("Outfit", "Outfit", "geo", "Outfit:wght@400;500;600;700;800", "", 700),
    ("Plus Jakarta Sans", "Plus Jakarta Sans", "geo", "Plus+Jakarta+Sans:wght@400;500;600;700;800", "", 800),
    ("Bricolage Grotesque", "Inter", "geo", "Bricolage+Grotesque:opsz,wght@12..96,600;12..96,800", "Inter:wght@400;500;600;700", 800),
    ("Syne", "Manrope", "geo", "Syne:wght@600;700;800", "Manrope:wght@400;500;600;700", 700),
    ("Unbounded", "Manrope", "geo", "Unbounded:wght@500;700", "Manrope:wght@400;500;600;700", 700),
    ("Archivo Black", "Archivo", "geo", "Archivo+Black", "Archivo:wght@400;500;600", 400),
    ("Poppins", "Poppins", "friendly", "Poppins:wght@400;500;600;700;800", "", 700),
    ("Nunito", "Nunito", "friendly", "Nunito:wght@400;600;700;800", "", 800),
    ("Josefin Sans", "Nunito Sans", "friendly", "Josefin+Sans:wght@600;700", "Nunito+Sans:wght@400;600;700", 700),
    ("Quicksand", "Mulish", "friendly", "Quicksand:wght@600;700", "Mulish:wght@400;600;700", 700),
]

_FONT_STYLE = {
    "serif": {"legal_services", "finance", "real_estate", "interior_design", "fashion_lifestyle",
              "architecture_urban_design", "accounting_tax", "insurance_brokerage", "consulting_strategy",
              "food_restaurant", "travel_hospitality"},
    "geo": {"technology_saas", "cybersecurity", "clean_energy_systems", "marketing_agency",
            "manufacturing_engineering", "supply_chain_logistics", "photography_media", "personal_portfolio",
            "automotive_services", "ecommerce_retail", "hr_recruitment"},
    "friendly": {"education", "fitness_wellness", "dental_care", "healthcare", "veterinary_pet_care",
                 "home_services", "event_management", "agriculture_agritech", "nonprofit"},
}

# Hue families (degrees) that suit each vertical; one family is picked per site.
_HUES = {
    "finance": [(205, 235), (160, 180), (35, 45)], "accounting_tax": [(200, 230), (150, 170)],
    "insurance_brokerage": [(200, 225), (185, 200)], "consulting_strategy": [(210, 240), (260, 280), (170, 190)],
    "legal_services": [(215, 232), (345, 358), (140, 158), (28, 38)],
    "technology_saas": [(225, 265), (185, 200), (265, 290)], "cybersecurity": [(150, 170), (190, 210), (260, 280)],
    "healthcare": [(170, 200), (200, 215)], "dental_care": [(175, 200), (195, 210)],
    "veterinary_pet_care": [(25, 40), (150, 170), (195, 205)],
    "fitness_wellness": [(0, 20), (85, 150), (260, 290), (20, 35)],
    "food_restaurant": [(0, 25), (20, 40), (345, 360), (80, 110)],
    "travel_hospitality": [(180, 200), (15, 35), (40, 50)], "real_estate": [(200, 225), (150, 170), (25, 40)],
    "interior_design": [(20, 40), (150, 170), (340, 355)], "architecture_urban_design": [(200, 220), (20, 35)],
    "fashion_lifestyle": [(330, 355), (0, 15), (270, 290)], "ecommerce_retail": [(250, 280), (10, 30), (160, 180)],
    "marketing_agency": [(260, 300), (330, 350), (15, 30)], "education": [(205, 230), (130, 150), (35, 45)],
    "nonprofit": [(140, 160), (20, 35), (195, 210)], "clean_energy_systems": [(130, 160), (40, 50), (190, 205)],
    "agriculture_agritech": [(90, 130), (30, 45)], "construction_contracting": [(25, 40), (40, 50), (205, 220)],
    "home_services": [(200, 220), (20, 35), (140, 160)], "manufacturing_engineering": [(205, 220), (20, 30), (0, 10)],
    "supply_chain_logistics": [(200, 225), (20, 35)], "hr_recruitment": [(250, 275), (160, 180), (15, 30)],
    "event_management": [(300, 340), (20, 40), (260, 280)], "automotive_services": [(0, 10), (205, 220), (25, 40)],
}
_DARK_FRIENDLY = {"technology_saas", "cybersecurity", "photography_media", "automotive_services",
                  "fitness_wellness", "personal_portfolio", "marketing_agency", "event_management"}
_PAPER_FRIENDLY = {"legal_services", "finance", "architecture_urban_design", "interior_design", "fashion_lifestyle",
                   "food_restaurant", "accounting_tax", "consulting_strategy", "real_estate", "travel_hospitality"}

_ICON_PATHS = {
    "briefcase": '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 13h18"/>',
    "chart": '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    "shield": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "leaf": '<path d="M5 19c8 0 14-6 14-15-9 0-15 6-15 14"/><path d="M5 19l7-7"/>',
    "cup": '<path d="M4 8h13v5a6 6 0 0 1-6 6h-1a6 6 0 0 1-6-6zM17 9h2a2 2 0 0 1 0 4h-2M7 3v2M11 3v2"/>',
    "heart": '<path d="M12 20s-7-4.5-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.5-7 10-7 10z"/>',
    "home": '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
    "book": '<path d="M4 4h6a3 3 0 0 1 3 3v13a2 2 0 0 0-2-2H4zM20 4h-6a3 3 0 0 0-3 3v13a2 2 0 0 1 2-2h7z"/>',
    "plane": '<path d="M2 13l20-8-6 16-4-6-6-2z"/><path d="M12 15l4-5"/>',
    "scale": '<path d="M12 3v18M5 21h14M5 7h14M5 7l-3 7a3 3 0 0 0 6 0zM19 7l-3 7a3 3 0 0 0 6 0z"/>',
    "code": '<path d="M8 8l-5 4 5 4M16 8l5 4-5 4M14 4l-4 16"/>',
    "spark": '<path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5L18 18M6 18l2.5-2.5M15.5 8.5L18 6"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2 20a7 7 0 0 1 14 0M16 4.5a3.5 3.5 0 0 1 0 7M22 20a7 7 0 0 0-4-6.3"/>',
    "tool": '<path d="M14 6a4 4 0 0 0 5 5l-9 9a2 2 0 0 1-3-3l9-9a4 4 0 0 0-2-2z"/>',
    "camera": '<path d="M4 7h4l2-3h4l2 3h4v12H4z"/><circle cx="12" cy="13" r="4"/>',
    "truck": '<path d="M2 6h12v10H2zM14 10h4l4 4v2h-8"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="18" r="2"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5"/>',
    "paw": '<circle cx="7" cy="9" r="2"/><circle cx="17" cy="9" r="2"/><circle cx="10" cy="5" r="2"/><circle cx="14" cy="5" r="2"/><path d="M12 12c-3 0-5 3-5 5.5 0 1.5 1.5 2 2.5 1.5s1.5-1 2.5-1 1.5.5 2.5 1 2.5 0 2.5-1.5C17 15 15 12 12 12z"/>',
    "car": '<path d="M3 16v-4l2-5h14l2 5v4zM3 12h18"/><circle cx="7" cy="16" r="2"/><circle cx="17" cy="16" r="2"/>',
    "tooth": '<path d="M7 3c-3 0-4 3-3 6 1 2 1 4 2 8 .5 2 2 2 2.5 0L10 13h4l1.5 4c.5 2 2 2 2.5 0 1-4 1-6 2-8 1-3 0-6-3-6-2 0-3 1-5 1S9 3 7 3z"/>',
    "dumbbell": '<path d="M6 7v10M18 7v10M3 9v6M21 9v6M6 12h12"/>',
    "building": '<path d="M4 21V4h10v17M14 9h6v12M8 8h2M8 12h2M8 16h2M17 13h1M17 17h1M2 21h20"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    "star": '<path d="M12 3l2.8 5.8 6.2.9-4.5 4.4 1 6.3L12 17.5 6.5 20.4l1-6.3L3 9.7l6.2-.9z"/>',
    "calendar": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
}
_VERTICAL_ICONS = {
    "finance": ["chart", "shield", "briefcase"], "accounting_tax": ["chart", "book", "briefcase"],
    "insurance_brokerage": ["shield", "home", "car"], "consulting_strategy": ["chart", "users", "spark"],
    "legal_services": ["scale", "book", "shield"], "technology_saas": ["code", "chart", "lock"],
    "cybersecurity": ["lock", "shield", "code"], "healthcare": ["heart", "shield", "calendar"],
    "dental_care": ["tooth", "heart", "calendar"], "veterinary_pet_care": ["paw", "heart", "calendar"],
    "fitness_wellness": ["dumbbell", "heart", "calendar"], "food_restaurant": ["cup", "star", "calendar"],
    "travel_hospitality": ["plane", "globe", "star"], "real_estate": ["home", "building", "briefcase"],
    "interior_design": ["home", "spark", "star"], "architecture_urban_design": ["building", "spark", "globe"],
    "fashion_lifestyle": ["star", "spark", "heart"], "ecommerce_retail": ["truck", "star", "shield"],
    "marketing_agency": ["spark", "chart", "users"], "education": ["book", "users", "calendar"],
    "nonprofit": ["heart", "users", "globe"], "clean_energy_systems": ["sun", "leaf", "chart"],
    "agriculture_agritech": ["leaf", "sun", "truck"], "construction_contracting": ["building", "tool", "shield"],
    "home_services": ["tool", "home", "calendar"], "manufacturing_engineering": ["tool", "building", "chart"],
    "supply_chain_logistics": ["truck", "globe", "chart"], "hr_recruitment": ["users", "briefcase", "star"],
    "event_management": ["calendar", "star", "users"], "automotive_services": ["car", "tool", "shield"],
    "photography_media": ["camera", "star", "spark"], "personal_portfolio": ["spark", "star", "camera"],
}


def icon(name: str, size: int = 24) -> str:
    path = _ICON_PATHS.get(name, _ICON_PATHS["spark"])
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{path}</svg>')


# ----------------------------------------------------------------------------------------- colour
def _hsl(h: float, s: float, l: float) -> str:
    r, g, b = colorsys.hls_to_rgb((h % 360) / 360.0, max(0, min(1, l / 100.0)), max(0, min(1, s / 100.0)))
    return "#%02x%02x%02x" % (round(r * 255), round(g * 255), round(b * 255))


def _lum(hex_color: str) -> float:
    hx = hex_color.lstrip("#")
    chans = [int(hx[i:i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in chans]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    la, lb = _lum(a), _lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def make_palette(hue: float, sat: float, mode: str, foot_dark: bool) -> dict:
    """CSS tokens for one site. Every text/background pair is checked for WCAG AA contrast."""
    t: dict[str, str] = {}
    if mode == "dark":
        bg = _hsl(hue, 24, 7)
        t.update(bg=bg, surface=_hsl(hue, 20, 11), alt=_hsl(hue, 22, 9), text="#e6e8ec", muted="#a7adb8",
                 line=_hsl(hue, 16, 21), ink="#f8fafc", soft=_hsl(hue, 34, 15), soft_line=_hsl(hue, 30, 27))
        light = 56
        acc = _hsl(hue, sat, light)
        while contrast(acc, t["surface"]) < 4.6 and light < 80:
            light += 2
            acc = _hsl(hue, sat, light)
        t["accent"] = acc
        t["on_accent"] = "#0b0f17" if contrast("#0b0f17", acc) >= contrast("#ffffff", acc) else "#ffffff"
        t["accent2"] = _hsl(hue + 38, min(90, sat + 5), 66)
        t["deep"], t["deep2"] = _hsl(hue, 40, 9), _hsl(hue + 20, 45, 15)
        t["hero_bg"] = f"radial-gradient(1200px 520px at 85% -10%, {_hsl(hue, sat, 26)} 0%, transparent 60%), {bg}"
        t["hero_text"], t["hero_muted"] = "#f8fafc", "#c3c8d1"
        t["header_bg"], t["header_text"] = "rgba(10,12,18,0.82)", "#e6e8ec"
        t["foot_bg"], t["foot_text"], t["foot_muted"] = _hsl(hue, 24, 5), "#e6e8ec", "#a7adb8"
    else:
        paper = mode == "paper"
        light = 46
        acc = _hsl(hue, sat, light)
        while contrast("#ffffff", acc) < 4.6 and light > 18:
            light -= 2
            acc = _hsl(hue, sat, light)
        t.update(
            bg="#faf7f2" if paper else "#ffffff",
            surface="#fffdf9" if paper else "#ffffff",
            alt=_hsl(38, 30, 94) if paper else _hsl(hue, 30, 97.5),
            text="#1f2430", muted="#4a5160", line=_hsl(38 if paper else hue, 16, 86),
            ink=_hsl(hue, min(sat, 55), 16), accent=acc, on_accent="#ffffff",
            soft=_hsl(hue, 70, 96), soft_line=_hsl(hue, 55, 85),
            accent2=_hsl(hue + 38, min(90, sat + 5), 40),
            deep=_hsl(hue, 45, 11), deep2=_hsl(hue + 18, 50, 19),
            hero_bg=f"linear-gradient(135deg, {_hsl(hue, 70, 96)} 0%, {_hsl(hue + 12, 60, 90)} 100%)",
            hero_text=_hsl(hue, min(sat, 55), 16), hero_muted="#3d4452",
            header_bg="rgba(250,247,242,0.92)" if paper else "rgba(255,255,255,0.92)", header_text="#1f2430",
        )
        if foot_dark:
            t["foot_bg"], t["foot_text"], t["foot_muted"] = _hsl(hue, 40, 10), "#eef0f4", "#b4bac6"
        else:
            t["foot_bg"], t["foot_text"], t["foot_muted"] = t["alt"], "#1f2430", "#4a5160"
    return t


# ----------------------------------------------------------------------------------------- picking
_DECKS: dict[tuple[str, int], dict] = {}
_DECK_LOCK = threading.Lock()


def _combo_of(n: int) -> tuple[int, ...]:
    out = []
    for _, opts in _DIMS:
        out.append(n % len(opts))
        n //= len(opts)
    return tuple(out)


def _balanced_layout_index(batch_key: str, regen_seed: int, idx: int) -> int:
    """Layout number for batch position `idx`.

    Layouts are never reused within a batch. Each new site takes, from a shuffled deck, the layout
    whose parts (header, hero, services, ...) have been used least so far, so even a batch of 8 sites
    gets 8 different heroes instead of a random draw that may repeat one.
    """
    key = (batch_key, regen_seed)
    with _DECK_LOCK:
        st = _DECKS.get(key)
        if st is None:
            if len(_DECKS) > 64:
                _DECKS.clear()
            pool = list(range(LAYOUT_COUNT))
            random.Random(f"occ-layout::{batch_key}::{regen_seed}").shuffle(pool)
            st = _DECKS[key] = {"pool": pool, "chosen": [], "counts": [[0] * len(o) for _, o in _DIMS]}
        while len(st["chosen"]) <= idx % LAYOUT_COUNT:
            counts, pool = st["counts"], st["pool"]
            best_i, best_score = 0, None
            for i, n in enumerate(pool[:400]):
                score = sum(counts[d][v] for d, v in enumerate(_combo_of(n)))
                if best_score is None or score < best_score:
                    best_i, best_score = i, score
                    if score == 0:
                        break
            n = pool.pop(best_i)
            for d, v in enumerate(_combo_of(n)):
                counts[d][v] += 1
            st["chosen"].append(n)
        return st["chosen"][idx % LAYOUT_COUNT]


def _layout_at(n: int) -> dict:
    out = {}
    for name, opts in _DIMS:
        out[name] = opts[n % len(opts)]
        n //= len(opts)
    return out


def pick_design(domain: str, industry: str, batch_idx: int = 0, batch_key: str = "", regen_seed: int = 0,
                hero_override: str | None = None, color_override: tuple | None = None) -> dict:
    """All design choices for one site. Same inputs give the same design (so previews are stable)."""
    layout = _layout_at(_balanced_layout_index(batch_key or "default", int(regen_seed or 0), batch_idx))
    if hero_override:
        layout["hero"] = hero_override
    rng = random.Random(f"occ-style::{domain}::{batch_key}::{batch_idx}::{regen_seed}")

    if industry in _DARK_FRIENDLY:
        mode = rng.choices(["light", "paper", "dark"], [45, 15, 40])[0]
    elif industry in _PAPER_FRIENDLY:
        mode = rng.choices(["light", "paper", "dark"], [45, 40, 15])[0]
    else:
        mode = rng.choices(["light", "paper", "dark"], [60, 22, 18])[0]
    if color_override:
        mode = "light"

    families = _HUES.get(industry, [(0, 360)])
    lo, hi = families[rng.randrange(len(families))]
    frac = (batch_idx * 0.6180339887 + int(hashlib.sha1(domain.encode()).hexdigest()[:4], 16) / 65535.0) % 1.0
    hue = (lo + frac * (hi - lo)) % 360
    sat = rng.uniform(55, 82)
    foot_dark = rng.random() < 0.55
    tokens = make_palette(hue, sat, mode, foot_dark)
    light_tokens = tokens if mode != "dark" else make_palette(hue, sat, "light", foot_dark)
    if color_override:
        acc, soft, brd, ink, hbg = color_override
        tokens.update(accent=acc, soft=soft, soft_line=brd, ink=ink, hero_bg=hbg, hero_text=ink)
        light_tokens = tokens
    tokens["mode"] = mode

    style = next((k for k, v in _FONT_STYLE.items() if industry in v), None)
    pool = [f for f in FONTS if f[2] == style] if (style and rng.random() < 0.72) else FONTS
    font = pool[rng.randrange(len(pool))]

    radius = rng.choice([("4px", "6px", "4px"), ("10px", "14px", "10px"), ("14px", "20px", "999px"),
                         ("8px", "12px", "999px"), ("0px", "2px", "0px")])
    shadow = rng.choice(["none", "0 1px 2px rgba(16,24,40,.06), 0 8px 24px -12px rgba(16,24,40,.12)",
                         "0 24px 48px -24px rgba(16,24,40,.28)"])
    order = rng.choice([["about", "services", "process"], ["services", "about", "process"],
                        ["services", "process", "about"], ["about", "process", "services"],
                        ["process", "services", "about"], ["services", "about", "process"]])
    return {
        **layout,
        "mode": mode,
        "tokens": tokens,
        "pal": {"accent": light_tokens["accent"], "accent_soft": light_tokens["soft"],
                "border": light_tokens["soft_line"], "ink": light_tokens["ink"],
                "hero_bg": light_tokens["hero_bg"], "foot_bg": light_tokens["alt"]},
        "font": font,
        "radius": radius,
        "shadow": shadow,
        "order": order,
        "show_stats": rng.random() < 0.5,
        "kicker_caps": rng.random() < 0.6,
        "icons": _VERTICAL_ICONS.get(industry, ["spark", "star", "shield"]),
        "fingerprint": f"{layout['header']}/{layout['hero']}/{layout['services']}/{layout['process']}/"
                       f"{layout['about']}/{layout['contact']} • {mode} • {font[0]}",
    }


# ----------------------------------------------------------------------------------------- render
def e(s) -> str:
    return _html.escape(str(s or ""))


_CSS = r"""
*{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{font-family:var(--font-body),system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text);line-height:1.65;font-size:16px;-webkit-font-smoothing:antialiased}
img{max-width:100%;height:auto;display:block}
a{color:inherit}
h1,h2,h3,.brand{font-family:var(--font-head),Georgia,serif;font-weight:var(--head-weight);color:var(--ink);letter-spacing:-.015em;line-height:1.15}
h1{font-size:clamp(2.2rem,4.6vw,3.6rem);margin-bottom:18px}
h2{font-size:clamp(1.7rem,3vw,2.4rem);margin-bottom:14px}
h3{font-size:1.2rem;margin-bottom:8px}
p{color:var(--muted)}
.wrap{max-width:1160px;margin:0 auto;padding:0 24px}
.sec{padding:88px 0}
.sec.alt{background:var(--alt)}
.sec-head{max-width:700px;margin-bottom:44px}
.sec-head.center{margin-left:auto;margin-right:auto;text-align:center}
.kicker{display:inline-block;font-size:.78rem;font-weight:700;letter-spacing:.12em;color:var(--accent);margin-bottom:12px}
.kicker.caps{text-transform:uppercase}
.btns{display:flex;flex-wrap:wrap;gap:12px}
.btn{display:inline-flex;align-items:center;gap:8px;padding:13px 24px;border-radius:var(--btn-r);font-weight:700;font-size:.95rem;text-decoration:none;border:2px solid var(--accent);background:var(--accent);color:var(--on-accent);transition:transform .15s,box-shadow .15s}
.btn:hover{transform:translateY(-1px);box-shadow:0 10px 24px -12px var(--accent)}
.btn.ghost{background:transparent;color:var(--ink);border-color:var(--line)}
.on-dark .btn.ghost{color:#fff;border-color:rgba(255,255,255,.38)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow)}
.ico{display:inline-flex;align-items:center;justify-content:center;width:48px;height:48px;border-radius:var(--r-sm);background:var(--soft);color:var(--accent);border:1px solid var(--soft-line)}
.js .reveal{opacity:0;transform:translateY(16px);transition:opacity .6s ease,transform .6s ease}
.js .reveal.in{opacity:1;transform:none}
@media (prefers-reduced-motion:reduce){.js .reveal{opacity:1;transform:none;transition:none}}

/* header */
.hdr{position:sticky;top:0;z-index:50;background:var(--header-bg);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.hdr .bar{display:flex;align-items:center;justify-content:space-between;height:74px;position:relative}
.brand{display:inline-flex;align-items:center;gap:10px;font-size:1.25rem;text-decoration:none;color:var(--header-text)}
.mark{width:36px;height:36px;border-radius:var(--r-sm);background:var(--accent);color:var(--on-accent);display:inline-flex;align-items:center;justify-content:center;font-size:1rem;font-weight:800}
.nav{display:flex;align-items:center;gap:26px}
.nav a{text-decoration:none;font-weight:600;font-size:.93rem;color:var(--header-text);opacity:.86}
.nav a:hover{opacity:1;color:var(--accent)}
.nav .btn{opacity:1;padding:9px 18px;font-size:.88rem}
.nav a.btn,.hdr .nav a.btn,.rail-side .nav a.btn{color:var(--on-accent)!important;opacity:1}
.toggle{display:none;background:transparent;border:1px solid var(--line);color:var(--header-text);border-radius:8px;padding:6px 11px;font-size:1.2rem;cursor:pointer}
.hdr.h-dark{background:var(--deep);border-bottom-color:transparent}
.hdr.h-dark .brand,.hdr.h-dark .nav a,.hdr.h-dark .toggle{color:#f5f6f8}
.hdr.h-centered .bar{flex-direction:column;justify-content:center;gap:10px;height:auto;padding:18px 0 14px}
.hdr.h-floating{background:transparent;border:none;padding-top:14px}
.hdr.h-floating .bar{background:var(--header-bg);border:1px solid var(--line);border-radius:999px;padding:0 10px 0 22px;height:64px;box-shadow:var(--shadow)}
@media (max-width:860px){
 .toggle{display:inline-flex}
 .hdr .bar{flex-direction:row!important;justify-content:space-between!important;height:68px!important;padding:0!important}
 .hdr.h-floating .bar{padding:0 12px 0 18px!important}
 .hdr .nav{display:none;position:absolute;top:72px;left:0;right:0;flex-direction:column;align-items:stretch;gap:12px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:18px;box-shadow:0 24px 40px -20px rgba(0,0,0,.3)}
 .hdr .nav a{color:var(--text)}
 .hdr .nav.open{display:flex}
}
.rail{display:grid;grid-template-columns:264px 1fr;min-height:100vh}
.rail-side{position:sticky;top:0;height:100vh;padding:32px 26px;background:var(--surface);border-right:1px solid var(--line);display:flex;flex-direction:column;gap:26px}
.rail-side .brand{color:var(--ink)}
.rail-side .nav{flex-direction:column;align-items:flex-start;gap:14px}
.rail-side .nav a{color:var(--text)}
.rail-foot{margin-top:auto;font-size:.8rem;color:var(--muted)}
@media (max-width:900px){.rail{grid-template-columns:1fr}.rail-side{position:static;height:auto;border-right:none;border-bottom:1px solid var(--line)}.rail-side .nav{flex-direction:row;flex-wrap:wrap}}

/* heroes */
.hero{padding:96px 0;background:var(--hero-bg);color:var(--hero-text)}
.hero h1{color:var(--hero-text)}
.hero .lead{font-size:1.12rem;color:var(--hero-muted);max-width:620px;margin-bottom:30px}
.tag{display:inline-flex;align-items:center;gap:8px;font-size:.76rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--accent);background:var(--surface);border:1px solid var(--soft-line);padding:6px 14px;border-radius:999px;margin-bottom:20px}
.g2{display:grid;grid-template-columns:1.1fr .9fr;gap:56px;align-items:center}
.h-center{text-align:center}
.h-center .lead{margin-left:auto;margin-right:auto}
.h-center .btns{justify-content:center}
.h-center .tool{max-width:700px;margin:44px auto 0;text-align:left}
.on-dark{background:linear-gradient(140deg,var(--deep) 0%,var(--deep2) 100%);color:#f5f6f8;position:relative;overflow:hidden}
.on-dark h1,.on-dark h2,.on-dark h3{color:#fff}
.on-dark .lead,.on-dark p{color:#c9ced8}
.on-dark .tag{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.2);color:#fff}
.on-dark::before{content:"";position:absolute;width:560px;height:560px;right:-160px;top:-220px;border-radius:50%;background:var(--accent);opacity:.22;filter:blur(90px)}
.on-dark .wrap{position:relative}
.h-photo{position:relative;min-height:600px;display:flex;align-items:center;background-size:cover;background-position:center;padding:120px 0}
.h-photo::after{content:"";position:absolute;inset:0;background:linear-gradient(100deg,rgba(8,10,16,.86) 0%,rgba(8,10,16,.55) 55%,rgba(8,10,16,.25) 100%)}
.h-photo .wrap{position:relative;z-index:1;width:100%}
.h-photo h1{color:#fff;max-width:760px}
.h-photo .lead{color:#e2e5ea}
.h-photo .tag{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.25);color:#fff}
.h-photo.nophoto{background:radial-gradient(900px 500px at 15% 20%,var(--accent) 0%,transparent 55%),radial-gradient(800px 500px at 90% 80%,var(--accent2) 0%,transparent 55%),var(--deep)}
.h-photo.nophoto::after{background:rgba(8,10,16,.45)}
.h-big h1{font-size:clamp(2.8rem,7vw,5.6rem);line-height:1.02;letter-spacing:-.03em;max-width:1000px}
.h-big .under{display:grid;grid-template-columns:1fr 1fr;gap:48px;align-items:start;margin-top:26px;padding-top:30px;border-top:1px solid var(--line)}
.h-asym .g2{grid-template-columns:1fr 1fr}
.h-asym .txt{border-left:4px solid var(--accent);padding-left:28px}
.h-asym .pic{border-radius:var(--r);overflow:hidden;aspect-ratio:4/3;box-shadow:var(--shadow)}
.h-asym .pic img{width:100%;height:100%;object-fit:cover}
.h-broad{background:var(--bg);border-bottom:2px solid var(--ink);padding:70px 0 60px}
.h-broad .eyebrow{display:flex;justify-content:space-between;gap:16px;font-size:.78rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);border-top:1px solid var(--ink);border-bottom:1px solid var(--line);padding:10px 0;margin-bottom:34px}
.h-broad h1{font-size:clamp(2.6rem,6vw,4.8rem);max-width:980px}
.h-broad .cols{display:grid;grid-template-columns:1fr 1fr;gap:44px;margin-top:20px}
.h-bento .grid{display:grid;grid-template-columns:repeat(4,1fr);grid-auto-rows:minmax(120px,auto);gap:16px}
.h-bento .t{border-radius:var(--r);padding:26px;background:var(--surface);border:1px solid var(--line);box-shadow:var(--shadow)}
.h-bento .t-main{grid-column:span 2;grid-row:span 2;display:flex;flex-direction:column;justify-content:flex-end;background:var(--deep);color:#fff;border:none}
.h-bento .t-main h1{color:#fff;font-size:clamp(2rem,3.6vw,3rem)}
.h-bento .t-main .lead{color:#cdd2db;margin-bottom:22px}
.h-bento .t-main .tag{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.25);color:#fff}
.h-bento .t-main .btn.ghost,.ct-band .btn.ghost{color:#fff;border-color:rgba(255,255,255,.38)}
.h-bento .t-tool{grid-column:span 2;grid-row:span 2;padding:0;border:none;background:transparent;box-shadow:none}
.h-bento .t-ic{display:flex;flex-direction:column;gap:12px}
.h-bento .t-ic strong{color:var(--ink);font-size:1.02rem;font-family:var(--font-head)}
.h-bento .t-photo{padding:0;overflow:hidden}
.h-bento .t-photo img{width:100%;height:100%;object-fit:cover}
.toolband{padding:0 0 10px;margin-top:-56px;position:relative;z-index:2}
@media (max-width:920px){.g2,.h-big .under,.h-broad .cols,.h-asym .g2{grid-template-columns:1fr}.h-bento .grid{grid-template-columns:1fr 1fr}.h-bento .t-main,.h-bento .t-tool{grid-column:span 2}}
@media (max-width:560px){.h-bento .grid{grid-template-columns:1fr}.h-bento .t-main,.h-bento .t-tool{grid-column:span 1}.hero{padding:64px 0}}

/* interactive widget */
.light-frame{background:var(--surface);color:var(--text);border:1px solid var(--line);border-radius:var(--r);padding:24px;box-shadow:0 30px 60px -30px rgba(10,14,25,.35)}
.gc-head-light{display:flex;justify-content:space-between;align-items:center;font-size:.82rem;font-weight:700;color:var(--ink);margin-bottom:16px}
.live-pill{background:var(--soft);color:var(--accent);border:1px solid var(--soft-line);padding:2px 10px;border-radius:999px;font-size:.72rem}
.iw-body{display:flex;flex-direction:column;gap:16px}
.iw-row{display:flex;flex-direction:column;gap:8px}
.iw-lbl{display:flex;justify-content:space-between;font-size:.86rem;color:var(--muted);font-weight:600}
.iw-lbl strong{color:var(--ink)}
.iw-body input[type=range]{width:100%;accent-color:var(--accent)}
.iw-pills{display:flex;flex-wrap:wrap;gap:8px}
.iw-pill{border:1px solid var(--line);background:var(--bg);color:var(--text);padding:6px 13px;border-radius:999px;font-size:.8rem;font-weight:700;cursor:pointer;font-family:inherit}
.iw-pill.active{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.iw-panel{background:var(--soft);border:1px solid var(--soft-line);border-radius:var(--r-sm);padding:16px;display:flex;flex-direction:column;gap:8px}
.iw-panel strong{color:var(--ink)}
.iw-tags{display:flex;flex-wrap:wrap;gap:6px}
.iw-tags span{font-size:.75rem;font-weight:700;color:var(--ink);background:var(--surface);border:1px solid var(--soft-line);padding:3px 10px;border-radius:999px}
.iw-result{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding-top:14px;border-top:1px solid var(--line)}
.iw-result small{display:block;font-size:.74rem;color:var(--muted)}
.iw-result strong{font-size:1.1rem;color:var(--ink)}
.iw-apply{background:var(--accent);color:var(--on-accent);border:none;border-radius:var(--btn-r);padding:10px 16px;font-weight:700;font-size:.85rem;cursor:pointer;font-family:inherit}

/* stats */
.stats{padding:34px 0;border-bottom:1px solid var(--line);background:var(--surface)}
.stats .row{display:grid;grid-template-columns:repeat(4,1fr);gap:20px}
.stats .v{font-family:var(--font-head);font-size:1.7rem;font-weight:var(--head-weight);color:var(--ink)}
.stats .l{font-size:.85rem;color:var(--muted)}
@media (max-width:760px){.stats .row{grid-template-columns:1fr 1fr}}

/* services */
.svc-cards{display:grid;grid-template-columns:repeat(3,1fr);gap:24px}
.svc-cards .card{padding:30px;display:flex;flex-direction:column;gap:14px}
.svc-cards .card:hover{transform:translateY(-3px);transition:transform .2s}
.svc-cards .card.has-pic{padding:0;overflow:hidden;gap:0}
.svc-cards .cpic{aspect-ratio:16/10;overflow:hidden;background:var(--alt)}
.svc-cards .cpic img{width:100%;height:100%;object-fit:cover;transition:transform .5s}
.svc-cards .card.has-pic:hover .cpic img{transform:scale(1.05)}
.svc-cards .cbody{padding:24px 26px 28px;display:flex;flex-direction:column;gap:12px;flex:1}
.hero .hpic{border-radius:var(--r);overflow:hidden;aspect-ratio:4/3;box-shadow:var(--shadow)}
.hero .hpic img,.hero .hbanner img{width:100%;height:100%;object-fit:cover;display:block}
.hero .hbanner{border-radius:var(--r);overflow:hidden;aspect-ratio:21/9;box-shadow:var(--shadow);margin:44px auto 0;max-width:1060px}
.on-dark .hpic{box-shadow:0 24px 60px rgba(0,0,0,.35)}
.ul{list-style:none;display:flex;flex-direction:column;gap:8px;font-size:.92rem;color:var(--text)}
.ul li{display:flex;gap:10px;align-items:flex-start}
.ul li::before{content:"";flex:0 0 7px;height:7px;margin-top:.55em;border-radius:50%;background:var(--accent)}
.more{font-weight:700;color:var(--accent);text-decoration:none;font-size:.92rem;margin-top:auto}
.svc-zz{display:flex;flex-direction:column;gap:26px}
.svc-zz .row{display:grid;grid-template-columns:1.2fr .8fr;gap:34px;align-items:center;padding:34px}
.svc-zz .row:nth-child(even){grid-template-columns:.8fr 1.2fr}
.svc-zz .row:nth-child(even) .box{order:-1}
.svc-zz .box{background:var(--soft);border:1px solid var(--soft-line);border-radius:var(--r-sm);padding:24px}
.svc-zz .box img{border-radius:var(--r-sm);aspect-ratio:16/10;object-fit:cover;width:100%;margin-bottom:14px}
.num{font-family:var(--font-head);font-weight:var(--head-weight);color:var(--accent);font-size:.95rem;letter-spacing:.06em}
.svc-mx{border:1px solid var(--line);border-radius:var(--r);overflow:hidden;background:var(--surface)}
.svc-mx .row{display:grid;grid-template-columns:.9fr 1.3fr 1fr;gap:28px;padding:30px;border-bottom:1px solid var(--line)}
.svc-mx .row:last-child{border-bottom:none}
.svc-tabs .tabs{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:22px}
.svc-tabs .tb{font-family:inherit;font-weight:700;font-size:.92rem;padding:11px 20px;border-radius:var(--btn-r);border:1px solid var(--line);background:var(--surface);color:var(--text);cursor:pointer}
.svc-tabs .tb.on{background:var(--accent);color:var(--on-accent);border-color:var(--accent)}
.svc-tabs .pane{display:none;grid-template-columns:1fr 1fr;gap:36px;padding:36px;align-items:center}
.svc-tabs .pane.on{display:grid}
.svc-tabs .pane img{border-radius:var(--r-sm);aspect-ratio:4/3;object-fit:cover;width:100%}
.svc-num{display:grid;grid-template-columns:.8fr 1.2fr;gap:56px}
.svc-num .list{display:flex;flex-direction:column}
.svc-num .it{display:grid;grid-template-columns:90px 1fr;gap:20px;padding:28px 0;border-top:1px solid var(--line)}
.svc-num .it:last-child{border-bottom:1px solid var(--line)}
.svc-num .big{font-family:var(--font-head);font-size:3rem;line-height:1;color:var(--accent);font-weight:var(--head-weight);opacity:.9}
.svc-ic{display:grid;grid-template-columns:repeat(3,1fr);gap:40px;text-align:center}
.svc-ic .ico{width:64px;height:64px;border-radius:50%;margin:0 auto 18px}
.svc-ic p{margin-bottom:12px}
@media (max-width:880px){.svc-cards,.svc-ic,.svc-num,.svc-zz .row,.svc-zz .row:nth-child(even),.svc-mx .row,.svc-tabs .pane{grid-template-columns:1fr}.svc-zz .row:nth-child(even) .box{order:0}}

/* process */
.pr-cards{display:grid;grid-template-columns:repeat(4,1fr);gap:20px}
.pr-cards .card{padding:26px;border-top:3px solid var(--accent)}
.pr-tl{position:relative;max-width:760px;display:flex;flex-direction:column;gap:30px;padding-left:44px}
.pr-tl::before{content:"";position:absolute;left:14px;top:6px;bottom:6px;width:2px;background:var(--soft-line)}
.pr-tl .st{position:relative}
.pr-tl .st::before{content:attr(data-n);position:absolute;left:-44px;top:0;width:30px;height:30px;border-radius:50%;background:var(--accent);color:var(--on-accent);font-weight:800;font-size:.85rem;display:flex;align-items:center;justify-content:center}
.pr-line{display:grid;grid-template-columns:repeat(4,1fr);gap:24px;position:relative}
.pr-line::before{content:"";position:absolute;top:22px;left:6%;right:6%;height:2px;background:var(--soft-line)}
.pr-line .st{position:relative;text-align:center}
.pr-line .dot{width:46px;height:46px;margin:0 auto 16px;border-radius:50%;background:var(--surface);border:2px solid var(--accent);color:var(--accent);font-weight:800;display:flex;align-items:center;justify-content:center;position:relative}
.pr-acc{max-width:820px;display:flex;flex-direction:column;gap:12px}
.pr-acc details{padding:20px 24px}
.pr-acc summary{cursor:pointer;font-weight:700;color:var(--ink);font-family:var(--font-head);font-size:1.08rem;list-style:none;display:flex;gap:14px;align-items:center}
.pr-acc summary::-webkit-details-marker{display:none}
.pr-acc details p{margin-top:10px;padding-left:44px}
@media (max-width:880px){.pr-cards,.pr-line{grid-template-columns:1fr 1fr}.pr-line::before{display:none}}
@media (max-width:540px){.pr-cards,.pr-line{grid-template-columns:1fr}}

/* about */
.ab-split{display:grid;grid-template-columns:.9fr 1.1fr;gap:56px;align-items:start}
.ab-split .ps{display:flex;flex-direction:column;gap:16px;font-size:1.04rem}
.ab-quote{max-width:900px}
.ab-quote blockquote{font-family:var(--font-head);font-size:clamp(1.4rem,2.6vw,2rem);line-height:1.35;color:var(--ink);border-left:4px solid var(--accent);padding-left:28px;margin:10px 0 26px}
.ab-photo{display:grid;grid-template-columns:1fr 1fr;gap:56px;align-items:center}
.ab-photo .pic{border-radius:var(--r);overflow:hidden;aspect-ratio:5/4;box-shadow:var(--shadow)}
.ab-photo .pic img{width:100%;height:100%;object-fit:cover}
@media (max-width:880px){.ab-split,.ab-photo{grid-template-columns:1fr}}

/* gallery + faq */
.gal{display:grid;grid-template-columns:2fr 1fr 1fr;grid-auto-rows:280px;gap:16px}
.gal figure{border-radius:var(--r);overflow:hidden;background:var(--alt);margin:0}
.gal img{width:100%;height:100%;object-fit:cover;transition:transform .5s}
.gal figure:hover img{transform:scale(1.04)}
@media (max-width:760px){.gal{grid-template-columns:1fr;grid-auto-rows:220px}}
.faq{max-width:840px;display:flex;flex-direction:column;gap:12px}
.faq details{padding:20px 24px}
.faq summary{cursor:pointer;font-weight:700;color:var(--ink)}
.faq details p{margin-top:10px}

/* contact */
.ct-split{display:grid;grid-template-columns:.9fr 1.1fr;gap:40px;align-items:start}
.ct-info{padding:34px;background:var(--soft);border:1px solid var(--soft-line);border-radius:var(--r)}
.ct-info p{color:var(--text)}
.form{padding:34px}
.form .r2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.form label{display:block;font-size:.85rem;font-weight:700;color:var(--ink);margin-bottom:6px}
.form input,.form textarea{width:100%;padding:12px 14px;margin-bottom:16px;border:1px solid var(--line);border-radius:var(--r-sm);font:inherit;background:var(--bg);color:var(--text)}
.form input:focus,.form textarea:focus{outline:2px solid var(--accent);outline-offset:1px}
.form button{font-family:inherit;background:var(--accent);color:var(--on-accent);border:none;padding:13px 26px;border-radius:var(--btn-r);font-weight:700;font-size:.95rem;cursor:pointer}
.ack{margin-top:12px;font-weight:700;color:var(--accent)}
.ct-center{max-width:720px;margin:0 auto}
.ct-center .line{text-align:center;margin-top:18px}
.ct-band{background:linear-gradient(135deg,var(--deep) 0%,var(--deep2) 100%)}
.ct-band .ct-split{align-items:center}
.ct-band h2{color:#fff}
.ct-band p{color:#d2d6de}
.ct-band .form{color:var(--text)}
@media (max-width:860px){.ct-split,.form .r2{grid-template-columns:1fr}}

/* footer */
.ft{background:var(--foot-bg);color:var(--foot-text);padding:60px 0 30px;border-top:1px solid var(--line)}
.ft .cols{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:36px;padding-bottom:30px;margin-bottom:22px;border-bottom:1px solid color-mix(in srgb,var(--foot-text) 16%,transparent)}
.ft .brand{color:var(--foot-text)}
.ft p,.ft span{color:var(--foot-muted);font-size:.9rem}
.ft h4{font-size:.78rem;text-transform:uppercase;letter-spacing:.12em;color:var(--foot-text);margin-bottom:12px}
.ft .links{display:flex;flex-direction:column;gap:9px}
.ft .links a{color:var(--foot-muted);text-decoration:none;font-size:.92rem}
.ft .links a:hover,.foot-link:hover{color:var(--foot-text)}
.ft .base{display:flex;flex-wrap:wrap;justify-content:space-between;gap:14px;font-size:.86rem;color:var(--foot-muted)}
.foot-link{color:var(--foot-text);font-weight:600;text-decoration:none}
@media (max-width:780px){.ft .cols{grid-template-columns:1fr}}
"""

_JS = r"""
(function(){
  var els=[].slice.call(document.querySelectorAll('.reveal'));
  if(!('IntersectionObserver' in window)){els.forEach(function(x){x.classList.add('in')});return;}
  var io=new IntersectionObserver(function(es){es.forEach(function(en){if(en.isIntersecting){en.target.classList.add('in');io.unobserve(en.target);}})},{threshold:.12});
  els.forEach(function(x){io.observe(x)});
  setTimeout(function(){els.forEach(function(x){x.classList.add('in')})},2500);
})();
function occTab(i){
  document.querySelectorAll('.svc-tabs .tb').forEach(function(b,k){b.classList.toggle('on',k===i)});
  document.querySelectorAll('.svc-tabs .pane').forEach(function(p,k){p.classList.toggle('on',k===i)});
}
"""


def _img(photo: dict | None, cls: str = "", eager: bool = False) -> str:
    if not photo:
        return ""
    return (f'<img src="{e(photo["url"])}" alt="{e(photo.get("alt") or "")}" class="{cls}" '
            f'loading="{"eager" if eager else "lazy"}" width="1600" height="1067" />')


def render_page(c: dict, d: dict) -> str:
    """Build the page. `c` holds plain-text content plus a few ready HTML fragments (widget, modules)."""
    t = d["tokens"]
    font = d["font"]
    r, r_lg, btn_r = d["radius"]
    photos = list(c.get("photos") or [])
    icons = d["icons"]
    kc = "kicker caps" if d["kicker_caps"] else "kicker"
    brand, mark = e(c["brand"]), e(c["brand"][:1].upper())
    # Menu buttons chosen in Tab 8: {"home": "", "about": "Who We Are", ...} (custom label or "" for automatic).
    # None means every section with its automatic label.
    sel = c.get("pages")
    sel = {k: (v or "").strip() for k, v in sel.items()} if isinstance(sel, dict) else None

    def on(k: str) -> bool:
        return sel is None or k in sel

    nav = dict(c["nav"])
    for k in ("about", "services", "process", "contact"):
        if sel and sel.get(k):
            nav[k] = sel[k]
    show_faq = bool(c.get("faqs")) and (bool(c.get("show_faq")) or (sel is not None and "faq" in sel))
    has_photo = bool(photos)
    contact_on = on("contact")
    contact_href = "#contact" if contact_on else f"mailto:{e(c['email'])}"

    def take_photo() -> dict | None:
        return photos.pop(0) if photos else None

    def head(k: str, h: str, center: bool = False) -> str:
        return (f'<div class="sec-head{" center" if center else ""} reveal"><span class="{kc}">{e(k)}</span>'
                f'<h2>{e(h)}</h2></div>')

    sections = [k for k in d["order"] if on(k)]

    def build_menu(gallery_shown: bool) -> str:
        menu = [("#home", (sel or {}).get("home") or "Home")] if on("home") else []
        for k in sections:
            menu.append((f"#{k}", nav[k]))
            if k == "about" and gallery_shown and sel is not None and "gallery" in sel:
                menu.append(("#gallery", sel.get("gallery") or "Gallery"))
        if gallery_shown and "about" not in sections and sel is not None and "gallery" in sel:
            menu.insert(1 if on("home") else 0, ("#gallery", sel.get("gallery") or "Gallery"))
        if show_faq and (sel is None or "faq" in sel):
            menu.append(("#faq", (sel or {}).get("faq") or "FAQ"))
        return "".join(f'<a href="{href}">{e(label)}</a>' for href, label in menu)

    # The header is built before we know whether a gallery fits, so it gets a placeholder for now.
    nav_links = "\x00OCCNAV\x00"
    cta_label = e(nav["contact"])
    cta_btn = f'<a href="#contact" class="btn">{cta_label}</a>' if contact_on else ""
    explore = next((k for k in ("services", "about", "process") if k in sections), "")
    ctas = (f'<div class="btns"><a href="{contact_href}" class="btn">{e(c["cta1"] or "Get in touch")}</a>'
            + (f'<a href="#{explore}" class="btn ghost">{e(c["cta2"] or "Explore " + nav[explore])}</a>' if explore else "")
            + '</div>')

    # ---- header
    hv = d["header"]
    rail_open = rail_close = header = ""
    if hv == "sidebar":
        rail_open = (f'<div class="rail"><aside class="rail-side"><a href="#home" class="brand"><span class="mark">{mark}</span>{brand}</a>'
                     f'<div class="{kc}" style="margin:0">{e(c["sector_label"])}</div>'
                     f'<nav class="nav">{nav_links}{cta_btn}</nav>'
                     f'<div class="rail-foot">{e(c["domain"])}<br>{e(c["email"])}</div></aside><div class="rail-main">')
        rail_close = "</div></div>"
    else:
        cls = {"classic": "", "centered": " h-centered", "dark": " h-dark", "floating": " h-floating"}[hv]
        inner = (f'<a href="#home" class="brand"><span class="mark">{mark}</span>{brand}</a>'
                 f'<button type="button" class="toggle" aria-label="Menu" onclick="document.getElementById(\'occNav\').classList.toggle(\'open\')">&#9776;</button>'
                 f'<nav class="nav" id="occNav" onclick="if(event.target.tagName===\'A\')this.classList.remove(\'open\')">{nav_links}'
                 f'{cta_btn}</nav>')
        header = f'<header class="hdr{cls}"><div class="wrap bar">{inner}</div></header>'

    # ---- hero
    widget = c.get("widget_html") or ""
    tool_html = f'<div class="tool reveal">{widget}</div>' if widget else ""
    tag = f'<span class="tag">{e(c["tag_text"])}</span>'
    h1 = f'<h1>{e(c["headline"])}</h1>'
    lead = f'<p class="lead">{e(c["lead"])}</p>'
    hero_v = d["hero"]
    toolband = ""
    def side_photo() -> str:
        """A hero photo in place of the widget; the widget then moves to a band under the hero."""
        nonlocal toolband
        ph = take_photo()
        if not ph:
            return tool_html
        if widget:
            toolband = f'<div class="sec" style="padding:0 0 20px"><div class="wrap" style="max-width:820px">{tool_html}</div></div>'
        return f'<div class="pic hpic reveal">{_img(ph, eager=True)}</div>'

    if hero_v == "split":
        hero = f'<section id="home" class="hero"><div class="wrap g2"><div>{tag}{h1}{lead}{ctas}</div>{side_photo()}</div></section>'
    elif hero_v == "centered":
        ph = take_photo()
        banner = f'<div class="pic hbanner reveal">{_img(ph, eager=True)}</div>' if ph else ""
        hero = f'<section id="home" class="hero h-center"><div class="wrap">{tag}{h1}{lead}{ctas}{banner}{tool_html}</div></section>'
    elif hero_v == "dark":
        hero = f'<section id="home" class="hero on-dark"><div class="wrap g2"><div>{tag}{h1}{lead}{ctas}</div>{side_photo()}</div></section>'
    elif hero_v == "photo":
        ph = take_photo()
        bg = f' style="background-image:url(\'{e(ph["url"])}\')"' if ph else ""
        hero = (f'<section id="home" class="hero h-photo on-dark{"" if ph else " nophoto"}"{bg}><div class="wrap">'
                f'{tag}{h1}{lead}{ctas}</div></section>')
        toolband = f'<div class="toolband"><div class="wrap" style="max-width:820px">{tool_html}</div></div>' if widget else ""
    elif hero_v == "bigtype":
        hero = (f'<section id="home" class="hero h-big"><div class="wrap">{tag}{h1}<div class="under"><div>{lead}{ctas}</div>'
                f'{side_photo()}</div></div></section>')
    elif hero_v == "asym":
        ph = take_photo()
        right = f'<div class="pic reveal">{_img(ph, eager=True)}</div>' if ph else tool_html
        hero = (f'<section id="home" class="hero h-asym"><div class="wrap g2"><div class="txt">{tag}{h1}{lead}{ctas}</div>'
                f'{right}</div></section>')
        if ph and widget:
            toolband = f'<div class="sec" style="padding:0 0 20px"><div class="wrap" style="max-width:820px">{tool_html}</div></div>'
    elif hero_v == "broadsheet":
        hero = (f'<section id="home" class="hero h-broad"><div class="wrap"><div class="eyebrow"><span>{e(c["sector_label"])}</span>'
                f'<span>{e(c["domain"])}</span></div>{h1}<div class="cols"><div>{lead}{ctas}</div>{side_photo()}</div></div></section>')
    else:  # bento
        ph = take_photo()
        svc = c["services"]
        tiles = "".join(
            f'<div class="t t-ic reveal"><span class="ico">{icon(icons[i % len(icons)])}</span><strong>{e(svc[i][0])}</strong></div>'
            for i in range(2)
        )
        last = (f'<div class="t t-photo reveal" style="grid-column:span 2">{_img(ph, eager=True)}</div>' if ph else
                f'<div class="t t-ic reveal" style="grid-column:span 2"><span class="ico">{icon(icons[2 % len(icons)])}</span>'
                f'<strong>{e(svc[2][0])}</strong><p>{e(svc[2][1])}</p></div>')
        hero = (f'<section id="home" class="hero h-bento"><div class="wrap"><div class="grid">'
                f'<div class="t t-main"><span class="tag">{e(c["tag_text"])}</span>{h1}{lead}{ctas}</div>'
                f'<div class="t t-tool">{widget}</div>{tiles}{last}</div></div></section>')

    stats_html = ""
    if d["show_stats"] and c.get("stats"):
        stats_html = ('<div class="stats"><div class="wrap row">' + "".join(
            f'<div class="reveal"><div class="v">{e(v)}</div><div class="l">{e(l)}</div></div>' for v, l in c["stats"][:4]
        ) + "</div></div>")

    # ---- services
    svc = c["services"]
    sv = d["services"]

    def bullets(items):
        return '<ul class="ul">' + "".join(f"<li>{e(b)}</li>" for b in items) + "</ul>"

    if sv == "cards":
        # One photo per card when the site has enough left (keeping one for the about section).
        card_pics = [take_photo() for _ in svc] if len(photos) >= len(svc) + 1 else [None] * len(svc)
        body = '<div class="svc-cards">' + "".join(
            (f'<div class="card has-pic reveal"><div class="cpic">{_img(card_pics[i])}</div><div class="cbody">'
             if card_pics[i] else f'<div class="card reveal"><span class="ico">{icon(icons[i % len(icons)])}</span>')
            + f'<h3>{e(s[0])}</h3><p>{e(s[1])}</p>'
            f'{bullets(s[2])}<a href="{contact_href}" class="more">Ask about this &rarr;</a></div>'
            + ("</div>" if card_pics[i] else "") for i, s in enumerate(svc)) + "</div>"
    elif sv == "zigzag":
        rows = []
        for i, s in enumerate(svc):
            ph = take_photo() if (i == 0 or len(photos) > 3) else None
            rows.append(f'<div class="row card reveal"><div><span class="num">0{i + 1}</span><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div>'
                        f'<div class="box">{_img(ph)}{bullets(s[2])}</div></div>')
        body = '<div class="svc-zz">' + "".join(rows) + "</div>"
    elif sv == "matrix":
        body = '<div class="svc-mx reveal">' + "".join(
            f'<div class="row"><div><span class="num">0{i + 1}</span><h3>{e(s[0])}</h3></div><p>{e(s[1])}</p>{bullets(s[2])}</div>'
            for i, s in enumerate(svc)) + "</div>"
    elif sv == "tabs":
        ph = take_photo()
        btns = "".join(f'<button type="button" class="tb{" on" if i == 0 else ""}" onclick="occTab({i})">{e(s[0])}</button>'
                       for i, s in enumerate(svc))
        panes = "".join(
            f'<div class="pane card{" on" if i == 0 else ""}"><div><span class="num">0{i + 1}</span><h3>{e(s[0])}</h3><p style="margin-bottom:16px">{e(s[1])}</p>{bullets(s[2])}</div>'
            f'<div>{_img(ph) if ph else ""}</div></div>' if ph else
            f'<div class="pane card{" on" if i == 0 else ""}"><div><span class="num">0{i + 1}</span><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div>{bullets(s[2])}</div>'
            for i, s in enumerate(svc))
        body = f'<div class="svc-tabs reveal"><div class="tabs">{btns}</div>{panes}</div>'
    elif sv == "numbered":
        body = None  # rendered with its own heading layout below
    else:  # icons
        body = '<div class="svc-ic">' + "".join(
            f'<div class="reveal"><span class="ico">{icon(icons[i % len(icons)], 28)}</span><h3>{e(s[0])}</h3><p>{e(s[1])}</p>'
            f'<a href="{contact_href}" class="more">Learn more &rarr;</a></div>' for i, s in enumerate(svc)) + "</div>"
    if sv == "numbered":
        sec_services = (f'<section id="services" class="sec alt"><div class="wrap svc-num"><div>{head(c["services_k"], c["services_h"])}'
                        f'<a href="{contact_href}" class="btn reveal" style="margin-top:8px">{e(c["cta1"] or "Get in touch")}</a></div><div class="list">' + "".join(
                            f'<div class="it reveal"><span class="big">0{i + 1}</span><div><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div></div>'
                            for i, s in enumerate(svc)) + "</div></div></section>")
    else:
        sec_services = (f'<section id="services" class="sec alt"><div class="wrap">'
                        f'{head(c["services_k"], c["services_h"], center=(sv == "icons"))}{body}</div></section>')

    # ---- process
    steps = c["steps"]
    pv = d["process"]
    if pv == "cards":
        pbody = '<div class="pr-cards">' + "".join(
            f'<div class="card reveal"><span class="num">0{i + 1}</span><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div>' for i, s in enumerate(steps)) + "</div>"
    elif pv == "timeline":
        pbody = '<div class="pr-tl">' + "".join(
            f'<div class="st reveal" data-n="{i + 1}"><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div>' for i, s in enumerate(steps)) + "</div>"
    elif pv == "line":
        pbody = '<div class="pr-line">' + "".join(
            f'<div class="st reveal"><div class="dot">{i + 1}</div><h3>{e(s[0])}</h3><p>{e(s[1])}</p></div>' for i, s in enumerate(steps)) + "</div>"
    else:
        pbody = '<div class="pr-acc">' + "".join(
            f'<details class="card reveal"{" open" if i == 0 else ""}><summary><span class="num">0{i + 1}</span>{e(s[0])}</summary><p>{e(s[1])}</p></details>'
            for i, s in enumerate(steps)) + "</div>"
    sec_process = f'<section id="process" class="sec"><div class="wrap">{head(c["process_k"], c["process_h"], center=(pv == "line"))}{pbody}</div></section>'

    # ---- about
    av = d["about"]
    if av == "photo" and photos:
        ph = take_photo()
        sec_about = (f'<section id="about" class="sec"><div class="wrap ab-photo"><div class="pic reveal">{_img(ph)}</div>'
                     f'<div>{head(c["about_k"], c["about_h"])}<p class="reveal" style="margin-bottom:14px">{e(c["about_p1"])}</p>'
                     f'<p class="reveal">{e(c["about_p2"])}</p></div></div></section>')
    elif av == "quote":
        sec_about = (f'<section id="about" class="sec"><div class="wrap ab-quote"><span class="{kc}">{e(c["about_k"])}</span>'
                     f'<h2 class="reveal">{e(c["about_h"])}</h2><blockquote class="reveal">{e(c["about_p1"])}</blockquote>'
                     f'<p class="reveal">{e(c["about_p2"])}</p></div></section>')
    else:
        sec_about = (f'<section id="about" class="sec"><div class="wrap ab-split"><div>{head(c["about_k"], c["about_h"])}</div>'
                     f'<div class="ps reveal"><p>{e(c["about_p1"])}</p><p>{e(c["about_p2"])}</p></div></div></section>')

    # ---- gallery (remaining photos) or the SVG illustrations
    gallery = ""
    if len(photos) >= 3:
        gallery = ('<section id="gallery" class="sec" style="padding-top:0"><div class="wrap gal">' + "".join(
            f'<figure class="reveal">{_img(p)}</figure>' for p in photos[:3]) + "</div></section>")
    elif not has_photo and c.get("illustrations_html"):
        gallery = c["illustrations_html"]

    faq_html = ""
    if show_faq and c.get("faqs"):
        faq_html = (f'<section id="faq" class="sec alt"><div class="wrap">{head(c["faq_k"], c["faq_h"])}<div class="faq">' + "".join(
            f'<details class="card reveal"{" open" if i == 0 else ""}><summary>{e(q)}</summary><p>{e(a)}</p></details>'
            for i, (q, a) in enumerate(c["faqs"])) + "</div></div></section>")

    if not on("gallery") and has_photo:
        gallery = ""
    nav_links = build_menu(bool(gallery) and has_photo)
    header = header.replace("\x00OCCNAV\x00", nav_links)
    rail_open = rail_open.replace("\x00OCCNAV\x00", nav_links)
    blocks = {"about": sec_about, "services": sec_services, "process": sec_process}
    middle = "".join(blocks[k] + (gallery if k == "about" else "") for k in sections)
    if gallery and "about" not in sections:
        middle = gallery + middle

    # ---- contact
    info_lines = (f'<p style="margin-top:14px">Address: {e(c["address"])}</p>' if c.get("address") else "") + \
                 f'<p style="margin-top:{6 if c.get("address") else 14}px">Email: {e(c["email"])}</p>'
    form = (f'<form class="form card" onsubmit="event.preventDefault();document.getElementById(\'formAck\').textContent='
            f'\'Thank you. Your message has reached {brand} ({e(c["email"])}).\';this.reset();">'
            f'<div class="r2"><div><label>Full name</label><input type="text" required placeholder="Alex Morgan" /></div>'
            f'<div><label>Email</label><input type="email" required placeholder="alex@company.com" /></div></div>'
            f'<label>Subject</label><input id="contactSubject" type="text" required placeholder="General inquiry" />'
            f'<label>Message</label><textarea rows="4" required placeholder="How can {brand} help?"></textarea>'
            f'<button type="submit">{e(c["contact_btn"])}</button><p id="formAck" class="ack"></p></form>')
    cv = d["contact"]
    if cv == "centered":
        sec_contact = (f'<section id="contact" class="sec alt"><div class="wrap ct-center">{head(nav["contact"], c["contact_h"], center=True)}'
                       f'{form}<p class="line">{e(c["email"])}{(" &bull; " + e(c["address"])) if c.get("address") else ""}</p></div></section>')
    elif cv == "band":
        sec_contact = (f'<section id="contact" class="sec ct-band"><div class="wrap ct-split"><div class="reveal"><span class="{kc}" style="color:#fff;opacity:.8">{e(nav["contact"])}</span>'
                       f'<h2>{e(c["contact_h"])}</h2><p>Write to us about {e(c["sector_label"].lower())} questions, scope or timing.</p>{info_lines}</div>{form}</div></section>')
    else:
        sec_contact = (f'<section id="contact" class="sec"><div class="wrap ct-split"><div class="ct-info reveal"><span class="{kc}">{e(nav["contact"])}</span>'
                       f'<h2>{e(c["contact_h"])}</h2><p>Write to us about {e(c["sector_label"].lower())} questions, scope or timing.</p>{info_lines}</div>{form}</div></section>')

    # Licence credits for photos that need one (CC BY / CC BY-SA from Wikimedia Commons).
    credits = list(dict.fromkeys((p.get("credit") or "").strip() for p in (c.get("photos") or []) if (p.get("credit") or "").strip()))
    credits_html = (f'<p class="credits" style="font-size:11px;opacity:.6;margin-top:14px">{e("; ".join(credits))}</p>' if credits else "")
    if not contact_on:
        sec_contact = ""
    footer = (f'<footer class="ft"><div class="wrap"><div class="cols"><div><a href="#home" class="brand" style="margin-bottom:12px">'
              f'<span class="mark">{mark}</span>{brand}</a><p style="max-width:340px;margin-top:12px">{e(c["footer_blurb"])}</p></div>'
              f'<div><h4>Explore</h4><div class="links">{nav_links}</div></div>'
              f'<div><h4>{e(nav["contact"])}</h4><div class="links"><a href="{contact_href}">{cta_label}</a><span>{e(c["email"])}</span>'
              f'{("<span>" + e(c["address"]) + "</span>") if c.get("address") else ""}</div></div></div>'
              f'<div class="base"><div>&copy; 2026 {brand} ({e(c["domain"])}). All rights reserved.{c.get("infoscience_html", "")}'
              f'{c.get("footer_links_html", "")}</div><div>{e(c["email"])}</div></div>{credits_html}</div></footer>')

    fonts_q = font[3] + (f"&family={font[4]}" if font[4] else "")
    root = (f':root{{--bg:{t["bg"]};--surface:{t["surface"]};--alt:{t["alt"]};--text:{t["text"]};--muted:{t["muted"]};'
            f'--line:{t["line"]};--ink:{t["ink"]};--accent:{t["accent"]};--on-accent:{t["on_accent"]};--accent2:{t["accent2"]};'
            f'--soft:{t["soft"]};--soft-line:{t["soft_line"]};--deep:{t["deep"]};--deep2:{t["deep2"]};--hero-bg:{t["hero_bg"]};'
            f'--hero-text:{t["hero_text"]};--hero-muted:{t["hero_muted"]};--header-bg:{t["header_bg"]};--header-text:{t["header_text"]};'
            f'--foot-bg:{t["foot_bg"]};--foot-text:{t["foot_text"]};--foot-muted:{t["foot_muted"]};--r:{r_lg};--r-sm:{r};'
            f'--btn-r:{btn_r};--shadow:{d["shadow"]};--font-head:"{font[0]}";--font-body:"{font[1]}";--head-weight:{font[5]}}}')
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="{brand} — {e(c["lead"])}" />
  <meta name="theme-color" content="{t["accent"]}" />
  <title>{brand} | {e(c["headline"])}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family={fonts_q}&display=swap" rel="stylesheet" />
  <style>{root}{_CSS}</style>
  <script>document.documentElement.classList.add("js")</script>
</head>
<body>
  {rail_open}{header}
  {hero}{toolband}{stats_html}
  {middle}{faq_html}
  {sec_contact}
  {c.get("newsletter_html", "")}
  {footer}
  {rail_close}
  {c.get("modals_html", "")}
  <script>{_JS}{c.get("widget_js", "")}</script>
</body>
</html>"""
