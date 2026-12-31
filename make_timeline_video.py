r"""Generate a crisp 9:16 3D-globe travel-year recap video with high-res satellite zoom.

Combines the clean editorial layout (bold year header, live timeline stats
panel on the right, circular satellite globe viewport with STRICT clipping,
organic bottom frosted pill showing active city & date, and a final frosted
destination summary card listing ALL stops & dates).

Theme choices (--theme):
    dark     : Deep obsidian-navy editorial canvas (default)
    paper    : Warm cream/sand paper look
    white    : Crisp studio white
    slate    : Cool modern blue-grey
    neon     : Light ice-cyan / neon tint
    metallic : Brushed gunmetal-titanium with silver/steel accents

Dependencies:
    python -m pip install pillow numpy requests
    FFmpeg must be available in PATH (winget install Gyan.FFmpeg)

Usage:
    python C:\temp\make_travel_year_globe.py --input Timelinebackup.json --year 2026 --style sat --theme metallic
    python C:\temp\make_travel_year_globe.py --input Timelinebackup.json --year 2026 --style sat --theme dark --tile-zoom 7 --audio trip.mp3
"""

import argparse
import io
import json
import math
import os
import shutil
import subprocess
import time
import zipfile
from collections import Counter
from datetime import datetime
import numpy as np
import requests
from PIL import Image, ImageDraw, ImageFont

# =====================================================================
#                         CONFIGURATION
# =====================================================================
INPUT_JSON = "Timelinebackup.json"
YEAR_FILTER = "2026"
GLOBE_STYLE = "sat"           # "sat" (high-res Esri tiles) or "minimal" (clean slate/ocean)
THEME = "dark"                # "dark", "paper", "white", "slate", "neon", or "metallic"
TILE_ZOOM = 7                 # 7 = fast & sharp regional zoom, 8 = ultra-detailed
MIN_TRIP_KM = 80.0            # Minimum distance from inferred home to count as a trip
HOME_LEAVE_KM = 15.0          # Distance from home that starts/ends a trip
HOME_COORDS = None            # Optional (lat, lon) strictly for privacy filtering

WIDTH, HEIGHT = 1080, 1920
FPS = 30
INTRO_SEC = 2.0               # Full-globe intro before zooming into the first trip
TRAVEL_SEC = 20.0             # Route animation duration (seconds)
SUMMARY_SEC = 5.0             # Final summary card duration (min 3.0s if > 0)

WORLD_TEXTURE = "world_sat.jpg"
CITY_CACHE_FILE = "city_cache.json"
MIN_CITY_DIST_KM = 85.0
MAX_CITY_LOOKUPS = 35

ESRI_TILE_URL = (
    "https://server.arcgisonline.com/ArcGIS/rest/services/"
    "World_Imagery/MapServer/tile/{z}/{y}/{x}"
)
USER_AGENT = "TravelYearGlobe/2.5"

# 6 selectable editorial themes
THEMES = {
    "dark": {
        "is_dark": True,
        "bg": (7, 10, 18),
        "card": (14, 19, 32),
        "border": (38, 50, 74),
        "text_main": (248, 250, 252),
        "text_muted": (148, 163, 184),
        "divider": (38, 50, 74),
        "glow": (255, 209, 102),
        "glow_strength": 0.28,
        "stamp_dist": (248, 250, 252),
        "pill_fill": (20, 28, 46, 175),
        "pill_outline": (255, 255, 255, 45),
        "summary_fill": (12, 17, 30, 215),
    },
    "paper": {
        "is_dark": False,
        "bg": (228, 221, 207),
        "card": (246, 241, 231),
        "border": (208, 198, 180),
        "text_main": (38, 32, 26),
        "text_muted": (122, 108, 92),
        "divider": (214, 205, 188),
        "glow": (217, 119, 6),
        "glow_strength": 0.16,
        "stamp_dist": (38, 32, 26),
        "pill_fill": (255, 252, 245, 195),
        "pill_outline": (122, 108, 92, 60),
        "summary_fill": (250, 246, 238, 225),
    },
    "white": {
        "is_dark": False,
        "bg": (232, 236, 242),
        "card": (255, 255, 255),
        "border": (212, 220, 230),
        "text_main": (15, 23, 42),
        "text_muted": (100, 116, 139),
        "divider": (226, 232, 240),
        "glow": (37, 99, 235),
        "glow_strength": 0.14,
        "stamp_dist": (15, 23, 42),
        "pill_fill": (248, 250, 252, 205),
        "pill_outline": (100, 116, 139, 55),
        "summary_fill": (255, 255, 255, 228),
    },
    "slate": {
        "is_dark": False,
        "bg": (197, 209, 224),
        "card": (222, 231, 242),
        "border": (162, 179, 199),
        "text_main": (19, 31, 48),
        "text_muted": (74, 94, 118),
        "divider": (175, 191, 210),
        "glow": (37, 99, 235),
        "glow_strength": 0.18,
        "stamp_dist": (19, 31, 48),
        "pill_fill": (240, 245, 252, 195),
        "pill_outline": (74, 94, 118, 60),
        "summary_fill": (232, 240, 250, 225),
    },
    "neon": {
        "is_dark": False,
        "bg": (196, 234, 238),
        "card": (230, 250, 252),
        "border": (103, 214, 224),
        "text_main": (8, 47, 73),
        "text_muted": (14, 116, 144),
        "divider": (136, 222, 230),
        "glow": (6, 182, 212),
        "glow_strength": 0.24,
        "stamp_dist": (8, 47, 73),
        "pill_fill": (240, 253, 255, 195),
        "pill_outline": (14, 116, 144, 65),
        "summary_fill": (234, 252, 255, 225),
    },
    "metallic": {
        "is_dark": True,
        "bg": (28, 32, 38),
        "card": (44, 50, 58),
        "border": (122, 134, 148),
        "text_main": (238, 242, 246),
        "text_muted": (166, 178, 192),
        "divider": (96, 108, 122),
        "glow": (214, 224, 236),
        "glow_strength": 0.26,
        "stamp_dist": (238, 242, 246),
        "pill_fill": (52, 58, 68, 195),
        "pill_outline": (210, 220, 232, 95),
        "summary_fill": (36, 41, 48, 222),
    },
}

ACCENT_BLUE = (37, 99, 235)
ACCENT_ORANGE = (234, 88, 12)
ACCENT_GOLD = (255, 209, 102)
ACCENT_TEAL = (13, 148, 136)
OCEAN_RGB = np.array([224, 230, 238], dtype=np.float32)
LAND_RGB = np.array([200, 209, 222], dtype=np.float32)


def log(msg):
    print(msg, flush=True)


# =====================================================================
#                          MATH & HELPERS
# =====================================================================
def parse_latlng(s):
    lat_s, lng_s = s.replace("°", "").split(",")
    return float(lat_s.strip()), float(lng_s.strip())


def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0
    dlat, dlon = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def latlng_to_world_px(lat, lng, z):
    lat = max(min(lat, 85.0511), -85.0511)
    scale = 256 * (2 ** z)
    x = (lng + 180.0) / 360.0 * scale
    y = (1.0 - math.log(math.tan(math.radians(lat)) + 1.0 / math.cos(math.radians(lat))) / math.pi) / 2.0 * scale
    return x, y


def ease_in_out_cubic(t):
    return 4 * t * t * t if t < 0.5 else 1 - ((-2 * t + 2) ** 3) / 2


def ease_out_cubic(t):
    return 1 - (1 - t) ** 3


def fmt_short_date(d):
    try:
        return datetime.strptime(d, "%Y-%m-%d").strftime("%d %b")
    except Exception:
        return d


def fmt_short_date_year(d):
    try:
        return datetime.strptime(d, "%Y-%m-%d").strftime("%d %b %Y")
    except Exception:
        return d


def fmt_full_date(d):
    try:
        return datetime.strptime(d, "%Y-%m-%d").strftime("%d %b %Y").upper()
    except Exception:
        return d


def load_font(size, bold=False, serif=False):
    if serif:
        candidates = [
            r"C:\Windows\Fonts\georgiab.ttf" if bold else r"C:\Windows\Fonts\georgia.ttf",
            r"C:\Windows\Fonts\timesbd.ttf" if bold else r"C:\Windows\Fonts\times.ttf",
        ]
    else:
        candidates = [
            r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf",
        ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def draw_text_outline(draw, xy, text, font, fill, outline, anchor="lm"):
    x, y = xy
    for ox, oy in ((-2, 0), (2, 0), (0, -2), (0, 2)):
        draw.text((x + ox, y + oy), text, font=font, fill=outline, anchor=anchor)
    draw.text((x, y), text, font=font, fill=fill, anchor=anchor)


def make_circle_mask(size):
    scale = 2
    hi = Image.new("L", (size * scale, size * scale), 0)
    d = ImageDraw.Draw(hi)
    pad = 4 * scale
    d.ellipse((pad, pad, size * scale - pad, size * scale - pad), fill=255)
    return hi.resize((size, size), Image.Resampling.LANCZOS)


def make_glow_halo(size, color_rgb, strength=0.25):
    yy, xx = np.mgrid[0:size, 0:size]
    nx = (xx - size / 2.0) / (size / 2.0)
    ny = (yy - size / 2.0) / (size / 2.0)
    r = np.sqrt(nx * nx + ny * ny)
    alpha = np.clip(np.exp(-((r - 0.88) ** 2) / 0.045) * 255 * strength, 0, 255).astype(np.uint8)
    rgba = np.zeros((size, size, 4), dtype=np.uint8)
    rgba[:, :, 0], rgba[:, :, 1], rgba[:, :, 2] = color_rgb
    rgba[:, :, 3] = alpha
    return Image.fromarray(rgba, "RGBA")


# =====================================================================
#             TIMELINE LOADING, PRIVACY & CITY GEOCODING
# =====================================================================
def infer_home(points):
    if HOME_COORDS is not None:
        return HOME_COORDS
    buckets = {}
    for _, lat, lng in points:
        key = (round(lat, 1), round(lng, 1))
        buckets[key] = buckets.get(key, 0) + 1
    return max(buckets, key=buckets.get)


def load_points(input_path, year_filter, min_trip_km):
    if not os.path.isabs(input_path) and not os.path.exists(input_path):
        rel = os.path.join(os.path.dirname(os.path.abspath(__file__)), input_path)
        if os.path.exists(rel):
            input_path = rel
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Cannot find '{input_path}'. Pass --input with the exact path.")

    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    raw = []
    for seg in data.get("semanticSegments", []):
        start = seg.get("startTime", "")
        if year_filter and not start.startswith(year_filter):
            continue
        if "visit" in seg:
            top = seg["visit"].get("topCandidate", {})
            if top.get("semanticType", "") in ("HOME", "WORK", "INFERRED_HOME", "INFERRED_WORK"):
                continue
            loc = top.get("placeLocation", {}).get("latLng")
            if loc:
                lat, lng = parse_latlng(loc)
                raw.append((start[:10], lat, lng))
        if "timelinePath" in seg:
            for p in seg["timelinePath"]:
                lat, lng = parse_latlng(p["point"])
                raw.append((p["time"][:10], lat, lng))

    cleaned = []
    for dt, lat, lng in raw:
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            continue
        if cleaned:
            d = haversine_km(cleaned[-1][1], cleaned[-1][2], lat, lng)
            if d < 0.05 or d > 3500:
                continue
        cleaned.append((dt, lat, lng))

    if len(cleaned) < 2:
        raise RuntimeError(f"Only found {len(cleaned)} points for year '{year_filter}'.")

    if min_trip_km <= 0:
        return cleaned

    home_lat, home_lng = infer_home(cleaned)
    trips, current, max_d = [], [], 0.0
    for pt in cleaned:
        d = haversine_km(home_lat, home_lng, pt[1], pt[2])
        if d > HOME_LEAVE_KM:
            current.append(pt)
            max_d = max(max_d, d)
        else:
            if current and max_d >= min_trip_km:
                trips.append(current)
            current, max_d = [], 0.0
    if current and max_d >= min_trip_km:
        trips.append(current)

    if not trips:
        raise RuntimeError(f"No trips exceeded {min_trip_km:.0f} km from home. Try lowering --min-trip-km.")
    filtered = [pt for t in trips for pt in t]
    log(f"Kept {len(trips)} trips > {min_trip_km:.0f} km from home ({len(filtered)} points).")
    return filtered


def load_city_cache():
    if os.path.exists(CITY_CACHE_FILE):
        with open(CITY_CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_city_cache(cache):
    with open(CITY_CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2, ensure_ascii=False)


def get_city_name(lat, lng, cache):
    key = f"{lat:.1f},{lng:.1f}"
    if key in cache:
        return cache[key], False
    url = "https://nominatim.openstreetmap.org/reverse"
    params = {"lat": lat, "lon": lng, "format": "jsonv2", "zoom": 8}
    headers = {"User-Agent": USER_AGENT}
    name = ""
    try:
        r = requests.get(url, params=params, headers=headers, timeout=8)
        if r.status_code == 200:
            addr = r.json().get("address", {})
            raw = (
                addr.get("city")
                or addr.get("state_district")
                or addr.get("town")
                or addr.get("county")
                or addr.get("state")
                or ""
            )
            name = raw.replace(" District", "").replace(" district", "").strip()
    except Exception:
        pass
    cache[key] = name
    return name, True


def extract_city_stops(points):
    cache = load_city_cache()
    cand_indices = [0]
    for i in range(1, len(points)):
        _, lat, lng = points[i]
        if all(haversine_km(lat, lng, points[ci][1], points[ci][2]) >= MIN_CITY_DIST_KM for ci in cand_indices):
            cand_indices.append(i)
    if len(cand_indices) > MAX_CITY_LOOKUPS:
        step = len(cand_indices) / MAX_CITY_LOOKUPS
        cand_indices = [cand_indices[int(i * step)] for i in range(MAX_CITY_LOOKUPS)]

    log(f"Resolving {len(cand_indices)} city stops...")
    stops, seen = [], set()
    for n, idx in enumerate(cand_indices, 1):
        dt, lat, lng = points[idx]
        name, fetched = get_city_name(lat, lng, cache)
        log(f"  [{n}/{len(cand_indices)}] {dt} -> {name or '(unknown)'}")
        if name and name not in seen:
            seen.add(name)
            stops.append({"idx": idx, "name": name, "lat": lat, "lng": lng, "date": dt})
        if fetched:
            if n % 5 == 0:
                save_city_cache(cache)
            time.sleep(1.05)
    save_city_cache(cache)
    return stops


# =====================================================================
#       HIGH-RES ESRI SATELLITE TILE BASEMAP + 3D GLOBE TEXTURE
# =====================================================================
def fetch_satellite_basemap(lats, lngs, z, is_dark=True):
    cache_dir = f"tile_cache_esri_z{z}"
    os.makedirs(cache_dir, exist_ok=True)
    min_lat, max_lat = min(lats), max(lats)
    min_lng, max_lng = min(lngs), max(lngs)

    lat_pad = max((max_lat - min_lat) * 0.45, 2.5)
    lng_pad = max((max_lng - min_lng) * 0.45, 2.5)

    x1, y1 = latlng_to_world_px(max_lat + lat_pad, min_lng - lng_pad, z)
    x2, y2 = latlng_to_world_px(min_lat - lat_pad, max_lng + lng_pad, z)

    tx_min, tx_max = int(x1 // 256), int(x2 // 256)
    ty_min, ty_max = int(y1 // 256), int(y2 // 256)

    cols = tx_max - tx_min + 1
    rows = ty_max - ty_min + 1
    total = cols * rows
    log(f"Loading/downloading {total} high-res Esri satellite tiles at zoom {z}...")

    canvas = Image.new("RGB", (cols * 256, rows * 256), (12, 18, 28))
    headers = {"User-Agent": USER_AGENT}
    count = 0
    for ty in range(ty_min, ty_max + 1):
        for tx in range(tx_min, tx_max + 1):
            count += 1
            path = os.path.join(cache_dir, f"{z}_{tx}_{ty}.jpg")
            if os.path.exists(path):
                tile = Image.open(path).convert("RGB")
            else:
                try:
                    r = requests.get(ESRI_TILE_URL.format(z=z, x=tx, y=ty), headers=headers, timeout=15)
                    if r.status_code == 200:
                        with open(path, "wb") as tf:
                            tf.write(r.content)
                        tile = Image.open(io.BytesIO(r.content)).convert("RGB")
                    else:
                        tile = Image.new("RGB", (256, 256), (12, 18, 28))
                except Exception:
                    tile = Image.new("RGB", (256, 256), (12, 18, 28))
            canvas.paste(tile, ((tx - tx_min) * 256, (ty - ty_min) * 256))
            if count % 25 == 0 or count == total:
                log(f"  Tiles ready: {count}/{total}")

    arr = np.asarray(canvas, dtype=np.float32)
    if is_dark:
        arr = (arr - 128.0) * 1.10 + 128.0
        arr = arr * 0.78
    else:
        arr = (arr - 128.0) * 1.06 + 128.0
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), "RGB"), tx_min * 256, ty_min * 256


def load_world_texture(texture_path, style="sat"):
    if not os.path.exists(texture_path):
        url = "https://upload.wikimedia.org/wikipedia/commons/thumb/8/83/Equirectangular_projection_SW.jpg/2048px-Equirectangular_projection_SW.jpg"
        log(f"'{texture_path}' not found locally; downloading equirectangular world map...")
        r = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=20)
        if r.status_code == 200:
            with open(texture_path, "wb") as f:
                f.write(r.content)

    if os.path.exists(texture_path):
        img = Image.open(texture_path).convert("RGB")
        arr = np.asarray(img, dtype=np.float32)
        if style == "sat":
            arr = (arr - 128.0) * 1.08 + 128.0
            return np.clip(arr, 0, 255).astype(np.uint8)
        else:
            is_ocean = (arr[:, :, 2] > arr[:, :, 0] * 1.08) & (arr[:, :, 2] > arr[:, :, 1] * 1.02)
            out = np.where(is_ocean[:, :, None], OCEAN_RGB, LAND_RGB)
            return np.clip(out, 0, 255).astype(np.uint8)

    return np.full((1024, 2048, 3), OCEAN_RGB.astype(np.uint8), dtype=np.uint8)


def render_globe_intro_patch(world, size, lat0, lon0, zoom=1.0):
    yy, xx = np.mgrid[0:size, 0:size]
    r_px = size / 2.0 - 4.0
    nx_vp = (xx - size / 2.0) / r_px
    ny_vp = (yy - size / 2.0) / r_px
    vp_mask = (nx_vp * nx_vp + ny_vp * ny_vp) <= 1.0

    nx = nx_vp / zoom
    ny = ny_vp / zoom
    r2 = nx * nx + ny * ny
    mask = vp_mask & (r2 <= 1.0)
    gz = np.zeros_like(r2)
    gz[mask] = np.sqrt(1.0 - r2[mask])

    lat0_r, lon0_r = math.radians(lat0), math.radians(lon0)
    lat = np.arcsin(np.clip(gz * math.sin(lat0_r) - ny * math.cos(lat0_r), -1.0, 1.0))
    lon = lon0_r + np.arctan2(nx, gz * math.cos(lat0_r) + ny * math.sin(lat0_r))

    wh, ww, _ = world.shape
    u = ((lon / math.pi + 1.0) * 0.5 * (ww - 1)).astype(np.int32) % ww
    v = ((0.5 - lat / math.pi) * (wh - 1)).astype(np.int32).clip(0, wh - 1)

    rgb = np.full((size, size, 3), 14, dtype=np.uint8)
    alpha = np.zeros((size, size), dtype=np.uint8)
    alpha[mask] = 255

    sampled = world[v[mask], u[mask]].astype(np.float32)
    shade = 0.88 + 0.18 * np.clip(gz[mask] * 0.7 - nx[mask] * 0.2 - ny[mask] * 0.3, 0.0, 1.0)
    rgb[mask] = np.clip(sampled * shade[:, None], 0, 255).astype(np.uint8)
    return Image.fromarray(np.dstack([rgb, alpha]), "RGBA")


def draw_plane_icon(draw, x, y, angle_rad, color=ACCENT_ORANGE, size=18):
    pts_local = [
        (size * 1.1, 0),
        (size * 0.2, -size * 0.22),
        (-size * 0.25, -size * 0.95),
        (-size * 0.55, -size * 0.95),
        (-size * 0.25, -size * 0.22),
        (-size * 0.85, -size * 0.18),
        (-size * 1.05, -size * 0.5),
        (-size * 1.2, -size * 0.5),
        (-size * 1.05, 0),
        (-size * 1.2, size * 0.5),
        (-size * 1.05, size * 0.5),
        (-size * 0.85, size * 0.18),
        (-size * 0.25, size * 0.22),
        (-size * 0.55, size * 0.95),
        (-size * 0.25, size * 0.95),
        (size * 0.2, size * 0.22),
    ]
    ca, sa = math.cos(angle_rad), math.sin(angle_rad)
    pts = [(x + px * ca - py * sa, y + px * sa + py * ca) for px, py in pts_local]
    draw.polygon(pts, fill=color, outline=(255, 255, 255))


# =====================================================================
#                           MAIN RENDER
# =====================================================================
def main():
    parser = argparse.ArgumentParser(description="Generate a crisp 3D-globe travel-year video.")
    parser.add_argument("--input", default=INPUT_JSON)
    parser.add_argument("--year", default=YEAR_FILTER)
    parser.add_argument("--style", choices=("sat", "minimal"), default=GLOBE_STYLE)
    parser.add_argument(
        "--theme",
        choices=tuple(THEMES.keys()),
        default=THEME,
        help="Color theme: dark, paper, white, slate, neon, or metallic",
    )
    parser.add_argument("--tile-zoom", type=int, choices=range(5, 11), default=TILE_ZOOM)
    parser.add_argument("--min-trip-km", type=float, default=MIN_TRIP_KM)
    parser.add_argument("--intro-sec", type=float, default=INTRO_SEC)
    parser.add_argument("--travel-sec", type=float, default=TRAVEL_SEC)
    parser.add_argument("--summary-sec", type=float, default=SUMMARY_SEC)
    parser.add_argument("--fps", type=int, default=FPS)
    parser.add_argument("--audio", default=None)
    parser.add_argument("--output-mp4", default=None)
    parser.add_argument("--output-zip", default=None)
    args = parser.parse_args()

    if shutil.which("ffmpeg") is None:
        raise RuntimeError("FFmpeg not found in PATH. Install with: winget install Gyan.FFmpeg")

    summary_sec = args.summary_sec
    if 0 < summary_sec < 3.0:
        log(f"Raising --summary-sec from {summary_sec}s to minimum 3.0s.")
        summary_sec = 3.0

    pal = THEMES[args.theme]
    bg_color = pal["bg"]
    card_bg = pal["card"]
    card_border = pal["border"]
    text_main = pal["text_main"]
    text_muted = pal["text_muted"]
    divider_col = pal["divider"]
    glow_rgb = pal["glow"]
    glow_strength = pal["glow_strength"]
    pill_fill = pal["pill_fill"]
    pill_outline = pal["pill_outline"]
    summary_fill = pal["summary_fill"]
    is_dark = pal["is_dark"]
    is_sat = args.style == "sat"

    year_label = "All-Time" if args.year.lower() == "all" else args.year
    year_filter = "" if args.year.lower() == "all" else args.year
    out_mp4 = args.output_mp4 or f"travel_year_{year_label.lower()}_{args.style}_{args.theme}.mp4"
    out_zip = args.output_zip or f"travel_year_{year_label.lower()}_{args.style}_{args.theme}.zip"

    points = load_points(args.input, year_filter, args.min_trip_km)
    stops = extract_city_stops(points)
    if len(stops) < 2:
        raise RuntimeError("Need at least 2 distinct city stops to animate routes.")

    legs = []
    total_km = 0.0
    for i in range(len(stops) - 1):
        a, b = stops[i], stops[i + 1]
        d = haversine_km(a["lat"], a["lng"], b["lat"], b["lng"])
        legs.append({"from": a, "to": b, "km": d})
        total_km += d
    log(f"Built {len(legs)} route legs across {len(stops)} cities ({total_km:,.0f} km total).")

    # Personal stats directly from the user's timeline data
    longest_leg = max(legs, key=lambda l: l["km"])
    date_range_with_year = f"{fmt_short_date_year(stops[0]['date'])} – {fmt_short_date_year(stops[-1]['date'])}"
    date_range_full = f"{fmt_full_date(stops[0]['date'])}  –  {fmt_full_date(stops[-1]['date'])}"

    city_counts = Counter()
    for l in legs:
        city_counts[l["from"]["name"]] += 1
        city_counts[l["to"]["name"]] += 1
    top_city_name, _ = city_counts.most_common(1)[0]

    world = load_world_texture(WORLD_TEXTURE, style=args.style)

    basemap, origin_x, origin_y = None, 0, 0
    globe_size = 920
    if is_sat:
        lats = [s["lat"] for s in stops]
        lngs = [s["lng"] for s in stops]
        basemap, origin_x, origin_y = fetch_satellite_basemap(lats, lngs, args.tile_zoom, is_dark=is_dark)
        for s in stops:
            wx, wy = latlng_to_world_px(s["lat"], s["lng"], args.tile_zoom)
            s["mx"] = wx - origin_x
            s["my"] = wy - origin_y

        xs = [s["mx"] for s in stops]
        ys = [s["my"] for s in stops]
        full_cx = (min(xs) + max(xs)) / 2.0
        full_cy = (min(ys) + max(ys)) / 2.0
        full_span = max(max(xs) - min(xs), max(ys) - min(ys), 220)
        overview_scale = (globe_size * 0.72) / full_span

    globe_cx, globe_cy = WIDTH // 2, 895
    globe_r = globe_size // 2 - 4
    circle_mask = make_circle_mask(globe_size)
    glow_halo = make_glow_halo(globe_size + 120, glow_rgb, strength=glow_strength)

    arc_color_done = (*ACCENT_GOLD, 225) if is_sat else (*ACCENT_BLUE, 215)
    arc_color_live = (255, 240, 150, 255) if is_sat else (*ACCENT_BLUE, 255)
    city_pin_fill = (255, 255, 255) if is_sat else text_main
    city_txt_fill = (255, 255, 255) if is_sat else text_main
    city_txt_outline = (8, 12, 20, 230) if is_sat else (255, 255, 255, 220)

    font_small = load_font(22, bold=False)
    font_year = load_font(124, bold=True)
    font_lb = load_font(21, bold=False)
    font_lb_b = load_font(21, bold=True)
    font_pill_title = load_font(40, bold=True, serif=True)
    font_pill_title_sm = load_font(31, bold=True, serif=True)
    font_pill_sub = load_font(25, bold=True)
    font_stat_lbl = load_font(19, bold=False)
    font_stat_val = load_font(40, bold=True)
    font_delta = load_font(19, bold=True)
    font_city = load_font(22, bold=True)
    font_sum_title = load_font(44, bold=True, serif=True)

    intro_frames = max(0, round(args.fps * args.intro_sec))
    travel_frames = max(1, round(args.fps * args.travel_sec))
    summary_frames = round(args.fps * summary_sec)
    total_frames = intro_frames + travel_frames + summary_frames
    fade_out_start = max(total_frames / args.fps - 2.0, 0.0)

    use_audio = bool(args.audio and os.path.exists(args.audio))
    ffmpeg_cmd = [
        "ffmpeg", "-y",
        "-f", "rawvideo", "-vcodec", "rawvideo",
        "-s", f"{WIDTH}x{HEIGHT}", "-pix_fmt", "rgb24",
        "-r", str(args.fps), "-i", "-",
    ]
    if use_audio:
        ffmpeg_cmd.extend([
            "-i", args.audio,
            "-af", f"afade=t=out:st={fade_out_start:.2f}:d=2.0",
            "-c:a", "aac", "-b:a", "192k", "-shortest",
        ])
    ffmpeg_cmd.extend([
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-crf", "19", "-preset", "medium",
        out_mp4,
    ])
    log("Starting FFmpeg encoding...")
    proc = subprocess.Popen(ffmpeg_cmd, stdin=subprocess.PIPE)

    def draw_header_and_timeline_stats(draw, cur_km, active_date_str):
        draw.text((76, 128), "Travel year", font=font_small, fill=text_muted, anchor="lm")
        draw.text((72, 224), year_label, font=font_year, fill=text_main, anchor="lm")

        rows = [
            ("Period", date_range_with_year, False),
            ("Most visited", top_city_name, False),
            ("Longest leg", f"{longest_leg['km']:,.0f} km", False),
            ("Current date", fmt_short_date_year(active_date_str), False),
            ("Distance so far", f"{cur_km:,.0f} km", True),
        ]
        for row_i, (label, val, is_highlight) in enumerate(rows):
            ry = 134 + row_i * 40
            if is_highlight:
                draw.text((708, ry), label, font=font_lb_b, fill=ACCENT_ORANGE, anchor="rm")
                draw.text((995, ry), val, font=font_lb_b, fill=ACCENT_ORANGE, anchor="rm")
                draw.line((1006, ry - 12, 1006, ry + 12), fill=ACCENT_ORANGE, width=4)
            else:
                draw.text((708, ry), label, font=font_lb, fill=text_muted, anchor="rm")
                draw.text((995, ry), val, font=font_lb_b, fill=text_main, anchor="rm")

    def base_card():
        img = Image.new("RGBA", (WIDTH, HEIGHT), (*bg_color, 255))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle(
            (36, 48, WIDTH - 36, HEIGHT - 48),
            radius=42, fill=(*card_bg, 255), outline=(*card_border, 255), width=2,
        )
        img.alpha_composite(glow_halo, (globe_cx - glow_halo.width // 2, globe_cy - glow_halo.height // 2))
        return img

    def draw_bottom_frosted_pill(img, title_txt, sub_txt):
        pill_layer = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        pd = ImageDraw.Draw(pill_layer)
        t_font = font_pill_title
        if pd.textlength(title_txt, font=t_font) > 760:
            t_font = font_pill_title_sm
        half_w = max(360, int(pd.textlength(title_txt, font=t_font) / 2) + 58)
        y0, y1 = HEIGHT - 235, HEIGHT - 96
        pd.rounded_rectangle(
            (WIDTH // 2 - half_w, y0, WIDTH // 2 + half_w, y1),
            radius=30, fill=pill_fill, outline=pill_outline, width=2,
        )
        img.alpha_composite(pill_layer)
        d = ImageDraw.Draw(img)
        d.text((WIDTH // 2, y0 + 50), title_txt, font=t_font, fill=text_main, anchor="mm")
        d.text((WIDTH // 2, y0 + 104), sub_txt, font=font_pill_sub, fill=text_muted, anchor="mm")

    # 1. Full-Earth 3D globe intro
    first_leg = legs[0]
    start_lat, start_lon = first_leg["from"]["lat"], first_leg["from"]["lng"]
    for i in range(intro_frames):
        t = ease_in_out_cubic(i / max(intro_frames - 1, 1))
        cam_lat = start_lat
        cam_lon = start_lon - 50.0 * (1.0 - t)
        cam_zoom = 1.0 + 1.45 * (t ** 2.2)

        img = base_card()
        d = ImageDraw.Draw(img)
        draw_header_and_timeline_stats(d, 0.0, stops[0]["date"])
        globe_img = render_globe_intro_patch(world, globe_size, cam_lat, cam_lon, zoom=cam_zoom)
        img.alpha_composite(globe_img, (globe_cx - globe_size // 2, globe_cy - globe_size // 2))
        d = ImageDraw.Draw(img)
        d.ellipse(
            (globe_cx - globe_r, globe_cy - globe_r, globe_cx + globe_r, globe_cy + globe_r),
            outline=(*card_border, 255), width=3,
        )
        draw_bottom_frosted_pill(img, f"Zooming into {stops[0]['name']}", date_range_full)
        proc.stdin.write(img.convert("RGB").tobytes())

    # 2. High-res regional travel animation with STRICT circular clipping
    km_before = [0.0]
    for leg in legs:
        km_before.append(km_before[-1] + leg["km"])

    def render_sat_regional_frame(cam_x, cam_y, cam_scale, cur_km, leg_idx, leg_prog, mode="travel"):
        img = base_card()
        d = ImageDraw.Draw(img)
        active_date = stops[-1]["date"] if mode == "summary" else legs[leg_idx]["from"]["date"]
        draw_header_and_timeline_stats(d, cur_km, active_date)

        half_w = (globe_size / 2.0) / cam_scale
        crop_box = (cam_x - half_w, cam_y - half_w, cam_x + half_w, cam_y + half_w)
        patch_rgba = basemap.crop(crop_box).resize((globe_size, globe_size), Image.Resampling.BILINEAR).convert("RGBA")

        route_layer = Image.new("RGBA", (globe_size, globe_size), (0, 0, 0, 0))
        rd = ImageDraw.Draw(route_layer)

        local_center = globe_size / 2.0

        def to_local(mx, my):
            return (
                (mx - cam_x) * cam_scale + local_center,
                (my - cam_y) * cam_scale + local_center,
            )

        completed = len(legs) if mode == "summary" else leg_idx
        for li in range(completed):
            a, b = legs[li]["from"], legs[li]["to"]
            rd.line([to_local(a["mx"], a["my"]), to_local(b["mx"], b["my"])], fill=arc_color_done, width=5)

        if mode == "travel":
            leg = legs[leg_idx]
            a, b = leg["from"], leg["to"]
            hx = a["mx"] + (b["mx"] - a["mx"]) * leg_prog
            hy = a["my"] + (b["my"] - a["my"]) * leg_prog
            p1, p2 = to_local(a["mx"], a["my"]), to_local(hx, hy)
            rd.line([p1, p2], fill=arc_color_live, width=7)
            angle = math.atan2(p2[1] - p1[1], p2[0] - p1[0])
            draw_plane_icon(rd, p2[0], p2[1], angle)

        max_stop = len(stops) if mode == "summary" else min(leg_idx + 2, len(stops))
        for si in range(max_stop):
            s = stops[si]
            px, py = to_local(s["mx"], s["my"])
            if 20 <= px <= globe_size - 20 and 20 <= py <= globe_size - 20:
                rd.ellipse((px - 5, py - 5, px + 5, py + 5), fill=city_pin_fill, outline=city_txt_outline[:3], width=1)
                draw_text_outline(rd, (px + 12, py - 10), s["name"], font_city, city_txt_fill, city_txt_outline, anchor="lm")

        combined_globe = Image.alpha_composite(patch_rgba, route_layer)
        combined_globe.putalpha(circle_mask)
        img.alpha_composite(combined_globe, (globe_cx - globe_size // 2, globe_cy - globe_size // 2))

        d = ImageDraw.Draw(img)
        d.ellipse(
            (globe_cx - globe_r, globe_cy - globe_r, globe_cx + globe_r, globe_cy + globe_r),
            outline=(*glow_rgb, 150), width=3,
        )

        if mode == "travel":
            leg = legs[leg_idx]
            a, b = leg["from"], leg["to"]
            cities_so_far = leg_idx + (2 if leg_prog >= 0.99 else 1)
            trips_so_far = leg_idx + (1 if leg_prog >= 0.99 else 0)
            cols = [
                ("Cities", f"{cities_so_far}", "+1" if leg_prog > 0.9 else ""),
                ("Legs", f"{leg_idx + 1}", ""),
                ("Trips", f"{trips_so_far}", "+1" if leg_prog > 0.9 else ""),
                ("Kilometres", f"{cur_km:,.0f}", f"+{leg['km']:,.0f}" if leg_prog > 0.1 else ""),
            ]
            d.line((76, 1418, WIDTH - 76, 1418), fill=divider_col, width=2)
            for ci, (lbl, val, delta) in enumerate(cols):
                cx = 170 + ci * 246
                if delta:
                    d.text((cx, 1462), delta, font=font_delta, fill=ACCENT_ORANGE, anchor="mm")
                d.text((cx, 1498), lbl, font=font_stat_lbl, fill=text_muted, anchor="mm")
                d.text((cx, 1550), val, font=font_stat_val, fill=text_main, anchor="mm")

            bottom_title = f"{b['name']}  •  {fmt_full_date(b['date'])}" if leg_prog >= 0.85 else f"{a['name']}  •  {fmt_full_date(a['date'])}"
            draw_bottom_frosted_pill(img, bottom_title, date_range_full)
        else:
            draw_bottom_frosted_pill(img, f"{year_label} Overview", date_range_full)

        return img

    final_base_frame = None
    if is_sat:
        cam_x, cam_y = stops[0]["mx"], stops[0]["my"]
        cam_scale = overview_scale * 1.45
        for f in range(travel_frames):
            t = f / max(travel_frames - 1, 1)
            pos = t * len(legs)
            leg_idx = min(int(pos), len(legs) - 1)
            leg_prog = ease_in_out_cubic(min(pos - leg_idx, 1.0))
            leg = legs[leg_idx]
            cur_km = km_before[leg_idx] + leg["km"] * leg_prog

            a, b = leg["from"], leg["to"]
            tgt_x = (a["mx"] + b["mx"]) / 2.0
            tgt_y = (a["my"] + b["my"]) / 2.0
            span = max(abs(b["mx"] - a["mx"]), abs(b["my"] - a["my"]), 120)
            tgt_scale = max(overview_scale * 0.9, min(overview_scale * 2.1, (globe_size * 0.56) / span))

            cam_x += (tgt_x - cam_x) * 0.08
            cam_y += (tgt_y - cam_y) * 0.08
            cam_scale += (tgt_scale - cam_scale) * 0.05

            frame_rgba = render_sat_regional_frame(cam_x, cam_y, cam_scale, cur_km, leg_idx, leg_prog, mode="travel")
            proc.stdin.write(frame_rgba.convert("RGB").tobytes())
            if f % 60 == 0 or f == travel_frames - 1:
                log(f"  Rendered travel frame {f + 1}/{travel_frames}")

        cam_x = full_cx
        cam_y = full_cy
        cam_scale = overview_scale
        final_base_frame = render_sat_regional_frame(cam_x, cam_y, cam_scale, total_km, len(legs) - 1, 1.0, mode="summary")

    # 3. Final Summary Card (ALL destinations + dates with dynamic 1/2/3-column auto-layout)
    if summary_frames > 0 and final_base_frame is not None:
        log(f"Rendering {summary_frames} summary card frames for all {len(stops)} destinations...")
        total_stops = len(stops)
        if total_stops <= 16:
            num_cols = 1
            card_w = 840
            row_h = 52
            f_row = load_font(26, bold=True)
            f_dt = load_font(23, bold=False)
        elif total_stops <= 34:
            num_cols = 2
            card_w = 960
            row_h = 46
            f_row = load_font(22, bold=True)
            f_dt = load_font(20, bold=False)
        else:
            num_cols = 3
            card_w = 1000
            row_h = 40
            f_row = load_font(18, bold=True)
            f_dt = load_font(16, bold=False)

        rows_count = math.ceil(total_stops / num_cols)
        card_h = min(HEIGHT - 160, 220 + rows_count * row_h)
        available_h = card_h - 210
        row_h = min(row_h, max(28, available_h // max(1, rows_count)))
        card_x0 = (WIDTH - card_w) // 2
        card_y0 = (HEIGHT - card_h) // 2

        col_pad_x = 42
        inner_w = card_w - col_pad_x * 2
        col_gap = 34
        col_w = (inner_w - col_gap * (num_cols - 1)) // num_cols

        fade_frames = min(18, summary_frames)
        for sf in range(summary_frames):
            a_scale = ease_out_cubic(min((sf + 1) / fade_frames, 1.0)) if sf < fade_frames else 1.0
            card_layer = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
            cd = ImageDraw.Draw(card_layer)

            fill_col = (*summary_fill[:3], int(summary_fill[3] * a_scale))
            out_col = (*pill_outline[:3], int(pill_outline[3] * a_scale))
            cd.rounded_rectangle(
                (card_x0, card_y0, card_x0 + card_w, card_y0 + card_h),
                radius=34, fill=fill_col, outline=out_col, width=2,
            )

            t_main_a = (*text_main, int(255 * a_scale))
            t_sub_a = (*ACCENT_ORANGE, int(255 * a_scale))
            t_muted_a = (*text_muted, int(245 * a_scale))

            cd.text(
                (WIDTH / 2, card_y0 + 60),
                f"{year_label} Destinations ({total_stops})",
                font=font_sum_title, fill=t_main_a, anchor="mm",
            )
            cd.text(
                (WIDTH / 2, card_y0 + 112),
                f"{date_range_full}   •   {total_km:,.0f} km   •   {len(legs)} legs",
                font=load_font(23, bold=False), fill=t_sub_a, anchor="mm",
            )
            div_y = card_y0 + 148
            cd.line((card_x0 + col_pad_x, div_y, card_x0 + card_w - col_pad_x, div_y), fill=out_col, width=2)

            for idx_s, s in enumerate(stops):
                col = idx_s // rows_count
                row = idx_s % rows_count
                x_left = card_x0 + col_pad_x + col * (col_w + col_gap)
                x_right = x_left + col_w
                ry = card_y0 + 188 + row * row_h

                dt_txt = fmt_short_date_year(s["date"]) if num_cols >= 2 else fmt_full_date(s["date"])
                dt_w = cd.textlength(dt_txt, font=f_dt)
                max_name_w = col_w - dt_w - 16
                name_txt = s["name"]
                while len(name_txt) > 3 and cd.textlength(name_txt, font=f_row) > max_name_w:
                    name_txt = name_txt[:-2].rstrip() + "…"

                cd.text((x_left, ry), name_txt, font=f_row, fill=t_main_a, anchor="lm")
                cd.text((x_right, ry), dt_txt, font=f_dt, fill=t_muted_a, anchor="rm")

            composed = Image.alpha_composite(final_base_frame, card_layer)
            proc.stdin.write(composed.convert("RGB").tobytes())

    proc.stdin.close()
    code = proc.wait()
    if code != 0:
        raise RuntimeError(f"FFmpeg exited with code {code}.")

    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(out_mp4)

    log(f"\nDone!\nVideo: {out_mp4}\nZIP:   {out_zip}")


if __name__ == "__main__":
    main()
