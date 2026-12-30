r"""Generate an animated, cinematic travel-timeline video from Google Timeline JSON.

The script renders privacy-filtered points on an OpenStreetMap or Esri World
Imagery satellite basemap (with optional transparent state/country border
overlays), filters out local errands by keeping only trips exceeding
``--min-trip-km`` from home, optionally starts with a 3D globe animation that
cross-fades into the map, adds velocity-aware auto-zoom, a comet trail,
permanent boosted destination/state glows, animated city pop-ins, transparent
glassmorphic HUD pills, subtle dark-mode film grain, a final summary card of
destinations & dates over the map (minimum 3s when enabled), optional
background music, and writes both MP4 and ZIP archives.

Run configuration examples:
    python C:\temp\make_video_updated.py --year 2026 --theme dark --style satellite --min-trip-km 80
    python C:\temp\make_video_updated.py --year 2025 --theme dark --style satellite --no-borders --audio trip.mp3
    python C:\temp\make_video_updated.py --year 2026 --theme light --style osm --no-globe --travel-sec 25 --summary-sec 4

Run ``python C:\temp\make_video_updated.py --help`` to see all options.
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
from datetime import datetime
import numpy as np
import requests
from PIL import Image, ImageDraw, ImageFont

# =====================================================================
#                         CONFIGURATION
# =====================================================================
INPUT_JSON = "Timelinebackup.json"
YEAR_FILTER = "2026"

MAP_STYLE = "satellite"       # "satellite" (Esri World Imagery) or "osm" (OpenStreetMap)
MAP_THEME = "dark"            # "dark" or "light"
ENABLE_BORDERS = True         # True = overlay transparent Esri state/country borders in satellite mode

MIN_TRIP_KM = 80.0            # Only keep trips exceeding this distance from home (0 = keep all)
HOME_LEAVE_KM = 15.0          # Distance from inferred home that starts/ends a trip
HOME_COORDS = None            # Optional (lat, lon) strictly for filtering; None = auto-infer

ENABLE_GLOBE_INTRO = True     # True = 3.5s spinning 3D globe intro before zoom-in
GLOBE_INTRO_SEC = 3.5         # Length of globe intro in seconds
GLOBE_CROSSFADE_FRAMES = 18   # Smooth cross-fade frames from globe into the map
GLOBE_TEXTURE_SAT = "world_sat.jpg"
GLOBE_TEXTURE_OSM = "world_osm.jpg"

AUDIO_PATH = None             # Optional background music file (--audio music.mp3)

OUTPUT_MP4 = f"travel_timeline_{YEAR_FILTER}_{MAP_STYLE}_{MAP_THEME}.mp4"
OUTPUT_ZIP = f"travel_timeline_{YEAR_FILTER}_{MAP_STYLE}_{MAP_THEME}.zip"

WIDTH, HEIGHT = 1080, 1920
FPS = 30
TRAVEL_SEC = 50               # Main route animation duration (seconds)
ZOOM_OUT_SEC = 7              # Final zoom-out duration (seconds)
SUMMARY_SEC = 5               # Final summary card overlay duration (min 3.0s if > 0, 0 = disable)

# Map detail & caching
TILE_ZOOM = 8                 # 7 = wide regional, 8 = balanced detail, 9 = very detailed roads
CITY_CACHE_FILE = "city_cache.json"
MIN_CITY_DIST_KM = 90         # Minimum spacing between city labels
MAX_CITY_LOOKUPS = 35         # Cap to prevent long reverse-geocoding waits

# Road, flight & cinematic visuals
FLIGHT_JUMP_KM = 150          # Jumps > 150 km render as curved dashed flight arcs
GLOW_INTENSITY = 1.2          # 0.6 (subtle) to 1.6 (strong neon bloom)
ROUTE_WIDTH_CORE = 4          # Inner bright line width (px)
ROUTE_WIDTH_MID = 9           # Mid glow width (px)
ROUTE_WIDTH_OUTER = 17        # Outer soft halo width (px)
DOT_PULSE_SPEED = 0.22        # Lower = slower pulse, higher = faster pulse
COMET_TRAIL_SEGMENTS = 35     # Number of recent segments boosted with a hot white-gold trail
ENABLE_FILM_GRAIN = True      # Subtle film grain in dark mode to reduce ocean banding
FILM_GRAIN_STRENGTH = 4.0     # Pixel noise sigma (2.5 - 5.0 is subtle)
ENABLE_STATE_GLOW = True      # Permanent ambient glow behind visited regions/states
STATE_GLOW_RADIUS_PX = 165    # Screen radius of each visited region's ambient glow
STATE_GLOW_STRENGTH = 1.0     # 0.7 (subtle) to 1.8 (very bright)

ROUTE_COLORS = [
    (255, 209, 102),  # Warm gold
    (56, 189, 248),   # Cyan blue
    (244, 114, 182),  # Neon pink
    (251, 146, 60),   # Bright orange
    (52, 211, 153),   # Emerald green
    (167, 139, 250),  # Soft violet
]

# Derived frame counts
GLOBE_FRAMES = round(FPS * GLOBE_INTRO_SEC) if ENABLE_GLOBE_INTRO else 0
TRAVEL_FRAMES = round(FPS * TRAVEL_SEC)
ZOOM_OUT_FRAMES = round(FPS * ZOOM_OUT_SEC)
SUMMARY_FRAMES = round(FPS * SUMMARY_SEC)
TOTAL_FRAMES = GLOBE_FRAMES + TRAVEL_FRAMES + ZOOM_OUT_FRAMES + SUMMARY_FRAMES

def log(msg):
    """Print a progress message immediately, including during FFmpeg piping."""
    print(msg, flush=True)

# =====================================================================
#                          MATH HELPERS
# =====================================================================
def parse_latlng(s):
    """Parse a coordinate string such as ``"37.7749°, -122.4194°"``."""
    lat_s, lng_s = s.replace("°", "").split(",")
    return float(lat_s.strip()), float(lng_s.strip())

def haversine_km(lat1, lon1, lat2, lon2):
    """Return the great-circle distance between two latitude/longitude points."""
    r = 6371.0
    dlat, dlon = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))

def latlng_to_world_px(lat, lng, z):
    """Convert WGS84 latitude/longitude to a Web Mercator tile pixel."""
    lat = max(min(lat, 85.0511), -85.0511)
    scale = 256 * (2 ** z)
    x = (lng + 180.0) / 360.0 * scale
    y = (1.0 - math.log(math.tan(math.radians(lat)) + 1.0 / math.cos(math.radians(lat))) / math.pi) / 2.0 * scale
    return x, y

def ease_out_cubic(t):
    """Apply a cubic ease-out curve to a normalized animation value."""
    return 1 - (1 - t) ** 3

# =====================================================================
#                          FONT HELPER
# =====================================================================
def load_font(size, bold=False, serif=False):
    """Load a Windows system font, falling back to Pillow's built-in font."""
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

# =====================================================================
#           LOAD, PRIVACY-FILTER & TRIP-DISTANCE FILTER
# =====================================================================
def infer_home(points):
    """Infer home cluster from the most frequent rounded coordinate bucket."""
    if HOME_COORDS is not None:
        return HOME_COORDS
    buckets = {}
    for _, lat, lng in points:
        key = (round(lat, 1), round(lng, 1))
        buckets[key] = buckets.get(key, 0) + 1
    return max(buckets, key=buckets.get)

def filter_trips_by_distance(points, min_trip_km):
    """Keep only excursions from home whose furthest point exceeds min_trip_km."""
    if min_trip_km <= 0 or len(points) < 2:
        return points

    home_lat, home_lng = infer_home(points)
    kept_trips = []
    current = []
    max_d = 0.0

    for pt in points:
        _, lat, lng = pt
        d = haversine_km(home_lat, home_lng, lat, lng)
        if d > HOME_LEAVE_KM:
            current.append(pt)
            if d > max_d:
                max_d = d
        else:
            if current and max_d >= min_trip_km:
                kept_trips.append(current)
            current = []
            max_d = 0.0

    if current and max_d >= min_trip_km:
        kept_trips.append(current)

    if not kept_trips:
        raise RuntimeError(
            f"No trips found exceeding {min_trip_km:.0f} km from inferred home cluster. "
            f"Try lowering --min-trip-km (or use --min-trip-km 0 to include all points)."
        )

    filtered = [pt for trip in kept_trips for pt in trip]
    log(f"Kept {len(kept_trips)} trips > {min_trip_km:.0f} km from home ({len(filtered)} points).")
    return filtered

def load_points():
    """Load, privacy-filter, and distance-filter timeline points."""
    input_path = INPUT_JSON
    if not os.path.isabs(input_path) and not os.path.exists(input_path):
        script_relative_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), input_path)
        if os.path.exists(script_relative_path):
            input_path = script_relative_path

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Cannot find '{INPUT_JSON}' in the current folder or beside this script.\n"
            f"Use --input with the exact Timeline JSON path."
        )

    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    raw = []
    for seg in data.get("semanticSegments", []):
        start = seg.get("startTime", "")
        if YEAR_FILTER and not start.startswith(YEAR_FILTER):
            continue

        # Hide exact home & work locations
        if "visit" in seg:
            top = seg["visit"].get("topCandidate", {})
            sem_type = top.get("semanticType", "")
            if sem_type in ("HOME", "WORK", "INFERRED_HOME", "INFERRED_WORK"):
                continue
            loc = top.get("placeLocation", {}).get("latLng")
            if loc:
                lat, lng = parse_latlng(loc)
                raw.append((start[:10], lat, lng))

        # Keep dense timelinePath points so roads look detailed
        if "timelinePath" in seg:
            for p in seg["timelinePath"]:
                lat, lng = parse_latlng(p["point"])
                raw.append((p["time"][:10], lat, lng))

    cleaned = []
    for dt, lat, lng in raw:
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            continue
        if cleaned:
            _, prev_lat, prev_lng = cleaned[-1]
            dist = haversine_km(prev_lat, prev_lng, lat, lng)
            if dist < 0.02 or dist > 2500:
                continue
        cleaned.append((dt, lat, lng))

    if len(cleaned) < 2:
        raise RuntimeError(f"Only found {len(cleaned)} points for year '{YEAR_FILTER}'.")

    return filter_trips_by_distance(cleaned, MIN_TRIP_KM)

# =====================================================================
#               CITY REVERSE GEOCODER (CITY-LEVEL ONLY)
# =====================================================================
def load_city_cache():
    """Load cached reverse-geocoding results from disk."""
    if os.path.exists(CITY_CACHE_FILE):
        with open(CITY_CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_city_cache(cache):
    """Persist reverse-geocoding results to the city cache JSON file."""
    with open(CITY_CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2, ensure_ascii=False)

def get_city_name(lat, lng, cache):
    """Return a city-level place name and whether the name was newly fetched."""
    key = f"{lat:.1f},{lng:.1f}"
    if key in cache:
        return cache[key], False

    url = "https://nominatim.openstreetmap.org/reverse"
    params = {"lat": lat, "lon": lng, "format": "jsonv2", "zoom": 8}
    headers = {"User-Agent": "PersonalTravelTimeline/1.0 (https://localhost)"}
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
    """Select spaced candidate locations and resolve unique city stop names."""
    cache = load_city_cache()
    candidate_indices = [0]
    for i in range(1, len(points)):
        _, lat, lng = points[i]
        too_close = any(
            haversine_km(lat, lng, points[ci][1], points[ci][2]) < MIN_CITY_DIST_KM
            for ci in candidate_indices
        )
        if not too_close:
            candidate_indices.append(i)

    if len(candidate_indices) > MAX_CITY_LOOKUPS:
        step = len(candidate_indices) / MAX_CITY_LOOKUPS
        candidate_indices = [candidate_indices[int(i * step)] for i in range(MAX_CITY_LOOKUPS)]

    log(f"Resolving {len(candidate_indices)} major city names...")
    stops = []
    seen_names = set()
    for n, idx in enumerate(candidate_indices, 1):
        dt, lat, lng = points[idx]
        name, fetched = get_city_name(lat, lng, cache)
        log(f"  [{n}/{len(candidate_indices)}] {dt} -> {name or '(unknown)'}")
        if name and name not in seen_names:
            seen_names.add(name)
            stops.append({"idx": idx, "name": name, "lat": lat, "lng": lng, "date": dt})
        if fetched:
            if n % 5 == 0:
                save_city_cache(cache)
            time.sleep(1.05)

    save_city_cache(cache)
    log(f"Labeled {len(stops)} unique cities.")
    return stops

# =====================================================================
#                   UNIFIED BASEMAP TILE STITCHER
# =====================================================================
def fetch_basemap(lats, lngs, z):
    """Download, cache, and stitch a basemap covering the supplied route."""
    if MAP_STYLE == "satellite":
        tile_url = (
            "https://server.arcgisonline.com/ArcGIS/rest/services/"
            "World_Imagery/MapServer/tile/{z}/{y}/{x}"
        )
        cache_dir = f"tile_cache_esri_z{z}"
        ext = "jpg"
        bg = (12, 18, 28)
        attribution = "Imagery: Esri, Maxar, Earthstar Geographics"
    else:
        tile_url = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
        cache_dir = f"tile_cache_osm_z{z}"
        ext = "png"
        bg = (240, 240, 240)
        attribution = "© OpenStreetMap contributors"

    os.makedirs(cache_dir, exist_ok=True)
    min_lat, max_lat = min(lats), max(lats)
    min_lng, max_lng = min(lngs), max(lngs)

    lat_pad = max((max_lat - min_lat) * 0.28, 0.28)
    lng_pad = max((max_lng - min_lng) * 0.28, 0.28)

    x1, y1 = latlng_to_world_px(max_lat + lat_pad, min_lng - lng_pad, z)
    x2, y2 = latlng_to_world_px(min_lat - lat_pad, max_lng + lng_pad, z)

    tx_min, tx_max = int(x1 // 256), int(x2 // 256)
    ty_min, ty_max = int(y1 // 256), int(y2 // 256)

    cols = tx_max - tx_min + 1
    rows = ty_max - ty_min + 1
    total = cols * rows
    log(f"Loading/downloading {total} {MAP_STYLE.upper()} tiles at zoom {z}...")

    canvas = Image.new("RGB", (cols * 256, rows * 256), bg)
    headers = {"User-Agent": "TravelTimeline2026/1.2"}
    count = 0

    for ty in range(ty_min, ty_max + 1):
        for tx in range(tx_min, tx_max + 1):
            count += 1
            cache_path = os.path.join(cache_dir, f"{z}_{tx}_{ty}.{ext}")
            if os.path.exists(cache_path):
                tile = Image.open(cache_path).convert("RGB")
            else:
                url = tile_url.format(z=z, x=tx, y=ty)
                try:
                    r = requests.get(url, headers=headers, timeout=15)
                    if r.status_code == 200:
                        with open(cache_path, "wb") as tf:
                            tf.write(r.content)
                        tile = Image.open(io.BytesIO(r.content)).convert("RGB")
                    else:
                        tile = Image.new("RGB", (256, 256), bg)
                except Exception:
                    tile = Image.new("RGB", (256, 256), bg)
            canvas.paste(tile, ((tx - tx_min) * 256, (ty - ty_min) * 256))
            if count % 25 == 0 or count == total:
                log(f"  Tiles ready: {count}/{total}")

    arr = np.array(canvas, dtype=np.float32)
    if MAP_STYLE == "satellite":
        if MAP_THEME == "dark":
            # Cinematic dark grade matching Esri World Imagery styling
            arr = (arr - 128.0) * 1.10 + 128.0
            arr = arr * 0.62
            arr[:, :, 2] = np.clip(arr[:, :, 2] * 1.08, 0, 255)
        else:
            arr = np.clip(arr * 1.05 + 12, 0, 255)
    else:
        if MAP_THEME == "dark":
            arr = (255.0 - arr) * 0.74
            # Stronger contrast boost so OSM state borders stay crisp after inversion
            arr = (arr - 128.0) * 1.22 + 128.0
        else:
            arr = arr * 0.96

    basemap_img = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), "RGB")

    # Overlay Esri's transparent state/country boundary reference layer on satellite maps
    if MAP_STYLE == "satellite" and ENABLE_BORDERS:
        border_url = (
            "https://server.arcgisonline.com/ArcGIS/rest/services/"
            "Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}"
        )
        b_cache_dir = f"tile_cache_esri_borders_z{z}"
        os.makedirs(b_cache_dir, exist_ok=True)
        log(f"Overlaying {total} Esri state/country boundary tiles...")
        base_rgba = basemap_img.convert("RGBA")
        b_count = 0
        for ty in range(ty_min, ty_max + 1):
            for tx in range(tx_min, tx_max + 1):
                b_count += 1
                b_path = os.path.join(b_cache_dir, f"{z}_{tx}_{ty}.png")
                b_tile = None
                if os.path.exists(b_path):
                    b_tile = Image.open(b_path).convert("RGBA")
                else:
                    try:
                        r = requests.get(border_url.format(z=z, x=tx, y=ty), headers=headers, timeout=15)
                        if r.status_code == 200:
                            with open(b_path, "wb") as tf:
                                tf.write(r.content)
                            b_tile = Image.open(io.BytesIO(r.content)).convert("RGBA")
                    except Exception:
                        pass
                if b_tile is not None:
                    base_rgba.alpha_composite(b_tile, ((tx - tx_min) * 256, (ty - ty_min) * 256))
                if b_count % 25 == 0 or b_count == total:
                    log(f"  Border tiles ready: {b_count}/{total}")
        basemap_img = base_rgba.convert("RGB")

    return basemap_img, tx_min * 256, ty_min * 256, attribution

# =====================================================================
#                     3D SPINNING GLOBE INTRO
# =====================================================================
def render_globe_intro(
    proc, target_lat, target_lng, frames, font_badge, text_main,
    badge_fill, badge_outline, year_label, fade_target_img=None,
):
    """Render and pipe the optional 3D spinning globe frames to FFmpeg."""
    if frames <= 0:
        return 0

    texture_path = GLOBE_TEXTURE_SAT if MAP_STYLE == "satellite" else GLOBE_TEXTURE_OSM

    if not os.path.exists(texture_path):
        log(f"'{texture_path}' not found locally. Attempting fallback download...")
        url = "https://upload.wikimedia.org/wikipedia/commons/thumb/8/83/Equirectangular_projection_SW.jpg/2048px-Equirectangular_projection_SW.jpg"
        try:
            r = requests.get(url, headers={"User-Agent": "TravelTimeline2026/1.2"}, timeout=20)
            if r.status_code == 200:
                with open(texture_path, "wb") as f:
                    f.write(r.content)
                log(f"  Downloaded fallback texture to {texture_path}.")
            else:
                log(f"  Download returned HTTP {r.status_code}; skipping globe intro and continuing.")
                return 0
        except Exception as e:
            log(f"  Could not download globe texture ({e}); skipping globe intro and continuing.")
            return 0

    if not os.path.exists(texture_path):
        log(f"  Missing '{texture_path}'; skipping globe intro and continuing.")
        return 0

    try:
        world_img = Image.open(texture_path).convert("RGB")
        world_arr = np.array(world_img, dtype=np.float32)
        if MAP_STYLE == "osm" and MAP_THEME == "dark":
            world_arr = (255.0 - world_arr) * 0.78
        elif MAP_STYLE == "satellite" and MAP_THEME == "dark":
            world_arr = world_arr * 0.85
        world = np.clip(world_arr, 0, 255).astype(np.uint8)
    except Exception as e:
        log(f"  Could not open '{texture_path}' ({e}); skipping globe intro and continuing.")
        return 0

    log(f"Rendering {frames} spinning 3D globe intro frames using '{texture_path}'...")
    wh, ww, _ = world.shape

    yy, xx = np.mgrid[0:HEIGHT, 0:WIDTH]
    nx = (xx - WIDTH / 2) / (WIDTH * 0.42)
    ny = (yy - HEIGHT / 2) / (WIDTH * 0.42)

    bg_space = (6, 8, 14)
    fade_start = max(frames - GLOBE_CROSSFADE_FRAMES, 0)
    target_rgb = fade_target_img.convert("RGB") if fade_target_img is not None else None

    written = 0
    for i in range(frames):
        t = i / max(frames - 1, 1)
        ease = ease_out_cubic(t)

        lon0 = math.radians(target_lng - 75 * (1 - ease))
        lat0 = math.radians(target_lat * ease)
        zoom = 1.0 + 1.85 * (t ** 3)

        gx = nx / zoom
        gy = ny / zoom
        r2 = gx * gx + gy * gy
        mask = r2 <= 1.0
        gz = np.zeros_like(r2)
        gz[mask] = np.sqrt(1.0 - r2[mask])

        lat = np.arcsin(np.clip(gz * math.sin(lat0) - gy * math.cos(lat0), -1.0, 1.0))
        lon = lon0 + np.arctan2(gx, gz * math.cos(lat0) + gy * math.sin(lat0))

        u = ((lon / math.pi + 1.0) * 0.5 * (ww - 1)).astype(np.int32) % ww
        v = ((0.5 - lat / math.pi) * (wh - 1)).astype(np.int32).clip(0, wh - 1)

        img = np.zeros((HEIGHT, WIDTH, 3), dtype=np.uint8)
        img[:] = bg_space
        img[mask] = world[v[mask], u[mask]]

        # Soft atmospheric rim glow
        rim = np.exp(-((np.sqrt(r2) - 0.98) ** 2) / 0.004) * mask
        img[:, :, 1] = np.clip(img[:, :, 1] + rim * 65, 0, 255).astype(np.uint8)
        img[:, :, 2] = np.clip(img[:, :, 2] + rim * 125, 0, 255).astype(np.uint8)

        frame_rgb = Image.fromarray(img, "RGB")

        # Smooth cross-fade into the opening map frame
        if target_rgb is not None and i >= fade_start:
            blend_alpha = (i - fade_start + 1) / max(frames - fade_start, 1)
            frame_rgb = Image.blend(frame_rgb, target_rgb, ease_out_cubic(blend_alpha))

        frame = frame_rgb.convert("RGBA")

        # Separate transparent layer so the badge alpha-blends smoothly over the globe
        hud_bg = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        bg_draw = ImageDraw.Draw(hud_bg)
        badge_text = f"{year_label} Travel Timeline"
        bw = bg_draw.textlength(badge_text, font=font_badge) + 64
        bx0 = (WIDTH - bw) / 2
        bg_draw.rounded_rectangle((bx0, 105, bx0 + bw, 165), radius=30, fill=badge_fill, outline=badge_outline, width=2)

        frame = Image.alpha_composite(frame, hud_bg)
        hud = ImageDraw.Draw(frame)
        hud.text((WIDTH / 2, 135), badge_text, font=font_badge, fill=text_main, anchor="mm")

        proc.stdin.write(frame.convert("RGB").tobytes())
        written += 1

    return written

# =====================================================================
#                     DRAWING HELPERS
# =====================================================================
def make_vignette(w, h):
    """Create a theme-aware edge vignette overlay."""
    y, x = np.ogrid[:h, :w]
    cy, cx = h / 2, w / 2
    dist = np.sqrt(((x - cx) / (w * 0.65)) ** 2 + ((y - cy) / (h * 0.60)) ** 2)
    if MAP_THEME == "dark":
        alpha = np.clip((dist - 0.55) * 200, 0, 150).astype(np.uint8)
        rgb = (6, 8, 14)
    else:
        alpha = np.clip((dist - 0.62) * 110, 0, 65).astype(np.uint8)
        rgb = (240, 244, 248)
    vig = np.zeros((h, w, 4), dtype=np.uint8)
    vig[:, :, 0], vig[:, :, 1], vig[:, :, 2] = rgb
    vig[:, :, 3] = alpha
    return Image.fromarray(vig, "RGBA")

def apply_film_grain(frame_rgb, strength=FILM_GRAIN_STRENGTH):
    """Apply subtle film grain to reduce dark-mode ocean color banding."""
    arr = np.array(frame_rgb, dtype=np.float32)
    noise = np.random.normal(0.0, strength, arr.shape[:2])[:, :, None]
    return Image.fromarray(np.clip(arr + noise, 0, 255).astype(np.uint8), "RGB")

def draw_dashed_arc(draw_obj, p1, p2, color, width=4, steps=26):
    """Draw a dashed curved flight arc between two screen coordinates."""
    x1, y1 = p1
    x2, y2 = p2
    mx, my = (x1 + x2) / 2, (y1 + y2) / 2
    dist = math.hypot(x2 - x1, y2 - y1)
    cx, cy = mx, my - dist * 0.22
    pts = []
    for k in range(steps + 1):
        u = k / steps
        px = (1 - u) ** 2 * x1 + 2 * (1 - u) * u * cx + u ** 2 * x2
        py = (1 - u) ** 2 * y1 + 2 * (1 - u) * u * cy + u ** 2 * y2
        pts.append((px, py))
    for k in range(0, len(pts) - 1, 2):
        draw_obj.line([pts[k], pts[k + 1]], fill=color, width=width)

# =====================================================================
#                           MAIN RENDER
# =====================================================================
def build_argument_parser():
    """Create command-line options for a travel-timeline run."""
    parser = argparse.ArgumentParser(
        description="Generate an animated, cinematic travel-timeline video.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--input", default=INPUT_JSON, help="Timeline JSON input file")
    parser.add_argument("--year", default=YEAR_FILTER, help="Year to include, or \"all\" for every year")
    parser.add_argument("--style", "--map-style", dest="map_style", choices=("satellite", "osm"), default=MAP_STYLE)
    parser.add_argument("--theme", "--map-theme", dest="map_theme", choices=("dark", "light"), default=MAP_THEME)
    parser.add_argument("--no-borders", action="store_true", help="Disable Esri state/country boundary overlay in satellite mode")
    parser.add_argument("--state-glow-strength", type=float, default=STATE_GLOW_STRENGTH, help="Visited region glow strength (0.7 - 1.8)")
    parser.add_argument("--min-trip-km", type=float, default=MIN_TRIP_KM, help="Minimum distance from home to count as a trip (0 = keep all)")
    parser.add_argument("--audio", default=AUDIO_PATH, help="Optional background music file (mp3/wav/m4a)")
    parser.add_argument("--output-mp4", help="MP4 output path")
    parser.add_argument("--output-zip", help="ZIP output path")
    parser.add_argument("--width", type=int, default=WIDTH)
    parser.add_argument("--height", type=int, default=HEIGHT)
    parser.add_argument("--fps", type=int, default=FPS)
    parser.add_argument("--travel-sec", type=float, default=TRAVEL_SEC)
    parser.add_argument("--zoom-out-sec", type=float, default=ZOOM_OUT_SEC)
    parser.add_argument("--summary-sec", type=float, default=SUMMARY_SEC, help="Duration of final destination summary card (min 3.0s if > 0, 0 = disable)")
    parser.add_argument("--globe-sec", type=float, default=GLOBE_INTRO_SEC)
    parser.add_argument("--no-globe", action="store_true")
    parser.add_argument("--tile-zoom", type=int, choices=range(1, 20), default=TILE_ZOOM)
    return parser


def configure_runtime(args):
    """Apply command-line options to the module-level run configuration."""
    global INPUT_JSON, YEAR_FILTER, MAP_STYLE, MAP_THEME, AUDIO_PATH, MIN_TRIP_KM
    global ENABLE_BORDERS, STATE_GLOW_STRENGTH
    global ENABLE_GLOBE_INTRO, GLOBE_INTRO_SEC
    global OUTPUT_MP4, OUTPUT_ZIP, WIDTH, HEIGHT, FPS
    global TRAVEL_SEC, ZOOM_OUT_SEC, SUMMARY_SEC, GLOBE_FRAMES
    global TRAVEL_FRAMES, ZOOM_OUT_FRAMES, SUMMARY_FRAMES, TOTAL_FRAMES, TILE_ZOOM

    INPUT_JSON = args.input
    YEAR_FILTER = "" if args.year.lower() == "all" else args.year
    MAP_STYLE = args.map_style
    MAP_THEME = args.map_theme
    ENABLE_BORDERS = not args.no_borders
    STATE_GLOW_STRENGTH = args.state_glow_strength
    MIN_TRIP_KM = args.min_trip_km
    AUDIO_PATH = args.audio
    ENABLE_GLOBE_INTRO = not args.no_globe
    GLOBE_INTRO_SEC = args.globe_sec
    WIDTH = args.width
    HEIGHT = args.height
    FPS = args.fps
    TRAVEL_SEC = args.travel_sec
    ZOOM_OUT_SEC = args.zoom_out_sec
    SUMMARY_SEC = args.summary_sec
    if 0 < SUMMARY_SEC < 3.0:
        log(f"Raising --summary-sec from {SUMMARY_SEC}s to minimum 3.0s so the summary card stays readable.")
        SUMMARY_SEC = 3.0
    TILE_ZOOM = args.tile_zoom

    if WIDTH <= 0 or HEIGHT <= 0 or FPS <= 0:
        raise ValueError("Width, height, and FPS must be greater than zero.")
    if WIDTH % 2 != 0 or HEIGHT % 2 != 0:
        raise ValueError("Width and height must be even for yuv420p video.")
    if TRAVEL_SEC < 0 or ZOOM_OUT_SEC < 0 or SUMMARY_SEC < 0 or GLOBE_INTRO_SEC < 0:
        raise ValueError("Animation durations must be zero or greater.")
    if MIN_TRIP_KM < 0:
        raise ValueError("--min-trip-km must be zero or greater.")

    year_name = YEAR_FILTER or "all"
    OUTPUT_MP4 = args.output_mp4 or f"travel_timeline_{year_name}_{MAP_STYLE}_{MAP_THEME}.mp4"
    OUTPUT_ZIP = args.output_zip or f"travel_timeline_{year_name}_{MAP_STYLE}_{MAP_THEME}.zip"

    GLOBE_FRAMES = round(FPS * GLOBE_INTRO_SEC) if ENABLE_GLOBE_INTRO else 0
    TRAVEL_FRAMES = round(FPS * TRAVEL_SEC)
    ZOOM_OUT_FRAMES = round(FPS * ZOOM_OUT_SEC)
    SUMMARY_FRAMES = round(FPS * SUMMARY_SEC)
    TOTAL_FRAMES = GLOBE_FRAMES + TRAVEL_FRAMES + ZOOM_OUT_FRAMES + SUMMARY_FRAMES
    if TOTAL_FRAMES <= 0:
        raise ValueError("Total video duration must be greater than zero.")


def main(argv=None):
    """Parse run options, render the travel timeline, and write outputs."""
    args = build_argument_parser().parse_args(argv)
    configure_runtime(args)
    year_label = YEAR_FILTER or "All-Time"
    log(f"Starting Travel Timeline ({MAP_STYLE.upper()} | {MAP_THEME.upper()} | {year_label} | min-trip: {MIN_TRIP_KM:.0f} km)...")
    if shutil.which("ffmpeg") is None:
        raise RuntimeError("FFmpeg not found in PATH. Install with: winget install Gyan.FFmpeg")

    points = load_points()
    log(f"Loaded {len(points)} privacy-filtered points.")

    stops = extract_city_stops(points)

    dates = [p[0] for p in points]
    lats = [p[1] for p in points]
    lngs = [p[2] for p in points]

    seg_km = [0.0]
    cum_km = [0.0]
    for i in range(1, len(points)):
        d = haversine_km(lats[i - 1], lngs[i - 1], lats[i], lngs[i])
        seg_km.append(d)
        cum_km.append(cum_km[-1] + d)
    total_km = cum_km[-1]
    log(f"Total distance calculated: {total_km:,.1f} km")

    basemap, origin_x, origin_y, attribution = fetch_basemap(lats, lngs, TILE_ZOOM)
    map_pts = []
    for lat, lng in zip(lats, lngs):
        wx, wy = latlng_to_world_px(lat, lng, TILE_ZOOM)
        map_pts.append((wx - origin_x, wy - origin_y))

    for s in stops:
        wx, wy = latlng_to_world_px(s["lat"], s["lng"], TILE_ZOOM)
        s["mx"] = wx - origin_x
        s["my"] = wy - origin_y

    colors = [ROUTE_COLORS[(int(dt[5:7]) - 1) % len(ROUTE_COLORS)] if len(dt) >= 7 else ROUTE_COLORS[0] for dt in dates]

    xs = [p[0] for p in map_pts]
    ys = [p[1] for p in map_pts]
    full_cx = (min(xs) + max(xs)) / 2
    full_cy = (min(ys) + max(ys)) / 2
    full_span_x = max(max(xs) - min(xs), 200)
    full_span_y = max(max(ys) - min(ys), 200)
    full_scale = min((WIDTH * 0.78) / full_span_x, (HEIGHT * 0.60) / full_span_y)

    font_badge = load_font(30, bold=True)
    font_km = load_font(96, bold=True)
    font_date = load_font(34, bold=False)
    font_city = load_font(26, bold=True)
    font_region = load_font(46, bold=True, serif=True)
    font_region_sm = load_font(36, bold=True, serif=True)
    font_sub = load_font(22, bold=False)
    font_sum_title = load_font(44, bold=True, serif=True)
    font_sum_row = load_font(26, bold=True)
    font_sum_date = load_font(24, bold=False)

    vignette = make_vignette(WIDTH, HEIGHT)

    # Always use high-contrast light text on dark mode OR satellite imagery
    if MAP_THEME == "dark" or MAP_STYLE == "satellite":
        text_main = (255, 255, 255, 255)
        text_sub = (255, 214, 112, 255)
        text_range = (230, 235, 245, 245)
        text_attr = (210, 215, 225, 200)
        outline_col = (0, 0, 0, 235)
        badge_fill = (10, 14, 22, 95)        # ~37% transparent smoked glass (try 65-120)
        badge_outline = (255, 255, 255, 55)  # Subtle translucent border
        summary_fill = (10, 14, 22, 145)     # Slightly denser smoked glass for summary readability
        dot_outer = (255, 238, 130, min(int(55 * GLOW_INTENSITY), 200))
        dot_mid = (255, 245, 175, min(int(155 * GLOW_INTENSITY), 255))
        dot_core = (255, 255, 255, 255)
        pin_fill = (255, 255, 255, 255)
        pin_outline = (0, 0, 0, 220)
        state_glow_rgb = (255, 209, 102)
    else:
        # Use dark text only on bright light-mode OpenStreetMap tiles
        text_main = (18, 24, 38, 255)
        text_sub = (185, 80, 0, 255)
        text_range = (35, 45, 65, 235)
        text_attr = (70, 80, 95, 210)
        outline_col = (255, 255, 255, 235)
        badge_fill = (255, 255, 255, 115)    # ~45% transparent frosted white glass
        badge_outline = (20, 30, 48, 40)
        summary_fill = (255, 255, 255, 165)
        dot_outer = (255, 120, 0, min(int(70 * GLOW_INTENSITY), 200))
        dot_mid = (255, 180, 0, min(int(190 * GLOW_INTENSITY), 255))
        dot_core = (255, 255, 255, 255)
        pin_fill = (20, 30, 48, 255)
        pin_outline = (255, 255, 255, 230)
        state_glow_rgb = (255, 140, 0)

    a_outer = min(int(48 * GLOW_INTENSITY), 200)
    a_mid = min(int(115 * GLOW_INTENSITY), 255)

    use_audio = bool(AUDIO_PATH and os.path.exists(AUDIO_PATH))
    if AUDIO_PATH and not use_audio:
        log(f"Warning: Audio file '{AUDIO_PATH}' not found; continuing without audio.")

    total_dur_sec = TOTAL_FRAMES / FPS
    fade_out_start = max(total_dur_sec - 2.0, 0.0)

    ffmpeg_cmd = [
        "ffmpeg", "-y",
        "-f", "rawvideo", "-vcodec", "rawvideo",
        "-s", f"{WIDTH}x{HEIGHT}", "-pix_fmt", "rgb24",
        "-r", str(FPS), "-i", "-",
    ]
    if use_audio:
        ffmpeg_cmd.extend([
            "-i", AUDIO_PATH,
            "-af", f"afade=t=out:st={fade_out_start:.2f}:d=2.0",
            "-c:a", "aac", "-b:a", "192k", "-shortest",
        ])
    ffmpeg_cmd.extend([
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-crf", "19", "-preset", "medium",
        OUTPUT_MP4,
    ])
    log("Starting FFmpeg encoding...")
    proc = subprocess.Popen(ffmpeg_cmd, stdin=subprocess.PIPE)

    # Opening map frame for smooth globe-to-map cross-fade
    init_cam_x, init_cam_y = map_pts[0]
    init_cam_scale = full_scale * 1.45
    hw0 = (WIDTH / 2) / init_cam_scale
    hh0 = (HEIGHT / 2) / init_cam_scale
    opening_map = basemap.crop((init_cam_x - hw0, init_cam_y - hh0, init_cam_x + hw0, init_cam_y + hh0))
    opening_map = Image.alpha_composite(
        opening_map.resize((WIDTH, HEIGHT), Image.Resampling.BILINEAR).convert("RGBA"),
        vignette,
    ).convert("RGB")

    # 1. Optional 3D Spinning Globe Intro (with smooth cross-fade into the map)
    globe_frames = render_globe_intro(
        proc, lats[0], lngs[0], GLOBE_FRAMES,
        font_badge, text_main, badge_fill, badge_outline, year_label,
        fade_target_img=opening_map,
    )
    total_frames = globe_frames + TRAVEL_FRAMES + ZOOM_OUT_FRAMES + SUMMARY_FRAMES

    cam_x, cam_y = init_cam_x, init_cam_y
    cam_scale = init_cam_scale

    def fmt_date(d):
        try:
            return datetime.strptime(d, "%Y-%m-%d").strftime("%d %b %Y").upper()
        except Exception:
            return d

    def draw_text_with_outline(draw_obj, xy, text, font, fill, outline=outline_col, anchor="mm"):
        x, y = xy
        for dx, dy in ((-2, 0), (2, 0), (0, -2), (0, 2)):
            draw_obj.text((x + dx, y + dy), text, font=font, fill=outline, anchor=anchor)
        draw_obj.text((x, y), text, font=font, fill=fill, anchor=anchor)

    active_region = stops[0]["name"] if stops else year_label
    active_region_date = stops[0]["date"] if stops else dates[0]
    map_total_frames = TRAVEL_FRAMES + ZOOM_OUT_FRAMES
    final_map_frame = None

    # 2. Main Map Animation + Zoom Out
    for frame_idx in range(map_total_frames):
        if frame_idx < TRAVEL_FRAMES:
            t = frame_idx / max(TRAVEL_FRAMES - 1, 1)
            fpos = t * (len(map_pts) - 1)
            idx = int(fpos)
            frac = fpos - idx
            if idx >= len(map_pts) - 1:
                idx = len(map_pts) - 2
                frac = 1.0

            ax, ay = map_pts[idx]
            bx, by = map_pts[idx + 1]
            dot_x = ax + (bx - ax) * frac
            dot_y = ay + (by - ay) * frac
            cur_km = cum_km[idx] + (cum_km[idx + 1] - cum_km[idx]) * frac
            sub_label = fmt_date(dates[idx])

            for s in stops:
                if s["idx"] <= idx:
                    active_region = s["name"]
                    active_region_date = s["date"]

            bottom_title = f"{active_region}  •  {fmt_date(active_region_date)}"

            # Velocity-aware auto-zoom: closer for local loops, wider for long hops/flights
            hop_km = seg_km[idx + 1]
            if hop_km > FLIGHT_JUMP_KM:
                zoom_mult = 0.98
            elif hop_km > 25:
                zoom_mult = 1.22
            else:
                zoom_mult = 1.48

            cam_x += (dot_x - cam_x) * 0.055
            cam_y += (dot_y - cam_y) * 0.055
            target_scale = full_scale * zoom_mult
            cam_scale += (target_scale - cam_scale) * 0.025
            visible_idx = idx
            zoom_done = False
        else:
            zt = (frame_idx - TRAVEL_FRAMES) / max(ZOOM_OUT_FRAMES - 1, 1)
            ease = ease_out_cubic(zt)
            dot_x, dot_y = map_pts[-1]
            cur_km = total_km
            sub_label = "TOTAL DISTANCE"
            bottom_title = f"{year_label} Overview"
            cam_x += (full_cx - cam_x) * max(ease * 0.16, 0.04)
            cam_y += (full_cy - cam_y) * max(ease * 0.16, 0.04)
            cam_scale += (full_scale - cam_scale) * max(ease * 0.16, 0.04)
            visible_idx = len(map_pts) - 1
            zoom_done = True

        half_w = (WIDTH / 2) / cam_scale
        half_h = (HEIGHT / 2) / cam_scale
        crop_box = (cam_x - half_w, cam_y - half_h, cam_x + half_w, cam_y + half_h)
        frame = basemap.crop(crop_box).resize((WIDTH, HEIGHT), Image.Resampling.BILINEAR).convert("RGBA")
        frame = Image.alpha_composite(frame, vignette)

        def to_screen(mx, my):
            return (
                (mx - cam_x) * cam_scale + WIDTH / 2,
                (my - cam_y) * cam_scale + HEIGHT / 2,
            )

        # Boosted ambient region/state glow + subtle glowing border ring
        if ENABLE_STATE_GLOW:
            glow_layer = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
            g_draw = ImageDraw.Draw(glow_layer)
            for s in stops:
                if s["idx"] <= visible_idx or zoom_done:
                    gx, gy = to_screen(s["mx"], s["my"])
                    if -STATE_GLOW_RADIUS_PX <= gx <= WIDTH + STATE_GLOW_RADIUS_PX and -STATE_GLOW_RADIUS_PX <= gy <= HEIGHT + STATE_GLOW_RADIUS_PX:
                        fade_in = 1.0 if zoom_done else ease_out_cubic(min(max((visible_idx - s["idx"]) / 24.0, 0.0), 1.0))
                        for r_mult, alpha_base in ((1.0, 38), (0.65, 56), (0.35, 78)):
                            rr = STATE_GLOW_RADIUS_PX * r_mult
                            a_val = min(int(alpha_base * fade_in * STATE_GLOW_STRENGTH), 200)
                            g_draw.ellipse(
                                (gx - rr, gy - rr, gx + rr, gy + rr),
                                fill=(*state_glow_rgb, a_val)
                            )
                        # Crisp subtle border ring around the visited region glow
                        ring_r = STATE_GLOW_RADIUS_PX * 0.72
                        g_draw.ellipse(
                            (gx - ring_r, gy - ring_r, gx + ring_r, gy + ring_r),
                            outline=(*state_glow_rgb, min(int(120 * fade_in * STATE_GLOW_STRENGTH), 220)),
                            width=2
                        )
            frame = Image.alpha_composite(frame, glow_layer)

        overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        for i in range(visible_idx):
            p1 = to_screen(*map_pts[i])
            p2 = to_screen(*map_pts[i + 1])
            c = colors[i]
            # Hot comet-tail boost on the most recent segments
            age = visible_idx - i
            if not zoom_done and age <= COMET_TRAIL_SEGMENTS:
                heat = 1.0 - (age / COMET_TRAIL_SEGMENTS)
                c = tuple(min(int(ch + (255 - ch) * heat * 0.65), 255) for ch in c)
            if seg_km[i + 1] > FLIGHT_JUMP_KM:
                draw_dashed_arc(draw, p1, p2, (*c, a_mid), width=ROUTE_WIDTH_MID)
                draw_dashed_arc(draw, p1, p2, (*c, 255), width=ROUTE_WIDTH_CORE)
            else:
                draw.line([p1, p2], fill=(*c, a_outer), width=ROUTE_WIDTH_OUTER)
                draw.line([p1, p2], fill=(*c, a_mid), width=ROUTE_WIDTH_MID)
                draw.line([p1, p2], fill=(*c, 255), width=ROUTE_WIDTH_CORE)

        if not zoom_done and visible_idx < len(map_pts) - 1:
            p1 = to_screen(*map_pts[visible_idx])
            p2 = to_screen(dot_x, dot_y)
            c = colors[visible_idx]
            if seg_km[visible_idx + 1] > FLIGHT_JUMP_KM:
                draw_dashed_arc(draw, p1, p2, (*c, 255), width=ROUTE_WIDTH_CORE)
            else:
                draw.line([p1, p2], fill=(*c, a_outer), width=ROUTE_WIDTH_OUTER)
                draw.line([p1, p2], fill=(*c, a_mid), width=ROUTE_WIDTH_MID)
                draw.line([p1, p2], fill=(*c, 255), width=ROUTE_WIDTH_CORE)

        pulse = 1.0 + 0.14 * math.sin(frame_idx * DOT_PULSE_SPEED)
        sx, sy = to_screen(dot_x, dot_y)
        r_outer = 32 * pulse
        r_mid = 17 * pulse
        draw.ellipse((sx - r_outer, sy - r_outer, sx + r_outer, sy + r_outer), fill=dot_outer)
        draw.ellipse((sx - r_mid, sy - r_mid, sx + r_mid, sy + r_mid), fill=dot_mid)
        draw.ellipse((sx - 8, sy - 8, sx + 8, sy + 8), fill=dot_core)

        frame = Image.alpha_composite(frame, overlay)

        # Save clean final zoomed-out map frame as backdrop for the summary scene
        if frame_idx == map_total_frames - 1:
            final_map_frame = frame.copy()

        # Separate transparent layer so glassmorphic pills alpha-blend over the map
        hud_bg = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
        bg_draw = ImageDraw.Draw(hud_bg)

        badge_text = f"{year_label} Travel Timeline"
        bw = bg_draw.textlength(badge_text, font=font_badge) + 64
        bx0 = (WIDTH - bw) / 2
        bg_draw.rounded_rectangle((bx0, 105, bx0 + bw, 165), radius=30, fill=badge_fill, outline=badge_outline, width=2)

        # Top translucent glass pill behind km + date
        bg_draw.rounded_rectangle(
            (WIDTH / 2 - 280, 182, WIDTH / 2 + 280, 352),
            radius=32, fill=badge_fill, outline=badge_outline, width=2
        )

        # Bottom translucent glass pill behind active city + visit date + date range
        region_font = font_region
        if bg_draw.textlength(bottom_title, font=region_font) > 760:
            region_font = font_region_sm
        bottom_half_w = max(360, int(bg_draw.textlength(bottom_title, font=region_font) / 2) + 52)
        bg_draw.rounded_rectangle(
            (WIDTH / 2 - bottom_half_w, HEIGHT - 236, WIDTH / 2 + bottom_half_w, HEIGHT - 96),
            radius=30, fill=badge_fill, outline=badge_outline, width=2
        )

        frame = Image.alpha_composite(frame, hud_bg)
        hud = ImageDraw.Draw(frame)

        # Animated city arrival fade-in
        for s in stops:
            if s["idx"] <= visible_idx or zoom_done:
                lx, ly = to_screen(s["mx"], s["my"])
                if 60 <= lx <= WIDTH - 60 and 350 <= ly <= HEIGHT - 230:
                    if zoom_done:
                        alpha = 255
                    else:
                        progress = min(max((visible_idx - s["idx"]) / 18.0, 0.0), 1.0)
                        alpha = int(255 * ease_out_cubic(progress))
                    if alpha > 5:
                        pf = (*pin_fill[:3], alpha)
                        po = (*pin_outline[:3], alpha)
                        tm = (*text_main[:3], alpha)
                        oc = (*outline_col[:3], int(outline_col[3] * (alpha / 255.0)))
                        hud.ellipse((lx - 6, ly - 6, lx + 6, ly + 6), fill=pf, outline=po, width=2)
                        draw_text_with_outline(hud, (lx, ly - 24), s["name"], font_city, tm, outline=oc)

        hud.text((WIDTH / 2, 135), badge_text, font=font_badge, fill=text_main, anchor="mm")
        draw_text_with_outline(hud, (WIDTH / 2, 242), f"{cur_km:,.0f} km", font_km, text_main)
        draw_text_with_outline(hud, (WIDTH / 2, 316), sub_label, font_date, text_sub)
        draw_text_with_outline(hud, (WIDTH / 2, HEIGHT - 190), bottom_title, region_font, text_main)
        range_text = f"{fmt_date(dates[0])}  –  {fmt_date(dates[-1])}"
        draw_text_with_outline(hud, (WIDTH / 2, HEIGHT - 125), range_text, font_badge, text_range)
        hud.text((WIDTH / 2, HEIGHT - 72), attribution, font=font_sub, fill=text_attr, anchor="mm")

        out_rgb = frame.convert("RGB")
        if MAP_THEME == "dark" and ENABLE_FILM_GRAIN:
            out_rgb = apply_film_grain(out_rgb)
        proc.stdin.write(out_rgb.tobytes())

        if frame_idx % 90 == 0 or frame_idx == map_total_frames - 1:
            log(f"  Rendered frame {globe_frames + frame_idx + 1}/{total_frames}")

    # 3. Final Summary Scene (Destinations + Dates over semi-transparent map backdrop)
    if SUMMARY_FRAMES > 0 and final_map_frame is not None and stops:
        log(f"Rendering {SUMMARY_FRAMES} summary card frames...")
        max_rows_single = 14
        use_two_cols = len(stops) > max_rows_single
        row_h = 54 if not use_two_cols else 48
        display_stops = stops[:28]  # Keep card cleanly legible inside 1920px height
        rows_count = math.ceil(len(display_stops) / 2) if use_two_cols else len(display_stops)

        card_w = 940 if use_two_cols else 780
        card_h = 220 + rows_count * row_h
        card_x0 = (WIDTH - card_w) // 2
        card_y0 = (HEIGHT - card_h) // 2

        fade_frames = min(18, SUMMARY_FRAMES)
        for sf in range(SUMMARY_FRAMES):
            a_scale = ease_out_cubic(min((sf + 1) / fade_frames, 1.0)) if sf < fade_frames else 1.0
            card_layer = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
            cd = ImageDraw.Draw(card_layer)

            fill_col = (*summary_fill[:3], int(summary_fill[3] * a_scale))
            out_col = (*badge_outline[:3], int(badge_outline[3] * a_scale))
            cd.rounded_rectangle(
                (card_x0, card_y0, card_x0 + card_w, card_y0 + card_h),
                radius=34, fill=fill_col, outline=out_col, width=2
            )

            t_main_a = (*text_main[:3], int(255 * a_scale))
            t_sub_a = (*text_sub[:3], int(255 * a_scale))
            t_range_a = (*text_range[:3], int(240 * a_scale))

            cd.text(
                (WIDTH / 2, card_y0 + 62),
                f"{year_label} Destinations",
                font=font_sum_title, fill=t_main_a, anchor="mm"
            )
            cd.text(
                (WIDTH / 2, card_y0 + 112),
                f"{fmt_date(dates[0])}  –  {fmt_date(dates[-1])}   •   {total_km:,.0f} km",
                font=font_sum_date, fill=t_sub_a, anchor="mm"
            )
            div_y = card_y0 + 148
            cd.line((card_x0 + 48, div_y, card_x0 + card_w - 48, div_y), fill=out_col, width=2)

            for idx_s, s in enumerate(display_stops):
                if use_two_cols:
                    col = idx_s // rows_count
                    row = idx_s % rows_count
                    col_x = card_x0 + 48 + col * (card_w // 2 - 16)
                    date_x = col_x + (card_w // 2 - 96)
                else:
                    col_x = card_x0 + 56
                    date_x = card_x0 + card_w - 56
                    row = idx_s

                ry = card_y0 + 188 + row * row_h
                cd.text((col_x, ry), s["name"], font=font_sum_row, fill=t_main_a, anchor="lm")
                cd.text((date_x, ry), fmt_date(s["date"]), font=font_sum_date, fill=t_range_a, anchor="rm")

            composed = Image.alpha_composite(final_map_frame, card_layer)
            out_rgb = composed.convert("RGB")
            if MAP_THEME == "dark" and ENABLE_FILM_GRAIN:
                out_rgb = apply_film_grain(out_rgb)
            proc.stdin.write(out_rgb.tobytes())

    proc.stdin.close()
    ffmpeg_exit_code = proc.wait()
    if ffmpeg_exit_code != 0:
        raise RuntimeError(f"FFmpeg exited with status {ffmpeg_exit_code} while encoding '{OUTPUT_MP4}'.")

    with zipfile.ZipFile(OUTPUT_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(OUTPUT_MP4)

    log(f"\nDone!\nVideo: {OUTPUT_MP4}\nZIP:   {OUTPUT_ZIP}")


if __name__ == "__main__":
    main()
