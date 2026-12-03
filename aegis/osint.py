"""Live public data (OSINT) - v1.2 "Global Watch".

AEGIS watches the sky as well as networks now, using PUBLIC data
that anyone can fetch for free:

- OpenSky Network (https://opensky-network.org): live aircraft
  positions from ADS-B transponders. No API key is needed for basic
  use. The public API is rate-limited for anonymous users, so this
  client caches results for at least 60 seconds and never hammers it.
- USGS earthquake feed: public list of recent earthquakes, no key.

HONEST LIMITS (read before trusting this module):
- ADS-B only shows COOPERATIVE aircraft: planes with their
  transponder switched ON. A military jet, a stealth aircraft, or a
  drone with its transponder OFF is INVISIBLE here.
- Real military / civil radar data is NOT public. AEGIS does not
  have it, and no public download can give it to you. "Nearby radars"
  in real life means national air-traffic and military radar, which
  only governments operate.
- AEGIS can NEVER shoot down, force down, or physically stop an
  aircraft. When it finds a threat it alerts the aviation
  authorities (air-traffic control) with evidence, and THEY act.
- Live data needs internet access and the public API to be up. When
  the API cannot be reached, this module says so clearly and falls
  back to clearly-marked SAMPLE data - it never pretends sample data
  is live.

Defensive only. No keys, no passwords, no hacking, no weapons.
Standard library only (urllib, json, time).
"""

import json
import time
import urllib.error
import urllib.request

# Default watch region: southern Pakistan (Sindh / Balochistan coast).
# (latitude min, longitude min, latitude max, longitude max)
DEFAULT_BBOX = (24.0, 66.0, 28.0, 71.0)

OPENSKY_URL = "https://opensky-network.org/api/states/all"
USGS_URL = ("https://earthquake.usgs.gov/earthquakes/feed/v1.0/"
            "summary/2.5_day.geojson")

# OpenSky anonymous users are rate-limited, so cache aggressively.
CACHE_TTL_SECONDS = 60

# --- Threat-rule thresholds ----------------------------------------------
# Squawk codes are real, public aviation emergency codes (ICAO):
#   7500 = unlawful interference (hijack), 7700 = general emergency,
#   7600 = radio failure. They are set by the PILOT, not by us.
SQUAWK_HIJACK = "7500"
SQUAWK_EMERGENCY = "7700"
SQUAWK_RADIO_FAILURE = "7600"

# "No callsign, low and fast": a plane that hides its identity while
# flying low and fast is worth a closer look. Thresholds are
# deliberately conservative so normal traffic is not flagged.
LOW_ALTITUDE_M = 3000        # below ~10,000 ft
HIGH_SPEED_MS = 200          # above ~390 knots
# A steep emergency descent: faster than -2000 ft/min (~ -10 m/s)
# while already low.
STEEP_DESCENT_MS = -10.0


def _clean_callsign(raw):
    """OpenSky callsigns are padded with spaces; strip them."""
    if raw is None:
        return ""
    return str(raw).strip()


def parse_state_vector(vector):
    """Parse one OpenSky state vector (a list) into a dict.

    OpenSky state vector layout (public API documentation):
      [0] icao24, [1] callsign, [2] origin country,
      [3] time_position, [4] last_contact, [5] longitude,
      [6] latitude, [7] baro altitude (m), [8] on_ground,
      [9] velocity (m/s), [10] true track (heading, deg),
      [11] vertical rate (m/s), [12] sensors, [13] geo altitude (m),
      [14] squawk, [15] spi, [16] position source, [17] category

    Missing values arrive as None. Barometric altitude may be None
    (then the geometric altitude is used as a fallback).
    """
    def get(i):
        return vector[i] if i < len(vector) else None

    baro = get(7)
    geo = get(13)
    altitude_m = baro if baro is not None else geo
    return {
        "icao24": get(0) or "",
        "callsign": _clean_callsign(get(1)),
        "origin_country": get(2) or "",
        "time_position": get(3),
        "last_contact": get(4),
        "longitude": get(5),
        "latitude": get(6),
        "altitude_m": altitude_m,
        "baro_altitude_m": baro,
        "geo_altitude_m": geo,
        "on_ground": bool(get(8)),
        "velocity_ms": get(9),
        "heading_deg": get(10),
        "vertical_rate_ms": get(11),
        "squawk": (str(get(14)).strip() if get(14) is not None else ""),
        "spi": bool(get(15)),
        "position_source": get(16),
        "category": get(17),
    }


# Sample aircraft for OFFLINE mode. These are invented examples in the
# shape of real OpenSky data. Every output that uses them says so.
SAMPLE_STATES_RAW = [
    # A normal airliner cruising over the region.
    ["06a3b7", "QTR8414 ", "Qatar", 1796305477, 1796305477,
     67.3877, 24.1373, 11887.2, False, 276.79, 90.64, 0, None,
     12504.42, "2146", False, 0],
    # A second normal airliner.
    ["06a081", "QTR8942 ", "Qatar", 1796305478, 1796305478,
     69.4515, 24.0905, 11887.2, False, 272.91, 92.48, 0, None,
     12489.18, "2126", False, 0],
    # A normal low cargo flight, on the ground at Karachi.
    ["7c6b21", "PIA203  ", "Pakistan", 1796305400, 1796305400,
     67.1608, 24.9065, 0, True, 0.0, 0.0, 0, None,
     30.0, "1200", False, 0],
]


class OpenSkyClient:
    """Fetches live aircraft states from the OpenSky public API.

    `fetcher` is an injectable function taking a URL and returning the
    raw response text. It exists so tests can run without the network:
    pass a fake fetcher that returns canned JSON, or one that raises
    to simulate the API being down. Production use passes None and
    the client uses urllib with a timeout.
    """

    def __init__(self, timeout=10, cache_ttl=CACHE_TTL_SECONDS,
                 fetcher=None):
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.fetcher = fetcher or self._default_fetcher
        self._cache = {}  # bbox tuple -> (fetched_at, states, live)

    def _default_fetcher(self, url):
        request = urllib.request.Request(
            url, headers={"User-Agent": "AEGIS-Guardian/1.2 (OSINT watch)"})
        with urllib.request.urlopen(request, timeout=self.timeout) as resp:
            return resp.read().decode("utf-8")

    def _fetch_live(self, bbox):
        """One live request. Returns (states, error)."""
        lamin, lomin, lamax, lomax = bbox
        url = ("%s?lamin=%s&lomin=%s&lamax=%s&lomax=%s" % (
            OPENSKY_URL, lamin, lomin, lamax, lomax))
        try:
            raw = self.fetcher(url)
            data = json.loads(raw)
            states = [parse_state_vector(v)
                      for v in data.get("states") or []]
            return states, None
        except Exception as exc:  # network down, bad JSON, rate limit...
            return None, str(exc)

    def fetch_states(self, bbox=DEFAULT_BBOX):
        """Fetch aircraft states for a bounding box.

        Returns (states, meta). `meta` always says whether the data
        is LIVE or OFFLINE SAMPLE, so no output can mistake one for
        the other:
          meta = {"live": bool, "source": str, "fetched_at": ...,
                  "error": str or None, "count": int}
        Results are cached per bounding box for `cache_ttl` seconds.
        """
        now = time.time()
        cached = self._cache.get(bbox)
        if cached and now - cached[0] < self.cache_ttl:
            return cached[1], cached[2]

        states, error = self._fetch_live(bbox)
        if states is None:
            # Live fetch failed: fall back to clearly-marked samples.
            states = [parse_state_vector(v) for v in SAMPLE_STATES_RAW]
            meta = {
                "live": False,
                "source": "opensky-offline-sample",
                "fetched_at": int(now),
                "error": error,
                "count": len(states),
                "note": ("Live data unavailable (%s) - using SAMPLE data. "
                         "This is NOT live air traffic." % error),
            }
        else:
            meta = {
                "live": True,
                "source": "opensky-live",
                "fetched_at": int(now),
                "error": None,
                "count": len(states),
                "note": "Live OpenSky ADS-B data.",
            }
        self._cache[bbox] = (now, states, meta)
        return states, meta


# --- No-fly zones -----------------------------------------------------------

class NoFlyZone:
    """A protected box of sky: name, lat/lon bounds, max altitude (ft)."""

    def __init__(self, name, lat_min, lat_max, lon_min, lon_max,
                 max_alt_ft):
        self.name = name
        self.lat_min = lat_min
        self.lat_max = lat_max
        self.lon_min = lon_min
        self.lon_max = lon_max
        self.max_alt_ft = max_alt_ft

    def contains(self, state):
        """True when the aircraft is inside the box and below the ceiling.

        An unknown altitude is treated as inside: better to flag and
        let a human check than to miss a low aircraft.
        """
        lat = state.get("latitude")
        lon = state.get("longitude")
        if lat is None or lon is None:
            return False
        if not (self.lat_min <= lat <= self.lat_max):
            return False
        if not (self.lon_min <= lon <= self.lon_max):
            return False
        alt_m = state.get("altitude_m")
        if alt_m is None:
            return True
        return alt_m <= self.max_alt_ft * 0.3048

    def to_dict(self):
        return {
            "name": self.name,
            "lat_min": self.lat_min, "lat_max": self.lat_max,
            "lon_min": self.lon_min, "lon_max": self.lon_max,
            "max_alt_ft": self.max_alt_ft,
        }


# --- Threat rules -----------------------------------------------------------

class ThreatRules:
    """Public, documented rules over one aircraft's live state.

    Each rule returns a finding dict:
        {"rule", "severity", "detail", "icao24", "callsign"}
    Severity: CRITICAL (act now), HIGH (act soon), MEDIUM (watch).
    These rules use only public data and public codes; they do not
    guess at hidden intent - a squawk code is set by the pilot.
    """

    @staticmethod
    def evaluate_aircraft(state, no_fly_zones=None):
        findings = []
        icao = state.get("icao24", "")
        callsign = state.get("callsign", "") or "(no callsign)"
        squawk = state.get("squawk", "")

        def finding(rule, severity, detail):
            findings.append({
                "rule": rule,
                "severity": severity,
                "detail": detail,
                "icao24": icao,
                "callsign": callsign,
            })

        # Squawk codes: real ICAO emergency codes, set by the pilot.
        if squawk == SQUAWK_HIJACK:
            finding("SQUAWK_HIJACK", "CRITICAL",
                    "Squawk 7500: unlawful interference (hijack) "
                    "declared by aircraft %s." % callsign)
        elif squawk == SQUAWK_EMERGENCY:
            finding("SQUAWK_EMERGENCY", "CRITICAL",
                    "Squawk 7700: general emergency declared by "
                    "aircraft %s." % callsign)
        elif squawk == SQUAWK_RADIO_FAILURE:
            finding("SQUAWK_RADIO_FAILURE", "HIGH",
                    "Squawk 7600: radio failure declared by aircraft %s."
                    % callsign)

        # Inside a protected zone, below its ceiling.
        for zone in (no_fly_zones or []):
            if zone.contains(state):
                alt = state.get("altitude_m")
                alt_text = ("%.0f m" % alt) if alt is not None \
                    else "unknown altitude"
                finding("NO_FLY_ZONE", "HIGH",
                        "Aircraft %s is inside no-fly zone '%s' at %s "
                        "(ceiling %d ft)."
                        % (callsign, zone.name, alt_text,
                           zone.max_alt_ft))

        # No identity, low and fast: worth a closer look.
        alt = state.get("altitude_m")
        vel = state.get("velocity_ms")
        if (not state.get("callsign")
                and alt is not None and alt < LOW_ALTITUDE_M
                and vel is not None and vel > HIGH_SPEED_MS):
            finding("NO_CALLSIGN_LOW_FAST", "HIGH",
                    "Aircraft %s has no callsign, flying low (%.0f m) "
                    "and fast (%.0f m/s)." % (icao, alt, vel))

        # Falling fast while already low: possible emergency - or a
        # hostile dive. Either way a human must look.
        vr = state.get("vertical_rate_ms")
        if (vr is not None and vr < STEEP_DESCENT_MS
                and alt is not None and alt < LOW_ALTITUDE_M):
            finding("STEEP_DESCENT", "HIGH",
                    "Aircraft %s descending steeply (%.1f m/s) at low "
                    "altitude (%.0f m)." % (callsign, vr, alt))

        return findings


# --- Public source registry -------------------------------------------------

class PublicSource:
    """One free public data source: name, URL, coverage, key needed?"""

    def __init__(self, name, url, covers, needs_key=False):
        self.name = name
        self.url = url
        self.covers = covers
        self.needs_key = needs_key
        self.status = "not-checked"  # live | unreachable | not-checked
        self.detail = ""

    def to_dict(self):
        return {
            "name": self.name,
            "url": self.url,
            "covers": self.covers,
            "needs_key": self.needs_key,
            "status": self.status,
            "detail": self.detail,
        }


class PublicSourceRegistry:
    """All public sources AEGIS can read, and whether each is live.

    `fetcher` is injectable (same idea as OpenSkyClient) so tests do
    not touch the network.
    """

    def __init__(self, fetcher=None):
        self.fetcher = fetcher or self._default_fetcher
        self.sources = [
            PublicSource(
                "OpenSky Network",
                OPENSKY_URL,
                "Live aircraft positions (ADS-B) worldwide; "
                "only aircraft with transponder ON are visible.",
                needs_key=False),
            PublicSource(
                "USGS Earthquake Feed",
                USGS_URL,
                "Earthquakes magnitude 2.5+ in the past day, worldwide.",
                needs_key=False),
        ]

    @staticmethod
    def _default_fetcher(url):
        request = urllib.request.Request(
            url, headers={"User-Agent": "AEGIS-Guardian/1.2 (OSINT watch)"})
        with urllib.request.urlopen(request, timeout=10) as resp:
            return resp.read().decode("utf-8")

    def check_all(self):
        """Probe every source once. Returns {name: status}."""
        results = {}
        for source in self.sources:
            try:
                raw = self.fetcher(source.url)
                data = json.loads(raw)
                if source.name == "OpenSky Network":
                    count = len(data.get("states") or [])
                    source.detail = "%d aircraft visible right now." % count
                else:
                    count = len(data.get("features") or [])
                    source.detail = "%d earthquakes in the past day." % count
                source.status = "live"
            except Exception as exc:
                source.status = "unreachable"
                source.detail = "Could not reach it: %s" % exc
            results[source.name] = source.status
        return results

    def to_list(self):
        return [s.to_dict() for s in self.sources]


# --- Region scan ------------------------------------------------------------

def scan_region(bbox=DEFAULT_BBOX, no_fly_zones=None, client=None):
    """Scan one region: fetch live states (or offline samples) and run
    the threat rules over every aircraft.

    Returns a dict ready for the watcher/guardian:
        {"live": bool, "source": str, "fetched_at": int,
         "aircraft_count": int, "findings": [...],
         "states": [...], "note": str}
    The `live` flag and `note` always say honestly whether the data
    is live or sample data.
    """
    client = client or OpenSkyClient()
    states, meta = client.fetch_states(bbox)
    findings = []
    for state in states:
        findings.extend(ThreatRules.evaluate_aircraft(state, no_fly_zones))
    return {
        "live": meta["live"],
        "source": meta["source"],
        "fetched_at": meta["fetched_at"],
        "aircraft_count": len(states),
        "findings": findings,
        "states": states,
        "note": meta["note"],
    }
