"""Simulated entities: the things AEGIS watches.

In v1.0 every entity is SIMULATED. A real deployment (v3+) would get
its data from real sensors: radar and RF detection for drones, process
monitors for software, telemetry for robots. The classes here carry
exactly the fields a real feed would carry, so the engine does not
need to change when real sensors arrive.

Rules:
- `controlled=True` means WE own or operate this system and may shut
  it down ourselves (simulated here).
- `controlled=False` means it belongs to someone else. AEGIS may only
  isolate its network links (simulated) and must send an evidence
  report to the owner or the authorities. It must never "hack" it.
"""

import hashlib


class Entity:
    """One thing being watched: an AI, an agent, a drone, a robot dog."""

    def __init__(self, entity_id, kind, location, controlled=False,
                 connections=None, controlled_connections=None,
                 cloud_accounts=None, fingerprint=None):
        self.id = entity_id
        self.kind = kind                      # e.g. "rogue_ai", "drone"
        self.location = location              # plain text, e.g. "Server room A"
        self.controlled = controlled          # True = we own/operate it
        self.connections = list(connections or [])  # IP addresses it talks to
        # IPs among `connections` that are on systems we control.
        self.controlled_connections = set(controlled_connections or [])
        self.cloud_accounts = list(cloud_accounts or [])
        # Fingerprint used by VERIFY to spot the same threat coming back.
        self.fingerprint = fingerprint or self._make_fingerprint()
        self.events = []      # scripted behaviour events (dicts)
        self.status = "ACTIVE"  # ACTIVE -> ISOLATED -> STOPPED
        self.armed = False

    def _make_fingerprint(self):
        digest = hashlib.sha256(self.id.encode("utf-8")).hexdigest()[:12]
        return {
            "process": "process-" + self.id.lower(),
            "file_hash": "sha256:" + digest,
            "behaviour": "behaviour-" + self.id.lower(),
        }

    def add_event(self, time_label, event_type, detail=""):
        """Add one behaviour event to this entity's script."""
        self.events.append({
            "time": time_label,
            "entity": self.id,
            "type": event_type,
            "detail": detail,
        })
        return self

    def __repr__(self):
        return "<%s %s (%s) %s>" % (self.kind, self.id, self.location, self.status)


class RogueAI(Entity):
    """A software AI that has gone wrong."""

    def __init__(self, entity_id, location="Data centre", controlled=True,
                 connections=None, controlled_connections=None,
                 cloud_accounts=None):
        super().__init__(entity_id, "rogue_ai", location, controlled,
                         connections, controlled_connections, cloud_accounts)


class Agent(Entity):
    """An autonomous software agent (a program that acts on its own)."""

    def __init__(self, entity_id, location="Data centre", controlled=True,
                 connections=None, controlled_connections=None,
                 cloud_accounts=None):
        super().__init__(entity_id, "agent", location, controlled,
                         connections, controlled_connections, cloud_accounts)


class Drone(Entity):
    """A flying machine. `armed=True` means it carries a weapon or payload.

    v1.3: `protocol_known` means the out-of-the-box engine knows this
    drone's control protocol (from public research and owned test
    units), so the protocol-takeover primitive applies. `autonomous`
    means it flies a pre-loaded mission without a link, so cutting
    its C2 server alone will not stop it.
    """

    def __init__(self, entity_id, location, controlled=False, armed=False,
                 connections=None, protocol_known=False, autonomous=False):
        super().__init__(entity_id, "drone", location, controlled, connections)
        self.armed = armed
        self.protocol_known = protocol_known
        self.autonomous = autonomous


class RobotDog(Entity):
    """A four-legged ground robot. `armed=True` means it carries a weapon.

    v1.3: `protocol_known` / `autonomous` mean the same as for Drone
    (see above) and are used by the out-of-the-box engine.
    """

    def __init__(self, entity_id, location, controlled=False, armed=False,
                 connections=None, protocol_known=False, autonomous=False):
        super().__init__(entity_id, "robot_dog", location, controlled, connections)
        self.armed = armed
        self.protocol_known = protocol_known
        self.autonomous = autonomous


class BenignDrone(Entity):
    """A normal delivery drone. Must NEVER trigger a shutdown.

    Its behaviour events are all harmless: navigate, deliver, return.
    """

    def __init__(self, entity_id, location, controlled=True, connections=None):
        super().__init__(entity_id, "benign_drone", location, controlled,
                         connections)


class Aircraft(Entity):
    """An aircraft seen on the public OpenSky ADS-B feed (v1.2).

    `controlled` is ALWAYS False: AEGIS never owns an aircraft and
    can never touch one. When this entity is a threat, the response
    is an alert + evidence report for the aviation authorities
    (air-traffic control). AEGIS cannot shoot down, force down, or
    physically stop any aircraft - only the authorities can act.

    Only COOPERATIVE aircraft appear here: ADS-B shows planes with
    their transponder ON. Military, stealth and transponder-off
    aircraft are invisible to this feed.
    """

    def __init__(self, icao24, callsign="", origin_country="",
                 location="in flight", latitude=None, longitude=None,
                 altitude_m=None, velocity_ms=None, heading_deg=None,
                 vertical_rate_ms=None, squawk="", on_ground=False):
        entity_id = "AC-%s" % (icao24 or "UNKNOWN")
        super().__init__(entity_id, "aircraft", location, controlled=False)
        self.icao24 = icao24
        self.callsign = callsign
        self.origin_country = origin_country
        self.latitude = latitude
        self.longitude = longitude
        self.altitude_m = altitude_m
        self.velocity_ms = velocity_ms
        self.heading_deg = heading_deg
        self.vertical_rate_ms = vertical_rate_ms
        self.squawk = squawk
        self.on_ground = on_ground

    def state_dict(self):
        """The same shape ThreatRules.evaluate_aircraft expects."""
        return {
            "icao24": self.icao24,
            "callsign": self.callsign,
            "origin_country": self.origin_country,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "altitude_m": self.altitude_m,
            "velocity_ms": self.velocity_ms,
            "heading_deg": self.heading_deg,
            "vertical_rate_ms": self.vertical_rate_ms,
            "squawk": self.squawk,
            "on_ground": self.on_ground,
        }
