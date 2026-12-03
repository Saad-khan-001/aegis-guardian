"""AEGIS - Autonomous Guardian for Emergency Intervention & Shutdown.

Version 1.2 "Global Watch".

A DEFENSIVE-ONLY safety system. It is a simulation and detection/response
framework based on the 6-phase rogue-AI shutdown algorithm:

    WATCH -> TRACE -> ISOLATE -> STOP -> VERIFY, with PREVENT at startup.

v1.3 adds the out-of-the-box engine: for physical threats the
guardian invents neutralisation plans (radio techniques, failsafes,
manufacturer grounding) and ranks them, with a legality gate - a
civilian operator sees authority-only plans as NEEDS AUTHORITY.
AEGIS itself never transmits anything; it is the brain, and the
hands are the authorised operators. The Brain Principle (see README)
says a brain alone is still not useless: it warns early, makes the
plan, guides the operator, and borrows hands.

It never hacks, never attacks a network, never controls a real weapon.
Every shutdown or isolation action is SIMULATED, or written out as a
command for a human to read and approve. A human must always confirm
a RED-level shutdown.
"""

__version__ = "1.3.0"
__codename__ = "Out-of-the-Box Engine"

from aegis.guardian import Guardian, RequiresHumanConfirmation  # noqa: F401
from aegis.config import VERSION, CODENAME  # noqa: F401
