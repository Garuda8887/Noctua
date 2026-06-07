from pydantic import BaseModel
from typing import List

class ScanProfile(BaseModel):
    name: str
    description: str
    flags: List[str]

PROFILES = {
    "default": ScanProfile(
        name="default",
        description="Fast SYN scan with version detection",
        flags=["-sS", "-sV", "-T4"]
    ),
    "stealth": ScanProfile(
        name="stealth",
        description="Slower, fragmented packets to evade IDS",
        flags=["-sS", "-T2", "-f"]
    ),
    "aggressive": ScanProfile(
        name="aggressive",
        description="Full port scan with OS detection, scripts, and traceroute",
        flags=["-A", "-T4", "-p-"]
    )
}

def get_profile(name: str) -> ScanProfile:
    return PROFILES.get(name.lower(), PROFILES["default"])
