from datetime import datetime
from typing import List, Dict, Optional, Literal
from pydantic import BaseModel, Field
from uuid import UUID, uuid4

class OSGuess(BaseModel):
    name: str
    accuracy: int
    family: str

class CVERef(BaseModel):
    cve_id: str
    cvss: float
    exploit_available: bool

class Service(BaseModel):
    port: int
    protocol: Literal['tcp', 'udp']
    state: Literal['open', 'filtered', 'closed']
    name: str
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    scripts: Dict[str, str] = Field(default_factory=dict)
    cves: List[CVERef] = Field(default_factory=list)
    flags: List[str] = Field(default_factory=list)

class Finding(BaseModel):
    severity: Literal['Info', 'Low', 'Medium', 'High', 'Critical']
    title: str
    description: str
    recommendation: Optional[str] = None
    host_id: Optional[UUID] = None
    port: Optional[int] = None

class Host(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    ip: str
    mac: Optional[str] = None
    hostnames: List[str] = Field(default_factory=list)
    os_guess: Optional[OSGuess] = None
    status: Literal['up', 'down']
    services: List[Service] = Field(default_factory=list)
    risk_score: float = 0.0
    tags: List[str] = Field(default_factory=list)
    notes: str = ""
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    last_seen: datetime = Field(default_factory=datetime.utcnow)
