from pydantic import BaseModel, Field
from typing import List

class HostClassification(BaseModel):
    role: str = "Unknown"
    confidence: int = 0
    tags: List[str] = Field(default_factory=list)
    attack_surface_notes: str = ""
    priority_score: float = 0.0

class AttackNarrative(BaseModel):
    narrative: str = "Narrative could not be generated."
    top_vectors: List[str] = Field(default_factory=list)
    recommended_next_steps: List[str] = Field(default_factory=list)
