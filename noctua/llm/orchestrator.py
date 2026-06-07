import json
from noctua.models import Host
from noctua.llm.client import OllamaClient
from noctua.llm.prompts.prompts import CLASSIFY_HOST_PROMPT, NARRATIVE_PROMPT
from noctua.llm.validator import HostClassification, AttackNarrative
from typing import List

class LLMOrchestrator:
    def __init__(self, client: OllamaClient = None):
        self.client = client or OllamaClient()

    async def classify_host(self, host: Host) -> HostClassification:
        ports_str = "\n".join([f"{svc.port}/{svc.protocol} {svc.name}" for svc in host.services])
        prompt = CLASSIFY_HOST_PROMPT.format(
            ip=host.ip,
            os_name=host.os_guess.name if host.os_guess else "Unknown",
            ports=ports_str
        )
        
        response_text = await self.client.generate(prompt)
        try:
            data = json.loads(response_text)
            return HostClassification(**data)
        except (json.JSONDecodeError, ValueError):
            return HostClassification()

    async def generate_narrative(self, hosts: List[Host]) -> AttackNarrative:
        if not hosts:
            return AttackNarrative()
            
        chunk_size = 25
        sub_narratives = []
        
        for i in range(0, len(hosts), chunk_size):
            chunk = hosts[i:i+chunk_size]
            digest = f"Batch {i//chunk_size + 1}:\n"
            for h in chunk:
                digest += f"- {h.ip}: {len(h.services)} services, Risk: {h.risk_score}\n"
                
            prompt = NARRATIVE_PROMPT.format(digest=digest)
            response_text = await self.client.generate(prompt)
            
            try:
                data = json.loads(response_text)
                sub_narratives.append(AttackNarrative(**data))
            except (json.JSONDecodeError, ValueError):
                continue
                
        if not sub_narratives:
            return AttackNarrative()
            
        if len(sub_narratives) == 1:
            return sub_narratives[0]
            
        # Map-Reduce final summary
        final_digest = "SUB-NARRATIVES:\n"
        for idx, sn in enumerate(sub_narratives):
            final_digest += f"--- Part {idx+1} ---\n{sn.narrative}\n"
            
        prompt = NARRATIVE_PROMPT.format(digest=final_digest)
        response_text = await self.client.generate(prompt)
        
        try:
            data = json.loads(response_text)
            return AttackNarrative(**data)
        except (json.JSONDecodeError, ValueError):
            return sub_narratives[0]
