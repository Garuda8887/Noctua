import pytest
from noctua.models import Host
from noctua.llm.orchestrator import LLMOrchestrator
from noctua.llm.client import OllamaClient

class MockOllamaClient(OllamaClient):
    async def generate(self, prompt: str) -> str:
        if "Classify this host" in prompt:
            return '{"role": "Web Server", "confidence": 95, "tags": ["http", "public"], "attack_surface_notes": "Exposed web ports.", "priority_score": 8.5}'
        elif "NETWORK DIGEST:" in prompt:
            return '{"narrative": "The network is vulnerable.", "top_vectors": ["SQLi"], "recommended_next_steps": ["Patch"]}'
        return "{}"

@pytest.mark.asyncio
async def test_llm_orchestrator():
    client = MockOllamaClient()
    orchestrator = LLMOrchestrator(client=client)
    
    host = Host(ip="10.0.0.5", status="up")
    
    classification = await orchestrator.classify_host(host)
    assert classification.role == "Web Server"
    assert classification.confidence == 95
    assert classification.priority_score == 8.5
    
    narrative = await orchestrator.generate_narrative([host])
    assert narrative.top_vectors == ["SQLi"]
