CLASSIFY_HOST_PROMPT = """
You are a penetration tester reviewing a network scan result.
Classify this host and identify its likely role in the network.
Respond ONLY with valid JSON matching the schema below.

HOST: {ip}
OS: {os_name}
OPEN PORTS:
{ports}

SCHEMA: {{"role": "string", "confidence": "integer", "tags": ["string"], "attack_surface_notes": "string", "priority_score": "float"}}
"""

NARRATIVE_PROMPT = """
You are a penetration tester. Summarize the following attack surface.
Respond ONLY with valid JSON matching the schema below.

NETWORK DIGEST:
{digest}

SCHEMA: {{"narrative": "string", "top_vectors": ["string"], "recommended_next_steps": ["string"]}}
"""
