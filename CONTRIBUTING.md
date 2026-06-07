# Contributing to Noctua

We welcome contributions from the security community! Noctua's architecture makes it incredibly easy to add new vulnerability checks without modifying the core system.

## Writing a New Intelligence Module

All deterministic checks live in `noctua/intelligence/rules.py`. To add a new check:

1. Create a new class that inherits from `Rule`.
2. Implement the `evaluate(host: Host)` method.
3. Add your class to the `IntelligencePipeline` initialization in `noctua/intelligence/pipeline.py`.

### Example
```python
from noctua.models import Host, Finding

class CheckAnonymousFTP(Rule):
    def evaluate(self, host: Host):
        findings = []
        for svc in host.services:
            if svc.port == 21 and "anonymous" in str(svc.flags).lower():
                findings.append(Finding(
                    severity="Medium",
                    title="Anonymous FTP Allowed",
                    description="FTP server allows anonymous login.",
                    host_id=host.id,
                    port=svc.port
                ))
        return findings
```
