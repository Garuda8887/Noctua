import pytest
from unittest.mock import patch, MagicMock
from noctua.scanner.executor import NmapExecutor
from noctua.scanner.profiles import get_profile

class AsyncIteratorMock:
    def __init__(self, seq):
        self.iter = iter(seq)
    def __aiter__(self):
        return self
    async def __anext__(self):
        try:
            return next(self.iter)
        except StopIteration:
            raise StopAsyncIteration

class AsyncMock(MagicMock):
    async def __call__(self, *args, **kwargs):
        return super(AsyncMock, self).__call__(*args, **kwargs)

@pytest.mark.asyncio
async def test_nmap_executor():
    executor = NmapExecutor()
    profile = get_profile("default")
    
    class MockProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = MagicMock()
            # Mock readline behavior
            self.lines = [b"Starting Nmap...\n", b"Scan complete\n", b""]
            self.index = 0
            
            async def readline():
                line = self.lines[self.index]
                self.index += 1
                return line
                
            self.stdout.readline = readline
            
        async def wait(self):
            pass

    with patch('asyncio.create_subprocess_exec', new=AsyncMock(return_value=MockProcess())):
        lines = []
        async for line in executor.run_scan("127.0.0.1", profile.flags, "out.xml"):
            lines.append(line)
            
        assert len(lines) == 2
        assert lines[0] == "Starting Nmap..."
        assert lines[1] == "Scan complete"
