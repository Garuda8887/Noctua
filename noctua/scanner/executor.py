import asyncio
from typing import AsyncGenerator

class NmapExecutor:
    async def run_scan(self, target: str, flags: list[str], output_xml: str) -> AsyncGenerator[str, None]:
        cmd = ["nmap"] + flags + ["-oX", output_xml, target]
        
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT
        )
        
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            yield line.decode('utf-8', errors='replace').strip()
            
        await process.wait()
        if process.returncode != 0:
            raise RuntimeError(f"Nmap scan failed with code {process.returncode}")
