import aiosqlite
import json
from noctua.models import Host, Service, OSGuess, CVERef
from typing import List
from uuid import UUID
from datetime import datetime

class NoctuaStore:
    def __init__(self, db_path: str):
        self.db_path = db_path

    async def init_db(self):
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute('''
                CREATE TABLE IF NOT EXISTS hosts (
                    id TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    mac TEXT,
                    hostnames TEXT,
                    os_guess TEXT,
                    status TEXT,
                    risk_score REAL,
                    tags TEXT,
                    notes TEXT,
                    first_seen TEXT,
                    last_seen TEXT
                )
            ''')
            await db.execute('''
                CREATE TABLE IF NOT EXISTS services (
                    host_id TEXT,
                    port INTEGER,
                    protocol TEXT,
                    state TEXT,
                    name TEXT,
                    product TEXT,
                    version TEXT,
                    extrainfo TEXT,
                    scripts TEXT,
                    cves TEXT,
                    flags TEXT,
                    FOREIGN KEY(host_id) REFERENCES hosts(id)
                )
            ''')
            await db.commit()

    async def save_host(self, host: Host):
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute('''
                INSERT OR REPLACE INTO hosts 
                (id, ip, mac, hostnames, os_guess, status, risk_score, tags, notes, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                str(host.id),
                host.ip,
                host.mac,
                json.dumps(host.hostnames),
                host.os_guess.model_dump_json() if host.os_guess else None,
                host.status,
                host.risk_score,
                json.dumps(host.tags),
                host.notes,
                host.first_seen.isoformat(),
                host.last_seen.isoformat()
            ))
            
            await db.execute('DELETE FROM services WHERE host_id = ?', (str(host.id),))
            
            for svc in host.services:
                await db.execute('''
                    INSERT INTO services
                    (host_id, port, protocol, state, name, product, version, extrainfo, scripts, cves, flags)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    str(host.id),
                    svc.port,
                    svc.protocol,
                    svc.state,
                    svc.name,
                    svc.product,
                    svc.version,
                    svc.extrainfo,
                    json.dumps(svc.scripts),
                    json.dumps([cve.model_dump() for cve in svc.cves]),
                    json.dumps(svc.flags)
                ))
            await db.commit()

    async def get_hosts(self) -> List[Host]:
        hosts = []
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute('SELECT * FROM hosts') as cursor:
                async for row in cursor:
                    os_guess_data = json.loads(row['os_guess']) if row['os_guess'] else None
                    os_guess = OSGuess(**os_guess_data) if os_guess_data else None
                    
                    host = Host(
                        id=UUID(row['id']),
                        ip=row['ip'],
                        mac=row['mac'],
                        hostnames=json.loads(row['hostnames']),
                        os_guess=os_guess,
                        status=row['status'],
                        risk_score=row['risk_score'],
                        tags=json.loads(row['tags']),
                        notes=row['notes'],
                        first_seen=datetime.fromisoformat(row['first_seen']),
                        last_seen=datetime.fromisoformat(row['last_seen']),
                        services=[]
                    )
                    
                    async with db.execute('SELECT * FROM services WHERE host_id = ?', (row['id'],)) as svc_cursor:
                        async for svc_row in svc_cursor:
                            cves_data = json.loads(svc_row['cves'])
                            cves = [CVERef(**cve) for cve in cves_data]
                            
                            host.services.append(Service(
                                port=svc_row['port'],
                                protocol=svc_row['protocol'],
                                state=svc_row['state'],
                                name=svc_row['name'],
                                product=svc_row['product'],
                                version=svc_row['version'],
                                extrainfo=svc_row['extrainfo'],
                                scripts=json.loads(svc_row['scripts']),
                                cves=cves,
                                flags=json.loads(svc_row['flags'])
                            ))
                            
                    hosts.append(host)
        return hosts
