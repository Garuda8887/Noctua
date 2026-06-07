import networkx as nx
from noctua.models import Host
from typing import List

class NetworkGraphBuilder:
    def __init__(self):
        self.graph = nx.DiGraph()

    def build(self, hosts: List[Host]):
        for host in hosts:
            self.graph.add_node(str(host.id), type='host', ip=host.ip)
            for svc in host.services:
                svc_id = f"{host.id}:{svc.port}"
                self.graph.add_node(svc_id, type='service', name=svc.name, port=svc.port)
                self.graph.add_edge(str(host.id), svc_id, relation='HAS_SERVICE')
                
                if svc.name in ('kerberos-sec', 'msrpc', 'microsoft-ds', 'ssh'):
                    self.graph.add_edge(svc_id, str(host.id), relation='TRUST')
                    
        workgroups = {}
        for host in hosts:
            for svc in host.services:
                if svc.name == "microsoft-ds" and "workgroup" in (svc.extrainfo or ""):
                    wg = svc.extrainfo.split("workgroup: ")[-1]
                    workgroups.setdefault(wg, []).append(host)
                    
        for wg, wg_hosts in workgroups.items():
            if len(wg_hosts) > 1:
                for h1 in wg_hosts:
                    for h2 in wg_hosts:
                        if h1 != h2:
                            self.graph.add_edge(str(h1.id), str(h2.id), relation='SHARES', workgroup=wg)

    def get_shortest_path(self, source_ip: str, target_ip: str):
        source_id = None
        target_id = None
        for n, d in self.graph.nodes(data=True):
            if d.get('type') == 'host':
                if d.get('ip') == source_ip:
                    source_id = n
                if d.get('ip') == target_ip:
                    target_id = n
                    
        if source_id and target_id:
            try:
                return nx.shortest_path(self.graph, source=source_id, target=target_id)
            except nx.NetworkXNoPath:
                return None
        return None
