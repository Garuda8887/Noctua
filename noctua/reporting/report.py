import jinja2
import datetime
from pathlib import Path
from typing import List
from noctua.models import Host
from noctua.llm.validator import AttackNarrative

class HTMLReporter:
    def __init__(self):
        self.template_dir = Path(__file__).parent / "templates"
        self.env = jinja2.Environment(loader=jinja2.FileSystemLoader(self.template_dir))

    def generate(self, hosts: List[Host], narrative: AttackNarrative) -> str:
        template = self.env.get_template("report.html")
        
        # Build Graph Data
        from noctua.store.graph import NetworkGraphBuilder
        import json
        
        graph_builder = NetworkGraphBuilder()
        graph_builder.build(hosts)
        
        nodes = []
        edges = []
        
        for n, d in graph_builder.graph.nodes(data=True):
            if d.get("type") == "host":
                nodes.append({"id": n, "label": d.get("ip"), "group": "host"})
            else:
                nodes.append({"id": n, "label": f"{d.get('name')} ({d.get('port')})", "group": "service"})
                
        for u, v, d in graph_builder.graph.edges(data=True):
            edges.append({"from": u, "to": v, "label": d.get("relation", "")})
        
        # Sort hosts by risk score descending
        sorted_hosts = sorted(hosts, key=lambda h: h.risk_score, reverse=True)
        
        context = {
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_hosts": len(hosts),
            "high_risk_hosts": len([h for h in hosts if h.risk_score >= 7.0]),
            "narrative": narrative,
            "hosts": sorted_hosts,
            "graph_nodes": json.dumps(nodes),
            "graph_edges": json.dumps(edges)
        }
        return template.render(context)
