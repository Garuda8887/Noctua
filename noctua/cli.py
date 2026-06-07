import click
import asyncio
from pathlib import Path
from noctua.store.sqlite import NoctuaStore
from noctua.ingestion.nmap_xml import parse_nmap_xml
from noctua.ingestion.masscan import parse_masscan_json
from noctua.intelligence.pipeline import IntelligencePipeline

@click.group()
@click.option('--db', default='~/.noctua/data.sqlite', help='Path to SQLite database')
@click.pass_context
def cli(ctx, db):
    """Noctua: Intelligent Network Mapper"""
    db_path = Path(db).expanduser()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    
    store = NoctuaStore(str(db_path))
    ctx.ensure_object(dict)
    ctx.obj['store'] = store
    
    # Initialize DB synchronously for the CLI wrapper
    asyncio.run(store.init_db())

@cli.command('import')
@click.argument('file_path', type=click.Path(exists=True))
@click.option('--format', type=click.Choice(['nmap', 'masscan']), default='nmap')
@click.pass_context
def import_scan(ctx, file_path, format):
    """Import an Nmap XML or Masscan JSON file"""
    store = ctx.obj['store']
    
    if format == 'nmap':
        hosts = parse_nmap_xml(file_path)
    elif format == 'masscan':
        hosts = parse_masscan_json(file_path)
        
    click.echo(f"Parsed {len(hosts)} hosts from {file_path}")
    
    pipeline = IntelligencePipeline(data_dir="data")
    
    async def save_all():
        for host in hosts:
            findings = pipeline.run(host)
            for f in findings:
                click.echo(f"[FINDING] {f.severity} - {f.title} on {host.ip}:{f.port}")
            await store.save_host(host)
            
    asyncio.run(save_all())
    click.echo("Import complete.")

@cli.command('map')
@click.pass_context
def build_map(ctx):
    """Build a network graph from ingested hosts"""
    from noctua.store.graph import NetworkGraphBuilder
    store = ctx.obj['store']
    
    hosts = asyncio.run(store.get_hosts())
    builder = NetworkGraphBuilder()
    builder.build(hosts)
    click.echo(f"Graph built with {len(builder.graph.nodes)} nodes and {len(builder.graph.edges)} edges.")

@cli.command('narrative')
@click.pass_context
def generate_narrative(ctx):
    """Generate an AI attack surface narrative"""
    from noctua.llm.orchestrator import LLMOrchestrator
    store = ctx.obj['store']
    
    hosts = asyncio.run(store.get_hosts())
    orchestrator = LLMOrchestrator()
    
    click.echo("Generating narrative... (may take 10-30s)")
    narrative = asyncio.run(orchestrator.generate_narrative(hosts))
    
    click.echo("\n--- NARRATIVE ---")
    click.echo(narrative.narrative)
    click.echo("\n--- TOP VECTORS ---")
    for v in narrative.top_vectors:
        click.echo(f"- {v}")
    click.echo("\n--- NEXT STEPS ---")
    for s in narrative.recommended_next_steps:
        click.echo(f"- {s}")

@cli.command('sessions')
@click.pass_context
def sessions(ctx):
    """List historical scan sessions"""
    click.echo("Historical sessions tracking not fully implemented yet.")

@cli.command('scan')
@click.argument('target')
@click.option('--profile', default='default', type=click.Choice(['default', 'stealth', 'aggressive']))
@click.pass_context
def run_scan(ctx, target, profile):
    """Run an active Nmap scan against a target"""
    from noctua.scanner.profiles import get_profile
    from noctua.scanner.executor import NmapExecutor
    from noctua.ingestion.nmap_xml import parse_nmap_xml
    from noctua.intelligence.pipeline import IntelligencePipeline
    from rich.console import Console
    import tempfile
    
    store = ctx.obj['store']
    scan_profile = get_profile(profile)
    executor = NmapExecutor()
    console = Console()
    
    if not __import__("shutil").which("nmap"):
        console.print("[bold red]Error:[/bold red] nmap binary not found in PATH. Please install Nmap or use the Docker image.")
        exit(1)
        
    console.print(f"[bold blue]Starting Noctua Scan[/bold blue] against [bold]{target}[/bold] using [cyan]{profile}[/cyan] profile.")
    
    async def execute():
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
            tmp_path = tmp.name
            
        try:
            async for line in executor.run_scan(target, scan_profile.flags, tmp_path):
                if line and ("Stats:" in line or "Discovered" in line or "Timing" in line):
                    console.print(f"[dim]{line}[/dim]")
                elif line and not line.startswith("<") and "Nmap" in line:
                    console.print(f"[green]{line}[/green]")
                    
            console.print(f"[bold green]Scan complete! Automatically importing data...[/bold green]")
            
            hosts = parse_nmap_xml(tmp_path)
            pipeline = IntelligencePipeline(data_dir="data")
            
            for host in hosts:
                findings = pipeline.run(host)
                for f in findings:
                    console.print(f"[red][FINDING][/red] {f.severity} - {f.title} on {host.ip}:{f.port}")
                await store.save_host(host)
                
            console.print(f"[bold blue]Ingested {len(hosts)} hosts into Noctua database.[/bold blue]")
        except Exception as e:
            console.print(f"[bold red]Scan Failed:[/bold red] {e}")
        finally:
            Path(tmp_path).unlink(missing_ok=True)
            
    asyncio.run(execute())

@cli.command()
@click.pass_context
def show(ctx):
    """Show details for a host (Stub)"""
    store = ctx.obj['store']
    
    async def list_hosts():
        hosts = await store.get_hosts()
        for host in hosts:
            click.echo(f"Host: {host.ip} - {len(host.services)} services")
            
    asyncio.run(list_hosts())

@cli.command('report')
@click.option('--output', default='report.html', help='Path to output HTML file')
@click.pass_context
def generate_report(ctx, output):
    """Generate final HTML report"""
    from noctua.reporting.report import HTMLReporter
    from noctua.llm.orchestrator import LLMOrchestrator
    
    store = ctx.obj['store']
    hosts = asyncio.run(store.get_hosts())
    
    click.echo(f"Generating narrative for {len(hosts)} hosts...")
    orchestrator = LLMOrchestrator()
    narrative = asyncio.run(orchestrator.generate_narrative(hosts))
    
    click.echo("Rendering HTML report...")
    reporter = HTMLReporter()
    html_content = reporter.generate(hosts, narrative)
    
    with open(output, "w", encoding="utf-8") as f:
        f.write(html_content)
        
    click.echo(f"Report successfully saved to {output}")

@cli.command('update')
def run_update():
    """Update offline vulnerability and EOL databases"""
    from noctua.store.updater import DatabaseUpdater
    updater = DatabaseUpdater(data_dir="data")
    click.echo("Fetching latest vulnerability feeds and EOL data...")
    asyncio.run(updater.run_all())
    click.echo("Offline databases updated successfully.")

@cli.command('deepscan')
@click.pass_context
def run_deepscan(ctx):
    """Run authenticated deep scans on flagged services"""
    from noctua.scanner.deepscan import DeepScanner
    store = ctx.obj['store']
    hosts = asyncio.run(store.get_hosts())
    scanner = DeepScanner()
    
    click.echo("Starting authenticated deep scan...")
    verified_findings = asyncio.run(scanner.scan_all(hosts))
    
    # Save modified hosts back to DB
    async def save_updates():
        for host in hosts:
            await store.save_host(host)
    asyncio.run(save_updates())
    
    if not verified_findings:
        click.echo("No authenticated vulnerabilities verified.")
    else:
        for f in verified_findings:
            click.echo(f"[CRITICAL] {f.title} verified on {f.host_id}:{f.port}")

if __name__ == '__main__':
    cli()
