"""CLI for NetUtils."""

import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netutils.core import NetUtils

console = Console()


def _print_ip_report(report, verbose: bool = True):
    """Pretty-print IP report with all sections."""
    g = report.geolocation
    t = report.threat

    table = Table(title=f"IP Report: {report.ip}")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Country", f"{g.country or '—'} ({g.country_code or '—'})")
    table.add_row("Region/City", f"{g.region or '—'} / {g.city or '—'}")
    table.add_row("Coordinates", f"{g.latitude}, {g.longitude}" if g.latitude else "—")
    table.add_row("Timezone", g.timezone or "—")
    table.add_row("ISP", g.isp or "—")
    table.add_row("Organization", g.org or "—")
    table.add_row("ASN", g.asn or "—")
    table.add_row("Reverse DNS", g.reverse_dns or "—")
    table.add_row("", "")
    table.add_row("Threat Score", str(t.abuse_score or 0))
    table.add_row("Abuse Reports", str(t.abuse_reports or 0))
    table.add_row("Proxy/VPN/Tor", f"Proxy:{t.is_proxy} VPN:{t.is_vpn} Tor:{t.is_tor}")
    table.add_row("Hosting", str(t.is_hosting) if t.is_hosting is not None else "—")
    table.add_row("", "")
    table.add_row("Suspicious", "[red]⚠ YES[/]" if report.is_suspicious else "[green]✓ No[/]")
    table.add_row("Sources", ", ".join(report.sources_used))

    console.print(table)

    if verbose and report.whois:
        w = report.whois
        console.print("\n[bold]RDAP / WHOIS[/]")
        wt = Table()
        wt.add_column("Field", style="cyan")
        wt.add_column("Value", style="green")
        wt.add_row("Registrar", w.registrar or "—")
        wt.add_row("Registrant Country", w.registrant_country or "—")
        if w.name_servers:
            wt.add_row("Name Servers", ", ".join(w.name_servers[:5]))
        console.print(wt)

    if verbose and report.dns and report.dns.ptr:
        console.print("\n[bold]DNS (PTR)[/]", ", ".join(report.dns.ptr))

    if verbose and report.port_scan and report.port_scan.open_ports:
        ports = [str(p.port) for p in report.port_scan.open_ports]
        console.print("\n[bold]Open Ports[/]", ", ".join(ports))

    if verbose and report.ssl_cert:
        s = report.ssl_cert
        console.print("\n[bold]SSL Certificate[/]")
        console.print(f"  Valid until: {s.valid_until}")
        if s.san:
            console.print(f"  SAN: {', '.join(s.san[:5])}")

    if verbose and report.greynoise:
        gn = report.greynoise
        console.print("\n[bold]GreyNoise[/]", f"Classification: {gn.classification}, Tags: {gn.tags}")

    if verbose and report.virustotal:
        vt = report.virustotal
        console.print("\n[bold]VirusTotal[/]", f"Malicious: {vt.malicious}, Suspicious: {vt.suspicious}")

    if verbose and report.shodan:
        console.print("\n[bold]Shodan[/]", f"Ports: {report.shodan.ports}")


def _print_mac_report(report):
    """Pretty-print MAC report."""
    table = Table(title=f"MAC Report: {report.mac}")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Vendor", report.vendor or "—")
    table.add_row("OUI", report.oui or "—")
    table.add_row("Private", str(report.is_private))
    table.add_row("Multicast", str(report.is_multicast))
    table.add_row("Locally Administered", str(report.is_local_admin))
    console.print(table)


def main():
    """Entry point."""
    if len(sys.argv) < 2:
        console.print("[yellow]Usage:[/] netutils <lookup|mac|domain|serve> [options] <target>")
        console.print("  lookup <ip>   - Full IP intelligence (geolocation, threat, DNS, ports, SSL, etc.)")
        console.print("  mac <mac>     - MAC vendor lookup")
        console.print("  domain <name> - Domain DNS + WHOIS + SSL")
        console.print("  serve         - Start web UI (or use: netutils-serve)")
        sys.exit(1)

    cmd = sys.argv[1].lower()

    if cmd == "serve":
        from netutils.web.app import run_server

        run_server()
        return

    if len(sys.argv) < 3:
        console.print("[red]Error:[/] Provide target (IP, MAC, or domain)")
        sys.exit(1)

    target = sys.argv[2]
    verbose = "--verbose" in sys.argv or "-v" in sys.argv
    full = "--full" in sys.argv or "--no-full" not in sys.argv
    nu = NetUtils()

    if cmd in ("lookup", "report", "ip"):
        try:
            report = nu.lookup_ip(target, full=full)
            _print_ip_report(report, verbose=verbose)
        except Exception as e:
            console.print(f"[red]Error:[/] {e}")
            sys.exit(1)
    elif cmd == "mac":
        try:
            report = nu.lookup_mac(target)
            _print_mac_report(report)
        except Exception as e:
            console.print(f"[red]Error:[/] {e}")
            sys.exit(1)
    elif cmd == "domain":
        try:
            report = nu.lookup_domain(target)
            console.print(f"\n[bold]Domain:[/] {report.domain}")
            if report.dns:
                d = report.dns
                console.print("[bold]DNS[/]")
                if d.a:
                    console.print("  A:", ", ".join(d.a))
                if d.aaaa:
                    console.print("  AAAA:", ", ".join(d.aaaa))
                if d.mx:
                    console.print("  MX:", ", ".join(f"{m['preference']} {m['exchange']}" for m in d.mx))
                if d.ns:
                    console.print("  NS:", ", ".join(d.ns))
            if report.whois:
                w = report.whois
                console.print("[bold]WHOIS[/] Registrar:", w.registrar, "| Created:", w.creation_date, "| Expires:", w.expiration_date)
            if report.ssl_cert:
                console.print("[bold]SSL[/] Valid until:", report.ssl_cert.valid_until)
        except Exception as e:
            console.print(f"[red]Error:[/] {e}")
            sys.exit(1)
    else:
        console.print(f"[red]Unknown command:[/] {cmd}")
        sys.exit(1)


if __name__ == "__main__":
    main()
