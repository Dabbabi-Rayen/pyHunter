"""Command-line entry point: ingest -> detect -> correlate -> timeline."""
from __future__ import annotations
import argparse
import glob
import os
from .auth import parse_file
from .correlate import success_after_bruteforce
from .detect import detect_threshold
from .enrich import VirusTotalEnricher, extract_iocs
from .evtx import parse_file as parse_evtx_file
from .pcap import parse_pcap
from .report import build_report, write_html, write_json
from .rules import load_rules


def analyze(pcap, auth, year, rules_dir, evtx=None):
    events = []
    if auth:
        events += parse_file(auth, year)
    if pcap:
        events += parse_pcap(pcap)
    if evtx:
        events += parse_evtx_file(evtx)
    rules = []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yaml"))):
        rules += load_rules(path)
    alerts = []
    for rule in rules:
        alerts += detect_threshold(events, rule)
    alerts += success_after_bruteforce(events, alerts)
    return events, sorted(alerts, key=lambda al: al.first_seen)


def _fmt(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pyhunter", description="Offline attack hunting on PCAP and auth logs")
    sub = p.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="run all rules and print a timeline")
    an.add_argument("--pcap")
    an.add_argument("--auth")
    an.add_argument("--evtx", help="Windows Security EVTX file")
    an.add_argument("--year", type=int, help="required with --auth: auth.log has no year (UTC assumed)")
    an.add_argument("--rules", default="rules")
    an.add_argument("--enrich", action="store_true", help="enrich extracted IOCs with VirusTotal")
    an.add_argument("--offline", action="store_true", help="use only the local VirusTotal cache")
    an.add_argument("--cache", default="cache/virustotal.json", help="VirusTotal cache path")
    an.add_argument("--json-output", help="write the analysis report as JSON")
    an.add_argument("--html-output", help="write the analysis report as HTML")
    args = p.parse_args(argv)

    if not args.pcap and not args.auth and not args.evtx:
        p.error("give at least --pcap, --auth, or --evtx")
    if args.auth and args.year is None:
        p.error("--year is required with --auth (auth.log has no year)")
    if args.offline and not args.enrich:
        p.error("--offline requires --enrich")

    events, alerts = analyze(args.pcap, args.auth, args.year, args.rules, args.evtx)
    print(f"{len(events)} events analysed, {len(alerts)} alerts (all times UTC)\n")
    for al in alerts:
        print(f"{_fmt(al.first_seen)} -> {_fmt(al.last_seen)}  {al.rule_id:<9} "
              f"{al.severity:<9} {al.attack:<6} src={al.src_ip}  n={al.count}  {al.title}")
    enrichment_results = []
    if args.enrich:
        enricher = VirusTotalEnricher(
            offline=args.offline,
            cache_path=args.cache,
        )
        enrichment_results = enricher.enrich_many(extract_iocs(events))
        print(f"\n{len(enrichment_results)} IOCs enriched with VirusTotal")
        for result in enrichment_results:
            detail = result.error or ("cache" if result.cached else "live")
            print(f"{result.ioc:<40} {result.status:<11} {detail}")
    if args.json_output or args.html_output:
        report = build_report(
            events,
            alerts,
            enrichment_results,
            metadata={
                "pcap": args.pcap or "",
                "auth": args.auth or "",
                "evtx": args.evtx or "",
                "rules": args.rules,
            },
        )
        if args.json_output:
            write_json(report, args.json_output)
        if args.html_output:
            write_html(report, args.html_output)
        print("\nReport written")
    return 0
