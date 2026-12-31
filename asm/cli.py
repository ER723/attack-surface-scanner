"""Command line interface."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

from . import __version__, report
from . import ports as P
from .models import SEV_RANK, SEVERITIES
from .scanner import Options, run_scan
from .scope import Scope, ScopeError

BANNER = ("asm-scanner: only scan systems you own or have written permission "
          "to test.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="asm", description="Attack surface scanner. " + BANNER)
    p.add_argument("--version", action="version", version=__version__)
    src = p.add_mutually_exclusive_group()
    src.add_argument("-s", "--scope-file", help="file of domains/IPs/CIDRs, one per line")
    src.add_argument("-t", "--target", action="append",
                     help="domain, IP or CIDR (repeatable)")
    p.add_argument("--local", action="store_true",
                   help="also audit this machine (config, accounts, permissions, "
                        "patches, firewall, listening services); read-only")
    p.add_argument("--local-only", action="store_true",
                   help="host audit only, no network scanning")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you are authorized to test non-private targets")
    p.add_argument("-p", "--ports", default="top",
                   help="'top', 'all', or list/ranges e.g. 22,80,8000-8100")
    p.add_argument("--timeout", type=float, default=1.0, help="connect timeout (s)")
    p.add_argument("--threads", type=int, default=100, help="ports in parallel per host")
    p.add_argument("--host-threads", type=int, default=8, help="hosts in parallel")
    p.add_argument("--delay", type=float, default=0.0,
                   help="delay between probes per worker (s), for gentler scans")
    p.add_argument("--no-discovery", action="store_true",
                   help="scan every address in CIDR ranges instead of first "
                        "finding which hosts are alive")
    p.add_argument("--discovery-ports", default=None,
                   help="ports used to detect live hosts (default: common set)")
    p.add_argument("--discovery-timeout", type=float, default=0.5,
                   help="seconds to wait per discovery probe")
    p.add_argument("--no-subdomains", action="store_true")
    p.add_argument("-w", "--wordlist", help="subdomain wordlist file")
    p.add_argument("--no-http-paths", action="store_true",
                   help="skip sensitive-path probes")
    p.add_argument("--strict-ip-scope", action="store_true",
                   help="never scan resolved IPs that fall outside listed IP scope")
    p.add_argument("-o", "--output-dir", default="asm-output")
    p.add_argument("-f", "--format", default="json,md,html",
                   help="comma list of json,md,html,sarif")
    p.add_argument("--ignore", metavar="FILE",
                   help="accepted-risk file: '<check-glob> [<target-glob>] [until=DATE]' "
                        "per line; matches are listed as suppressed, not reported")
    p.add_argument("--baseline", help="previous JSON report to diff against")
    p.add_argument("--fail-on", choices=SEVERITIES,
                   help="exit 2 if any finding at/above this severity (CI use)")
    p.add_argument("--watch", type=int, metavar="MINUTES",
                   help="rescan continuously, diffing against the previous run")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def _once(args, scope: Scope | None, opt: Options, baseline_path: str | None) -> dict:
    res = run_scan(scope, opt).to_dict()
    diff = None
    if baseline_path and os.path.exists(baseline_path):
        with open(baseline_path, encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
            diff = report.diff_scans(json.load(fh), res)
    os.makedirs(args.output_dir, exist_ok=True)  # NOSONAR - output dir is an operator-supplied CLI argument
    stamp = time.strftime("%Y%m%d-%H%M%S")
    fmts = {x.strip() for x in args.format.split(",")}
    writers = {
        "json": ("json", lambda: report.to_json(res)),
        "md": ("md", lambda: report.to_markdown(res, diff)),
        "html": ("html", lambda: report.to_html(res, diff)),
        "sarif": ("sarif", lambda: report.to_sarif(res)),
    }
    for k in fmts & writers.keys():
        ext, fn = writers[k]
        path = os.path.join(args.output_dir, f"report-{stamp}.{ext}")
        with open(path, "w", encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
            fh.write(fn())
        print(f"wrote {path}")
    # 'latest.json' doubles as the baseline for the next run
    with open(os.path.join(args.output_dir, "latest.json"), "w", encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
        fh.write(report.to_json(res))

    c = report.summary(res)
    print("summary: " + ", ".join(f"{s}={c.get(s, 0)}" for s in reversed(SEVERITIES)))
    if res["suppressed"]:
        print(f"suppressed by ignore file: {len(res['suppressed'])}")
    for n in res["notes"]:
        print(f"note: {n}")
    if diff:
        print(f"diff: +{len(diff['new_findings'])} new findings, "
              f"-{len(diff['resolved_findings'])} resolved, "
              f"+{len(diff['new_ports'])} ports opened")
    return res


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(message)s")
    print(BANNER, file=sys.stderr)
    if not (args.scope_file or args.target or args.local_only):
        print("error: give -t/-s targets, or use --local-only", file=sys.stderr)
        return 64
    try:
        scope = None
        if not args.local_only:
            scope = (Scope.from_file(args.scope_file) if args.scope_file
                     else Scope.parse(args.target))
        port_list = P.parse_ports(args.ports)
    except (ScopeError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 64

    if scope and scope.needs_authorization() and not args.authorized:
        print("error: scope includes public targets. Re-run with --authorized "
              "to confirm you have permission to test them.", file=sys.stderr)
        return 77

    rules = []
    if args.ignore:
        from . import ignore
        try:
            rules = ignore.load(args.ignore)
        except ignore.IgnoreError as e:
            print(f"error: {args.ignore}: {e}", file=sys.stderr)
            return 64

    opt = Options(ports=port_list, timeout=args.timeout, threads=args.threads,
                  host_threads=args.host_threads, delay=args.delay,
                  subdomains=not args.no_subdomains,
                  http_paths=not args.no_http_paths,
                  strict_ip_scope=args.strict_ip_scope,
                  local=args.local or args.local_only,
                  network=not args.local_only,
                  ignore_rules=rules,
                  discovery=not args.no_discovery,
                  discovery_timeout=args.discovery_timeout)
    if args.discovery_ports:
        try:
            opt.discovery_ports = P.parse_ports(args.discovery_ports)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 64
    if args.wordlist:
        with open(args.wordlist, encoding="utf-8") as fh:  # NOSONAR - path is an operator-supplied CLI argument, not untrusted input
            opt.wordlist = [w.strip() for w in fh if w.strip() and not w.startswith("#")]

    baseline = args.baseline or os.path.join(args.output_dir, "latest.json")
    res = _once(args, scope, opt, baseline)
    while args.watch:
        time.sleep(args.watch * 60)
        res = _once(args, scope, opt, os.path.join(args.output_dir, "latest.json"))

    if args.fail_on and report.worst_severity(res) >= SEV_RANK[args.fail_on]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
