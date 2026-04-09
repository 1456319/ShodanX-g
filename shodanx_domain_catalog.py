#!/usr/bin/env python3
"""
Shodan/OSINT domain catalog helper.

Launch modes:
  1) api    -> uses Shodan API key
  2) no-api -> uses ShodanX-style web scraping (with crt.sh fallback)

Search modes:
  - TLD_KNOWN
  - HOSTNAME_KNOWN
  - OWNEDBY_SEARCH (heuristic: related/likely-owned domains)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import pathlib
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Iterable


SEARCH_MODES = ("TLD_KNOWN", "HOSTNAME_KNOWN", "OWNEDBY_SEARCH")
LAUNCH_MODES = ("api", "no-api")
SHODANX_BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/123.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sanitize_for_path(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value.strip())[:120] or "query"


def normalize_hostname(hostname: str) -> str:
    return hostname.strip().strip(".").lower()


def base_domain(hostname: str) -> str:
    parts = normalize_hostname(hostname).split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return normalize_hostname(hostname)


def sld_token(domain_or_word: str) -> str:
    q = normalize_hostname(domain_or_word)
    if "." in q:
        return base_domain(q).split(".")[0]
    return q


def http_json(url: str, timeout: int = 30) -> dict | list:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) shodanx-domain-catalog/1.0",
            "Accept": "application/json,*/*;q=0.8",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def iter_shodan_host_search(key: str, query: str, max_pages: int, timeout: int = 35) -> Iterable[dict]:
    encoded_q = urllib.parse.quote(query)
    for page in range(1, max_pages + 1):
        url = f"https://api.shodan.io/shodan/host/search?key={urllib.parse.quote(key)}&query={encoded_q}&page={page}"
        try:
            data = http_json(url, timeout=timeout)
        except Exception as exc:
            print(f"[warn] shodan page {page} failed: {exc}", file=sys.stderr)
            break
        matches = data.get("matches", [])
        if not matches:
            break
        yield from matches
        time.sleep(0.15)


def crtsh_query(pattern: str, timeout: int = 45) -> list[dict]:
    url = f"https://crt.sh/?q={urllib.parse.quote(pattern)}&output=json"
    data = http_json(url, timeout=timeout)
    if isinstance(data, list):
        return data
    return []


def hostnames_from_crt_rows(rows: Iterable[dict]) -> set[str]:
    out: set[str] = set()
    for row in rows:
        for key in ("name_value", "common_name"):
            value = row.get(key)
            if not value:
                continue
            for item in str(value).splitlines():
                h = normalize_hostname(item.replace("*.", ""))
                if h:
                    out.add(h)
    return out


def looks_like_ip(value: str) -> bool:
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", value.strip()))


def internetdb_hostnames_for_ip(ip: str, timeout: int = 15) -> list[str]:
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        data = http_json(url, timeout=timeout)
    except Exception:
        return []
    return [normalize_hostname(h) for h in data.get("hostnames", []) if isinstance(h, str) and h.strip()]


def resolve_hostnames_from_ips(ips: set[str], timeout: int, workers: int, max_ips_resolve: int) -> set[str]:
    to_resolve = sorted(ips)[:max_ips_resolve]
    hostnames: set[str] = set()
    if not to_resolve:
        return hostnames
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, workers)) as ex:
        for hs in ex.map(lambda ip: internetdb_hostnames_for_ip(ip, timeout=timeout), to_resolve):
            for h in hs:
                hostnames.add(h)
    return hostnames


def collect_no_api_shodanx(args: argparse.Namespace) -> tuple[set[str], set[str]]:
    try:
        import asyncio
        import httpx
        from bs4 import BeautifulSoup
    except Exception as exc:
        raise RuntimeError(f"missing no-api scraper dependencies (httpx/bs4): {exc}") from exc

    def _parse_ips_from_facet_html(html: str) -> set[str]:
        soup = BeautifulSoup(html, "lxml")
        ips: set[str] = set()
        for tag in soup.find_all("strong"):
            value = normalize_hostname(tag.get_text(strip=True))
            if looks_like_ip(value):
                ips.add(value)
        return ips

    def _parse_subdomains_from_domain_html(html: str, domain: str) -> set[str]:
        soup = BeautifulSoup(html, "lxml")
        hostnames: set[str] = set()
        ul = soup.find("ul", id="subdomains")
        if not ul:
            return hostnames
        for li in ul.find_all("li"):
            label = normalize_hostname(li.get_text(strip=True))
            if not label:
                continue
            h = normalize_hostname(f"{label}.{domain}")
            hostnames.add(h)
        return hostnames

    mode = args.search_mode
    query = args.query.strip()

    async def _run() -> tuple[set[str], set[str]]:
        hostnames: set[str] = set()
        ips: set[str] = set()
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=args.timeout) as session:
            if mode == "TLD_KNOWN":
                tld = query.lower().lstrip(".")
                url = f"https://www.shodan.io/search/facet?query=hostname:.{urllib.parse.quote(tld)}&facet=ip"
                response = await session.get(url, headers=SHODANX_BROWSER_HEADERS)
                ips |= _parse_ips_from_facet_html(response.text)
            elif mode == "HOSTNAME_KNOWN":
                q = normalize_hostname(query)
                if "." in q:
                    response = await session.get(f"https://www.shodan.io/domain/{urllib.parse.quote(q)}", headers=SHODANX_BROWSER_HEADERS)
                    hostnames |= _parse_subdomains_from_domain_html(response.text, q)
                url = f"https://www.shodan.io/search/facet?query=hostname:{urllib.parse.quote(query)}&facet=ip"
                response = await session.get(url, headers=SHODANX_BROWSER_HEADERS)
                ips |= _parse_ips_from_facet_html(response.text)
            else:  # OWNEDBY_SEARCH
                token = sld_token(query)
                url = f"https://www.shodan.io/search/facet?query=hostname:{urllib.parse.quote(token)}&facet=ip"
                response = await session.get(url, headers=SHODANX_BROWSER_HEADERS)
                ips |= _parse_ips_from_facet_html(response.text)
        return hostnames, ips

    hostnames, ips = asyncio.run(_run())
    hostnames |= resolve_hostnames_from_ips(
        ips=ips, timeout=args.timeout, workers=args.workers, max_ips_resolve=args.max_ips_resolve
    )
    domains = {base_domain(h) for h in hostnames if h}

    if mode == "TLD_KNOWN":
        tld = query.lower().lstrip(".")
        hostnames = {h for h in hostnames if h.endswith(f".{tld}") or h == tld}
        domains = {d for d in domains if d.endswith(f".{tld}") or d == tld}
    elif mode == "OWNEDBY_SEARCH":
        token = sld_token(query)
        domains = {d for d in domains if token in d}
        hostnames = {h for h in hostnames if token in base_domain(h)}

    if len(domains) > args.max_domains:
        domains = set(sorted(domains)[: args.max_domains])
        hostnames = {h for h in hostnames if base_domain(h) in domains}
    return hostnames, domains


def load_api_key(args: argparse.Namespace) -> str:
    if args.api_key:
        return args.api_key.strip()
    if args.api_key_file:
        p = pathlib.Path(args.api_key_file)
        if p.exists() and p.read_text().strip():
            return p.read_text().strip()
    raise RuntimeError("API mode requires --api-key or --api-key-file with a valid key.")


def guess_main_domain(query: str) -> str | None:
    q = normalize_hostname(query)
    if "." in q:
        return base_domain(q)
    return None


def redirect_target(domain: str, timeout: int = 8) -> str:
    targets = [f"https://{domain}", f"http://{domain}"]
    for url in targets:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final = urllib.parse.urlparse(resp.geturl()).hostname
                if final:
                    return base_domain(final)
        except Exception:
            continue
    return ""


def rdap_registration_date(domain: str, timeout: int = 12) -> str:
    url = f"https://rdap.org/domain/{domain}"
    try:
        data = http_json(url, timeout=timeout)
    except Exception:
        return ""
    best = ""
    for event in data.get("events", []):
        action = str(event.get("eventAction", "")).lower()
        if action in {"registration", "registered", "creation"}:
            dt = str(event.get("eventDate", ""))
            if dt and (not best or dt < best):
                best = dt
    return best


@dataclasses.dataclass(frozen=True)
class DomainRecord:
    domain: str
    reg_date: str
    redirects_to: str
    group_key: str
    source_mode: str
    search_mode: str


def collect_api(args: argparse.Namespace) -> tuple[set[str], set[str]]:
    key = load_api_key(args)
    mode = args.search_mode
    query = args.query.strip()
    hostnames: set[str] = set()
    domains: set[str] = set()

    if mode == "TLD_KNOWN":
        tld = query.lower().lstrip(".")
        shodan_query = f"hostname:.{tld}"
        for m in iter_shodan_host_search(key, shodan_query, args.max_pages, args.timeout):
            for h in m.get("hostnames", []) or []:
                h = normalize_hostname(h)
                if h.endswith(f".{tld}") or h == tld:
                    hostnames.add(h)
                    domains.add(base_domain(h))
    elif mode == "HOSTNAME_KNOWN":
        shodan_query = f"hostname:{query}"
        for m in iter_shodan_host_search(key, shodan_query, args.max_pages, args.timeout):
            for h in m.get("hostnames", []) or []:
                h = normalize_hostname(h)
                if not h:
                    continue
                hostnames.add(h)
                domains.add(base_domain(h))
    else:  # OWNEDBY_SEARCH
        token = sld_token(query)
        shodan_query = f"hostname:{token}"
        for m in iter_shodan_host_search(key, shodan_query, args.max_pages, args.timeout):
            for h in m.get("hostnames", []) or []:
                h = normalize_hostname(h)
                d = base_domain(h)
                if token in d:
                    hostnames.add(h)
                    domains.add(d)
    return hostnames, domains


def collect_no_api(args: argparse.Namespace) -> tuple[set[str], set[str]]:
    if args.noapi_source in ("shodanx", "auto"):
        try:
            hostnames, domains = collect_no_api_shodanx(args)
            if domains:
                return hostnames, domains
            if args.noapi_source == "shodanx":
                return hostnames, domains
            print("[warn] shodanx scraper returned no domains; falling back to crt.sh", file=sys.stderr)
        except Exception as exc:
            if args.noapi_source == "shodanx":
                raise
            print(f"[warn] shodanx scraper unavailable ({exc}); falling back to crt.sh", file=sys.stderr)

    mode = args.search_mode
    query = args.query.strip()

    if mode == "TLD_KNOWN":
        tld = query.lower().lstrip(".")
        pattern = f"%.{tld}"
    elif mode == "HOSTNAME_KNOWN":
        q = normalize_hostname(query)
        pattern = f"%.{q}" if "." in q else f"%{q}%"
    else:  # OWNEDBY_SEARCH
        token = sld_token(query)
        pattern = f"%{token}%"

    try:
        rows = crtsh_query(pattern, timeout=args.timeout)
    except Exception as exc:
        print(f"[warn] crt.sh query failed: {exc}", file=sys.stderr)
        rows = []
    hostnames = hostnames_from_crt_rows(rows)
    domains = {base_domain(h) for h in hostnames if h}

    if mode == "TLD_KNOWN":
        tld = query.lower().lstrip(".")
        hostnames = {h for h in hostnames if h.endswith(f".{tld}") or h == tld}
        domains = {d for d in domains if d.endswith(f".{tld}") or d == tld}
    elif mode == "OWNEDBY_SEARCH":
        token = sld_token(query)
        domains = {d for d in domains if token in d}
        hostnames = {h for h in hostnames if token in base_domain(h)}

    # keep runtime predictable when crt.sh is huge
    if len(domains) > args.max_domains:
        domains = set(sorted(domains)[: args.max_domains])
    return hostnames, domains


def build_records(
    domains: set[str],
    launch_mode: str,
    search_mode: str,
    main_domain: str | None,
    workers: int,
    timeout: int,
) -> list[DomainRecord]:
    domains_sorted = sorted(domains)
    reg_map: dict[str, str] = {}
    redir_map: dict[str, str] = {}

    def reg_task(d: str) -> tuple[str, str]:
        return d, rdap_registration_date(d, timeout=timeout)

    def redir_task(d: str) -> tuple[str, str]:
        return d, redirect_target(d, timeout=min(timeout, 10))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for d, reg in ex.map(reg_task, domains_sorted):
            reg_map[d] = reg

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, workers // 2)) as ex:
        for d, target in ex.map(redir_task, domains_sorted):
            redir_map[d] = target

    records: list[DomainRecord] = []
    for d in domains_sorted:
        target = redir_map.get(d, "")
        group = target if target else (main_domain if main_domain and d == main_domain else d)
        records.append(
            DomainRecord(
                domain=d,
                reg_date=reg_map.get(d, ""),
                redirects_to=target,
                group_key=group,
                source_mode=launch_mode,
                search_mode=search_mode,
            )
        )
    return records


def record_sort_key(r: DomainRecord) -> tuple:
    # priority: known registration date, then date value, then redirects, then alpha
    unknown = 1 if not r.reg_date else 0
    date_value = r.reg_date if r.reg_date else "9999-12-31T23:59:59Z"
    redirects_rank = 0 if r.redirects_to else 1
    return (unknown, date_value, redirects_rank, r.domain)


def write_outputs(
    outdir: pathlib.Path,
    args: argparse.Namespace,
    hostnames: set[str],
    records: list[DomainRecord],
) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    ts = now_utc()
    hostnames_file = outdir / f"hostnames_raw_{ts}.txt"
    domains_file = outdir / f"domains_raw_{ts}.txt"
    enriched_file = outdir / f"enriched_sorted_{ts}.txt"
    grouped_file = outdir / f"grouped_by_redirect_target_{ts}.txt"
    summary_file = outdir / f"run_summary_{ts}.json"

    hostnames_file.write_text(
        "\n".join(sorted(hostnames)) + ("\n" if hostnames else "")
    )
    domains_file.write_text(
        "\n".join(sorted({r.domain for r in records})) + ("\n" if records else "")
    )

    sorted_records = sorted(records, key=record_sort_key)
    lines: list[str] = []
    for r in sorted_records:
        reg = r.reg_date if r.reg_date else "UNKNOWN"
        redirect_tag = f"*redirects to {r.redirects_to}*" if r.redirects_to else "-"
        lines.append(f"{reg}\t{r.domain}\t{redirect_tag}\tgroup={r.group_key}")
    enriched_file.write_text("\n".join(lines) + ("\n" if lines else ""))

    groups: dict[str, list[DomainRecord]] = {}
    for r in sorted_records:
        groups.setdefault(r.group_key, []).append(r)

    group_lines: list[str] = []
    for group in sorted(groups):
        group_lines.append(f"## {group}")
        for r in sorted(groups[group], key=record_sort_key):
            reg = r.reg_date if r.reg_date else "UNKNOWN"
            if r.redirects_to:
                group_lines.append(f"{reg}\t{r.domain}\t*redirects to {r.redirects_to}*")
            else:
                group_lines.append(f"{reg}\t{r.domain}")
        group_lines.append("")
    grouped_file.write_text("\n".join(group_lines))

    summary = {
        "launch_mode": args.launch_mode,
        "search_mode": args.search_mode,
        "query": args.query,
        "main_domain": args.main_domain,
        "hostnames_count": len(hostnames),
        "domains_count": len(records),
        "domains_with_registration_date": sum(1 for r in records if r.reg_date),
        "domains_with_redirect_target": sum(1 for r in records if r.redirects_to),
        "generated_at_utc": ts,
        "output_dir": str(outdir),
        "files": {
            "hostnames_raw": str(hostnames_file),
            "domains_raw": str(domains_file),
            "enriched_sorted": str(enriched_file),
            "grouped_by_redirect_target": str(grouped_file),
        },
    }
    summary_file.write_text(json.dumps(summary, indent=2) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Catalogue domains/hostnames with API and no-API launch modes."
    )
    parser.add_argument("--launch-mode", choices=LAUNCH_MODES, required=True)
    parser.add_argument("--search-mode", choices=SEARCH_MODES, required=True)
    parser.add_argument("--query", required=False, help="TLD, hostname term, or owner seed")
    parser.add_argument("--main-domain", default=None, help="Anchor domain for redirect grouping")
    # Accept accidental positional leftovers (e.g. unquoted *.moe glob expansion) without hard-failing.
    parser.add_argument("query_positional", nargs="*", help=argparse.SUPPRESS)

    parser.add_argument("--api-key", default=None)
    parser.add_argument("--api-key-file", default="/home/deck/shodan.txt")

    parser.add_argument("--max-pages", type=int, default=40, help="API mode page limit")
    parser.add_argument("--max-domains", type=int, default=10000, help="No-API domain cap")
    parser.add_argument(
        "--noapi-source",
        choices=("auto", "shodanx", "crtsh"),
        default="auto",
        help="no-api data source preference",
    )
    parser.add_argument("--max-ips-resolve", type=int, default=3000, help="max IPs to resolve via InternetDB")
    parser.add_argument("--verbose", action="store_true", help="verbose scraper diagnostics")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--workers", type=int, default=24)
    parser.add_argument("--output-dir", default="/home/deck/tmp/domain_catalog_runs")

    args, unknown = parser.parse_known_args()
    bad_unknown = [u for u in unknown if u.startswith("-")]
    if bad_unknown:
        parser.error(f"unrecognized arguments: {' '.join(bad_unknown)}")

    positional_tokens = list(args.query_positional) + [u for u in unknown if not u.startswith("-")]
    if not args.query and positional_tokens:
        args.query = positional_tokens[0]
        if len(positional_tokens) > 1:
            extras = " ".join(positional_tokens[1:4]) + (" ..." if len(positional_tokens) > 4 else "")
            print(f"[warn] ignoring extra positional arguments: {extras}", file=sys.stderr)
    elif args.query and positional_tokens:
        extras = " ".join(positional_tokens[:4]) + (" ..." if len(positional_tokens) > 4 else "")
        print(f"[warn] ignoring extra positional arguments: {extras}", file=sys.stderr)

    if not args.query:
        parser.error("--query is required")

    if args.main_domain:
        args.main_domain = base_domain(args.main_domain)
    elif args.search_mode == "OWNEDBY_SEARCH":
        args.main_domain = guess_main_domain(args.query)
    return args


def main() -> int:
    args = parse_args()
    root = pathlib.Path(args.output_dir)
    run_dir = root / f"{now_utc()}_{args.search_mode}_{sanitize_for_path(args.query)}"

    try:
        if args.launch_mode == "api":
            hostnames, domains = collect_api(args)
        else:
            hostnames, domains = collect_no_api(args)
    except Exception as exc:
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / f"run_summary_{now_utc()}.json").write_text(
            json.dumps(
                {
                    "launch_mode": args.launch_mode,
                    "search_mode": args.search_mode,
                    "query": args.query,
                    "result": "error",
                    "error": str(exc),
                    "generated_at_utc": now_utc(),
                },
                indent=2,
            )
            + "\n"
        )
        print(f"[error] run failed gracefully: {exc}", file=sys.stderr)
        return 1

    if not domains:
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "run_summary.json").write_text(
            json.dumps(
                {
                    "launch_mode": args.launch_mode,
                    "search_mode": args.search_mode,
                    "query": args.query,
                    "result": "no_domains_found",
                    "generated_at_utc": now_utc(),
                },
                indent=2,
            )
            + "\n"
        )
        print(f"[done] no domains found. summary: {run_dir / 'run_summary.json'}")
        return 0

    records = build_records(
        domains=domains,
        launch_mode=args.launch_mode,
        search_mode=args.search_mode,
        main_domain=args.main_domain,
        workers=max(4, args.workers),
        timeout=args.timeout,
    )
    write_outputs(run_dir, args, hostnames, records)
    print(f"[done] output written to: {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
