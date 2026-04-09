# ShodanX-g (Domain Catalog Edition)

CLI tool to catalogue unusual domains and hostnames with two launch modes and three search modes.

## Launch modes

- `api`: uses Shodan API (`--api-key` or `--api-key-file`)
- `no-api`: web-scraping workflow (Shodan-style facet/domain pages), with `crt.sh` fallback

## Search modes

- `TLD_KNOWN`
- `HOSTNAME_KNOWN`
- `OWNEDBY_SEARCH`

## Quick examples

```bash
python3 shodanx_domain_catalog.py \
  --launch-mode no-api \
  --noapi-source shodanx \
  --search-mode TLD_KNOWN \
  --query .moe
```

```bash
python3 shodanx_domain_catalog.py \
  --launch-mode api \
  --search-mode OWNEDBY_SEARCH \
  --query google.com \
  --api-key-file /home/deck/shodan.txt
```

## Output

Each run writes to a timestamped run directory and uses timestamped filenames:

- `hostnames_raw_<timestamp>.txt`
- `domains_raw_<timestamp>.txt`
- `enriched_sorted_<timestamp>.txt`
- `grouped_by_redirect_target_<timestamp>.txt`
- `run_summary_<timestamp>.json`

Sorting priority is:
1. Known registration date
2. Registration date value
3. Redirect grouping signal
4. Alphabetical

