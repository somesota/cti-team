# VirusTotal relationships

```bash
cti-team hunt virustotal --relationship <ip|domain|url|file> <id> <relationship> --limit 1000 --output <raw folder>
```

The object type is `ip`, not `ip_addresses`.

## The sets

| Object | Relationships, most useful first | Give |
|---|---|---|
| `ip` | `urls`, `communicating_files`, `downloaded_files`, `referrer_files`, `resolutions`, `historical_ssl_certificates` | URLs, hashes, domains, certificate fingerprints |
| `domain` | `urls`, `resolutions`, `subdomains`, `siblings`, `communicating_files`, `downloaded_files`, `referrer_files`, `historical_ssl_certificates` | URLs, addresses, subdomains, hashes, certificates |
| `url` | `downloaded_files`, `last_serving_ip_address`, `contacted_ips`, `contacted_domains`, `redirects_to`, `redirecting_urls`, `referrer_files`, `communicating_files` | Payloads, serving address, redirect chain |
| `file` | `contacted_urls`, `contacted_ips`, `contacted_domains`, `dropped_files`, `execution_parents`, `itw_urls`, `itw_ips`, `itw_domains`, `embedded_urls`, `embedded_ips`, `embedded_domains` | C2 URLs and hosts, dropped files, delivery URLs, the file that started it |

`urls` comes first for an address or a domain: skipping it is how a hunt reports "no URL on
this host" about a host that serves twenty.

## The budget

A full set costs 6 to 20 calls with paging, out of 500 a day at 4 a minute. Choose the
relationships the question needs, count the calls before starting, and write the count in the
trace.

## Reading a result

- A page holds 40 items. With more items than were read (`meta.count`, or a `next` cursor), the
  trace gives both numbers: "212 known, 100 read".
- An item can be an error object inside a successful answer: that item is a miss, to run again
  once or to note.
- An empty relationship is an answer; a 403 is not.

## When a relationship is denied

The public API refuses some relationships (403). Note it and take another road:

| Denied | Instead |
|---|---|
| `urls` of an address | `urlhaus --ip`, then `virustotal --url` per URL, then `itw_urls` of the main payload hashes |
| `downloaded_files` | `communicating_files` and `referrer_files`, then `virustotal --hash` |
| `historical_ssl_certificates` | `censys --ip` and `shodan --internetdb` |
