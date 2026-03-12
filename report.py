import json
import sys
from collections import Counter
from typing import Any

from texttable import Texttable


TLS_ORDER = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
DOMAIN_KEYS = [
    "scan_time",
    "ipv4_addresses",
    "ipv6_addresses",
    "http_server",
    "insecure_http",
    "redirect_to_https",
    "hsts",
    "tls_versions",
    "root_ca",
    "rdns_names",
    "rtt_range",
    "geo_locations",
]

def load_results(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("JSON must be a dictionary")
    return data


def format_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        if not value:
            return "[]"
        return "[" + ", ".join(str(v) for v in value) + "]"
    return str(value)


def render_table(headers: list[str], rows: list[list[Any]]) -> str:
    table = Texttable(max_width=0)
    table.set_deco(Texttable.HEADER | Texttable.VLINES | Texttable.BORDER)
    table.set_cols_align(["l"] * len(headers))
    table.header(headers)

    if not rows:
        rows = [["(none)"] + [""] * (len(headers) - 1)]

    for row in rows:
        table.add_row([str(cell) for cell in row])

    return table.draw()


def build_domain_sections(results: dict[str, Any]) -> list[str]:
    sections = []
    for domain in sorted(results.keys()):
        info = results.get(domain, {})
        if not isinstance(info, dict):
            info = {}

        lines = [f"=== Domain: {domain} ==="]
        for key in DOMAIN_KEYS:
            if key in info:
                lines.append(f"{key}: {format_value(info[key])}")
            else:
                lines.append(f"{key}: N/A")

        extra_keys = sorted(key for key in info.keys() if key not in DOMAIN_KEYS)
        for key in extra_keys:
            lines.append(f"{key}: {format_value(info[key])}")

        sections.append("\n".join(lines))
    return sections


def build_rtt_table(results: dict[str, Any]) -> str:
    rows = []
    for domain, block in results.items():
        info = block if isinstance(block, dict) else {}
        rtt = info.get("rtt_range")
        if isinstance(rtt, list) and len(rtt) == 2:
            try:
                min_rtt = float(rtt[0])
                max_rtt = float(rtt[1])
            except (TypeError, ValueError):
                continue
            rows.append([domain, f"{min_rtt:.3f}", f"{max_rtt:.3f}"])

    rows.sort(key=lambda r: float(r[1]))
    return render_table(["domain", "min_rtt_ms", "max_rtt_ms"], rows)


def build_counter_table(counter: Counter[str], key_name: str) -> str:
    rows = [[key, value] for key, value in counter.most_common()]
    return render_table([key_name, "count"], rows)


def build_tls_feature_table(results: dict[str, Any]) -> str:
    total = len(results)
    if total == 0:
        return render_table(["feature", "percent"], [])

    feature_counts = []

    for tls_version in TLS_ORDER:
        count = 0
        for block in results.values():
            info = block if isinstance(block, dict) else {}
            versions = info.get("tls_versions") or []
            if isinstance(versions, list) and tls_version in versions:
                count += 1
        feature_counts.append((tls_version, count))

    features = [
        ("plain http", "insecure_http"),
        ("https redirect", "redirect_to_https"),
        ("hsts", "hsts"),
    ]
    for label, key in features:
        count = 0
        for block in results.values():
            info = block if isinstance(block, dict) else {}
            if info.get(key) is True:
                count += 1
        feature_counts.append((label, count))

    ipv6_count = 0
    for block in results.values():
        info = block if isinstance(block, dict) else {}
        ipv6 = info.get("ipv6_addresses")
        if isinstance(ipv6, list) and len(ipv6) > 0:
            ipv6_count += 1
    feature_counts.append(("ipv6", ipv6_count))

    rows = []
    for feature, count in feature_counts:
        pct = 100.0 * count / total
        rows.append([feature, f"{pct:.2f}% ({count}/{total})"])
    return render_table(["feature", "percent"], rows)


def build_report_text(results: dict[str, Any]) -> str:
    domain_sections = build_domain_sections(results)

    root_ca_count = Counter()
    web_server_count = Counter()
    for block in results.values():
        info = block if isinstance(block, dict) else {}

        root_ca = info.get("root_ca")
        if isinstance(root_ca, str) and root_ca.strip():
            root_ca_count[root_ca.strip()] += 1

        server = info.get("http_server")
        if isinstance(server, str) and server.strip():
            web_server_count[server.strip()] += 1

    report = []
    report.append("Network Scan Report")
    report.append(f"Total domains: {len(results)}")
    report.append("")
    report.append("Domain Details")
    report.append("")
    report.append("\n\n".join(domain_sections))
    report.append("")
    report.append("RTT Ranges From Fastest to Slowest")
    report.append(build_rtt_table(results))
    report.append("")
    report.append("Root CA Popularity")
    report.append(build_counter_table(root_ca_count, "root_ca"))
    report.append("")
    report.append("Web Server Popularity")
    report.append(build_counter_table(web_server_count, "http_server"))
    report.append("")
    report.append("TLS and Feature Support")
    report.append(build_tls_feature_table(results))
    return "\n".join(report) + "\n"


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("please enter in form: python3/python report.py [input_file.json] [output_file.txt]")
        sys.exit(-1)

    input_file = sys.argv[1]
    output_file = sys.argv[2]

    try:
        results = load_results(input_file)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"Error reading input JSON '{input_file}': {exc}")
        sys.exit(-1)

    report_text = build_report_text(results)

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(report_text)


if __name__ == "__main__":
    main()
