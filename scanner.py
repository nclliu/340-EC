import http.client
import ipaddress
import maxminddb
import os
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from utils import run_command, unique_preserve_order

SKIP = object()


class DomainScanner:
    def __init__(
        self, dns_resolvers: list[str] | None = None, max_redirects: int = 10
    ) -> None:
        self.dns_resolvers = dns_resolvers or self.default_dns_resolvers()
        self.max_redirects = max_redirects
        self.http_timeout = 3

    # returns results dictionary for domain
    def scan_domain(self, domain: str) -> dict[str, Any]:
        result: dict[str, Any] = {"scan_time": self.scan_time()}

        ipv4 = self.scan_ipv4_addresses(domain)
        if ipv4 is not SKIP:
            result["ipv4_addresses"] = ipv4

        ipv6 = self.scan_ipv6_addresses(domain)
        if ipv6 is not SKIP:
            result["ipv6_addresses"] = ipv6

        http_trace = self.http_trace_from_http(domain)

        http_server = self.scan_http_server(domain, http_trace)
        if http_server is not SKIP:
            result["http_server"] = http_server

        insecure_http = self.scan_insecure_http(http_trace)
        if insecure_http is not SKIP:
            result["insecure_http"] = insecure_http

        redirect_to_https = self.scan_redirect_to_https(http_trace)
        if redirect_to_https is not SKIP:
            result["redirect_to_https"] = redirect_to_https

        hsts = self.scan_hsts(http_trace)
        if hsts is not SKIP:
            result["hsts"] = hsts

        tls_versions = self.scan_tls_versions(domain)
        if tls_versions is not SKIP:
            result["tls_versions"] = tls_versions

        root_ca = self.scan_root_ca(domain)
        if root_ca is not SKIP:
            result["root_ca"] = root_ca

        ipv4_list = ipv4 if isinstance(ipv4, list) else []

        rdns_names = self.scan_rdns_names(ipv4_list)
        if rdns_names is not SKIP:
            result["rdns_names"] = rdns_names

        rtt_range = self.scan_rtt_range(ipv4_list)
        if rtt_range is not SKIP:
            result["rtt_range"] = rtt_range

        geo_locations = self.scan_geo_locations(ipv4_list)
        if geo_locations is not SKIP:
            result["geo_locations"] = geo_locations

        return result

    def scan_time(self) -> float:
        return time.time()

    # DNS A records
    def scan_ipv4_addresses(self, domain: str) -> list[str] | object:
        return self.scan_dns_records(domain, "A")

    # DNS AAAA records
    def scan_ipv6_addresses(self, domain: str) -> list[str] | object:
        return self.scan_dns_records(domain, "AAAA")

    # returns header if present else None
    def scan_http_server(
        self, domain: str, http_trace: dict[str, Any]
    ) -> str | None | object:
        final_headers = http_trace.get("final_headers")
        if not final_headers:
            https_trace = self.http_trace_from_url(f"https://{domain}/")
            final_headers = https_trace.get("final_headers")
            if not final_headers:
                return None
        return final_headers.get("server")

    def scan_insecure_http(self, http_trace: dict[str, Any]) -> bool | object:
        return bool(http_trace.get("http_reachable", False))

    def scan_redirect_to_https(self, http_trace: dict[str, Any]) -> bool | object:
        if not http_trace.get("http_reachable", False):
            return False
        final_url = http_trace.get("final_url")
        if not final_url:
            return False
        return urlparse(final_url).scheme.lower() == "https"

    def scan_hsts(self, http_trace: dict[str, Any]) -> bool | object:
        final_url = http_trace.get("final_url", "")
        final_headers = http_trace.get("final_headers", {})
        if urlparse(final_url).scheme.lower() != "https":
            return False
        return "strict-transport-security" in final_headers

    def scan_tls_versions(self, domain: str) -> list[str] | object:
        version_flags = [
            ("SSLv2", "-ssl2"),
            ("SSLv3", "-ssl3"),
            ("TLSv1.0", "-tls1"),
            ("TLSv1.1", "-tls1_1"),
            ("TLSv1.2", "-tls1_2"),
            ("TLSv1.3", "-tls1_3"),
        ]

        supported = []
        saw_any_output = False

        for label, flag in version_flags:
            success, output = run_command(
                [
                    "openssl",
                    "s_client",
                    flag,
                    "-connect",
                    f"{domain}:443",
                    "-servername",
                    domain,
                ],
                timeout=5,
                input_bytes=b"",
            )

            if output.startswith("Missing command:"):
                print("Skipping tls_versions scan, missing command 'openssl'")
                return SKIP

            lowered = output.lower()
            if "unknown option" in lowered or "unsupported protocol" in lowered:
                continue

            if success or output:
                saw_any_output = True
            
            handshake_succeeded = False
            lowered = output.lower()
            failure_words = [
                "handshake failure",
                "no peer certificate available",
                "cipher is (none)",
                "wrong version number",
                "alert protocol version",
                "connection refused",
                "connection timed out",
            ]
            if any(marker in lowered for marker in failure_words):
                handshake_succeeded = False
            else:
                handshake_succeeded =  "protocol" in lowered and (
                    "verify return code" in lowered or "cipher is" in lowered
                )

            if handshake_succeeded:
                supported.append(label)

        if not saw_any_output:
            return []
        return supported

    # find root ca name
    def scan_root_ca(self, domain: str) -> str | None | object:
        success, output = run_command(
            [
                "openssl",
                "s_client",
                "-showcerts",
                "-connect",
                f"{domain}:443",
                "-servername",
                domain,
            ],
            timeout=6,
            input_bytes=b"",
        )

        if output.startswith("Missing command:"):
            print("Skipping root_ca scan, missing command 'openssl'")
            return SKIP

        if not success and "no peer certificate available" in output.lower():
            return None

        orgs = self.extract_issuer_organizations(output)
        if not orgs:
            return None

        return orgs[-1]

    def scan_rdns_names(self, ipv4_addresses: list[str]) -> list[str] | object:
        names = []
        for ip in ipv4_addresses:
            for resolver in self.dns_resolvers:
                success, output = run_command(
                    ["nslookup", "-type=PTR", ip, resolver], timeout=3
                )
                if output.startswith("Missing command:"):
                    print("Skipping rdns_names scan: missing command 'nslookup'")
                    return SKIP
                if not success:
                    continue
                names.extend(self.parse_nslookup_ptr_names(output))

        cleaned = [name.rstrip(".") for name in names if name]
        return unique_preserve_order(cleaned)

    def scan_rtt_range(self, ipv4_addresses: list[str]) -> list[float] | None | object:
        ports = [443, 80, 22]
        rtts_ms = []
        for ip in ipv4_addresses:
            ip_rtt = self.measure_ip_rtt(ip, ports)
            if ip_rtt is not None:
                rtts_ms.append(ip_rtt)

        if not rtts_ms:
            return None

        return [round(min(rtts_ms), 3), round(max(rtts_ms), 3)]

    def scan_geo_locations(self, ipv4_addresses: list[str]) -> list[str] | object:
        path = "GeoLite2-City.mmdb"
        if not os.path.exists(path):
            print(
                f"Skipping geo_locations scan: missing '{path}' in current directory"
            )
            return SKIP

        locations = []
        try:
            with maxminddb.open_database(path) as reader:
                for ip in ipv4_addresses:
                    record = reader.get(ip)
                    if not record:
                        continue
                    location = self.format_geo_location(record)
                    if location:
                        locations.append(location)
        except OSError as exc:
            print(f"Skipping geo_locations scan, failed to open DB ({exc})")
            return SKIP

        return unique_preserve_order(locations)

    def scan_dns_records(self, domain: str, record_type: str) -> list[str] | object:
        addresses = []
        repeats = 2
        for resolver in self.dns_resolvers:
            for _ in range(repeats):
                success, output = run_command(
                    ["nslookup", f"-type={record_type}", domain, resolver], timeout=3
                )
                if output.startswith("Missing command:"):
                    print(
                        f"Skipping {record_type} DNS scan: missing command 'nslookup'",
                    )
                    return SKIP
                if not success:
                    continue
                addresses.extend(
                    self.parse_nslookup_addresses(output, record_type, resolver)
                )
        return unique_preserve_order(addresses)

    def parse_nslookup_addresses(
        self, output: str, record_type: str, resolver: str
    ) -> list[str]:
        candidates = []
        resolver_ips = set()

        try:
            resolver_ips.add(str(ipaddress.ip_address(resolver)))
        except ValueError:
            pass

        for line in output.splitlines():
            stripped = line.strip()
            lowered = stripped.lower()
            if lowered.startswith("address:") or lowered.startswith("addresses:"):
                after_colon = stripped.split(":", 1)[1].strip()
                for token in re.findall(r"[0-9A-Fa-f:.]+", after_colon):
                    ip = self.normalize_ip(token)
                    if not ip:
                        continue
                    if ip in resolver_ips:
                        continue
                    if record_type == "A" and self.ip_version(ip) == 4:
                        candidates.append(ip)
                    if record_type == "AAAA" and self.ip_version(ip) == 6:
                        candidates.append(ip)

        return candidates

    def parse_nslookup_ptr_names(self, output: str) -> list[str]:
        names = []
        for line in output.splitlines():
            stripped = line.strip()
            if " name =" in stripped:
                rhs = stripped.split(" name =", 1)[1].strip()
                if rhs:
                    names.append(rhs)
            elif stripped.lower().startswith("name ="):
                rhs = stripped.split("=", 1)[1].strip()
                if rhs:
                    names.append(rhs)
        return names

    def http_trace_from_http(self, domain: str) -> dict[str, Any]:
        return self.http_trace_from_url(f"http://{domain}/")

    def http_trace_from_url(self, start_url: str) -> dict[str, Any]:
        current_url = start_url
        visited = []

        for _ in range(self.max_redirects + 1):
            visited.append(current_url)
            response = self.request_url_once(current_url)
            if response is None:
                return {
                    "http_reachable": False,
                    "final_url": None,
                    "final_headers": {},
                    "visited": visited,
                }

            status = response["status"]
            headers = response["headers"]
            location = headers.get("location")
            if 300 <= status < 400 and location:
                current_url = urljoin(current_url, location)
                continue

            return {
                "http_reachable": True,
                "final_url": current_url,
                "final_headers": headers,
                "visited": visited,
            }

        return {
            "http_reachable": True,
            "final_url": current_url,
            "final_headers": {},
            "visited": visited,
        }

    def request_url_once(self, url: str) -> dict[str, Any] | None:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            return None

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        try:
            if scheme == "https":
                context = ssl._create_unverified_context()
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host,
                    parsed.port or 443,
                    timeout=self.http_timeout,
                    context=context,
                )
            elif scheme == "http":
                conn = http.client.HTTPConnection(
                    host, parsed.port or 80, timeout=self.http_timeout
                )
            else:
                return None

            conn.request("GET", path, headers={"Host": host, "User-Agent": "scan.py"})
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            resp.read(4096)
            conn.close()
            return {"status": resp.status, "headers": headers}
        except (socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError):
            return None

    def measure_ip_rtt(self, ip: str, ports: list[int]) -> float | None:
        best_ms = None
        for port in ports:
            start = time.perf_counter()
            try:
                sock = socket.create_connection((ip, port), timeout=2)
                sock.close()
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                if best_ms is None or elapsed_ms < best_ms:
                    best_ms = elapsed_ms
            except OSError:
                continue
        return best_ms

    def extract_issuer_organizations(self, text: str) -> list[str]:
        orgs = []

        for line in text.splitlines():
            stripped = line.strip()
            if "issuer=" in stripped:
                match = re.search(r"O\s*=\s*([^,/]+)", stripped)
                if match:
                    orgs.append(match.group(1).strip())
                slash_match = re.search(r"/O=([^/]+)", stripped)
                if slash_match:
                    orgs.append(slash_match.group(1).strip())

            if stripped.startswith("i:"):
                slash_match = re.search(r"/O=([^/]+)", stripped)
                if slash_match:
                    orgs.append(slash_match.group(1).strip())
                comma_match = re.search(r"O\s*=\s*([^,/]+)", stripped)
                if comma_match:
                    orgs.append(comma_match.group(1).strip())

        return unique_preserve_order([org for org in orgs if org])

    def format_geo_location(self, record: dict[str, Any]) -> str | None:
        city = ((record.get("city") or {}).get("names") or {}).get("en")
        subdivisions = record.get("subdivisions") or []
        province = None
        if isinstance(subdivisions, list) and subdivisions:
            province = ((subdivisions[0] or {}).get("names") or {}).get("en")
        country = ((record.get("country") or {}).get("names") or {}).get("en")

        parts = [part for part in [city, province, country] if part]
        if not parts:
            return None
        return ", ".join(parts)

    def normalize_ip(self, token: str) -> str | None:
        token = token.strip().strip("[]")
        if "#" in token:
            token = token.split("#", 1)[0]
        try:
            return str(ipaddress.ip_address(token))
        except ValueError:
            return None

    def ip_version(self, ip: str) -> int | None:
        try:
            return ipaddress.ip_address(ip).version
        except ValueError:
            return None

    @staticmethod
    def default_dns_resolvers() -> list[str]:
        return [
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "208.67.222.222",
            "208.67.220.220",
        ]
