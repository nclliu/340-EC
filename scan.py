import json
import sys

from scanner import DomainScanner


def get_domains(input_file):
    domains = []
    with open(input_file, "r", encoding="utf-8") as f:
        for line in f:
            domain = line.strip()
            if not domain:
                continue
            domains.append(domain)
    return domains


def main():
    if len(sys.argv) != 3:
        sys.stderr.write("please enter in form: python3/python scan.py [input_file.txt] [output_file.json]")
        sys.exit(-1)
    input_file = sys.argv[1]
    output_file = sys.argv[2]

    try:
        domains = get_domains(input_file)
    except OSError as exc:
        sys.stderr.write(f"Error reading input file '{input_file}': {exc}")
        sys.exit(-1)

    print(f"loaded {len(domains)} domains from {input_file}")
    scanner = DomainScanner()
    results = {}
    for i, domain in enumerate(domains, start=1):
        results[domain] = scanner.scan_domain(domain)
        print(f"finished domain {i}/{len(domains)}: {domain}")

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, sort_keys=True, indent=4)
    print(f"wrote output to {output_file}")


if __name__ == "__main__":
    main()
