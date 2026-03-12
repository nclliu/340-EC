import re
import subprocess


# runs command and returns tuple of success, output
def run_command(
    cmd: list[str],
    timeout: int = 2,
    input_bytes: bytes | None = None,
) -> tuple[bool, str]:

    try:
        output = subprocess.check_output(
            cmd,
            timeout=timeout,
            stderr=subprocess.STDOUT,
            input=input_bytes,
        ).decode("utf-8", errors="replace")
        return True, output
    except FileNotFoundError:
        return False, f"Missing command: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return False, f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except subprocess.CalledProcessError as exc:
        output = exc.output.decode("utf-8", errors="replace")
        return False, output


def unique_preserve_order(values: list[str]) -> list[str]:
    seen = set()
    output = []
    for value in values:
        if value not in seen:
            seen.add(value)
            output.append(value)
    return output


# used google for this
def parse_ipv4_candidates(text: str) -> list[str]:
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)

def parse_ipv6_candidates(text: str) -> list[str]:
    return re.findall(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b", text)
