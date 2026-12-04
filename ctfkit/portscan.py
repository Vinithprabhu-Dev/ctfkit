"""A small threaded TCP connect scanner. Only scan hosts you are allowed to test."""

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor

from . import output

HTTP_PORTS = (80, 8000, 8080, 8443)
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
             1433, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8010' into a sorted list of unique ports."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            low_s, high_s = chunk.split("-", 1)
            low, high = int(low_s), int(high_s)
            if low > high:
                raise ValueError("bad port range: %s" % chunk)
            ports.update(range(low, high + 1))
        else:
            ports.add(int(chunk))
    if not ports:
        raise ValueError("no ports given")
    if min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(host: str, port: int, timeout: float = 2.0, probe: bytes = b"", max_bytes: int = 256) -> str:
    """Connect and return whatever the service says first, or "" if it stays silent.

    Many services (SSH, FTP, SMTP) announce themselves. For others, pass a
    probe such as b"HEAD / HTTP/1.0\\r\\n\\r\\n" to provoke a reply.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            if probe:
                conn.sendall(probe)
            data = conn.recv(max_bytes)
    except OSError:
        return ""
    return data.decode("latin-1").strip()


def probe_udp(host: str, port: int, timeout: float = 1.0, payload: bytes = b"\x00", max_bytes: int = 512) -> str:
    """Send one datagram and report what came back.

    Returns "open" if a reply arrived, "closed" if the host sent an ICMP
    port unreachable, and "open|filtered" if nothing came back. UDP cannot
    tell an open port from a silent or filtered one, so the last state is honest.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            sock.send(payload)
            sock.recv(max_bytes)
        except socket.timeout:
            return "open|filtered"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "open|filtered"
    return "open"


def scan(host: str, ports: list[int], timeout: float = 1.0, workers: int = 100) -> list[int]:
    """Return the sorted list of open ports."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: check_port(host, p, timeout), ports))
    return [port for port, is_open in zip(ports, results) if is_open]


def _run_udp(args: argparse.Namespace, address: str, ports: list[int]) -> int:
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        states = list(pool.map(lambda p: probe_udp(address, p, args.timeout), ports))
    rows = [(port, state) for port, state in zip(ports, states) if state != "closed"]
    if args.json:
        output.dump({"host": args.host, "address": address, "protocol": "udp",
                     "scanned": len(ports), "results": [{"port": p, "state": s} for p, s in rows]})
        return 0
    print("probing %s (%s), %d UDP ports" % (args.host, address, len(ports)))
    for port, state in rows:
        print("%5d/udp  %s" % (port, state))
    return 0


def _run(args: argparse.Namespace) -> int:
    ports = TOP_PORTS if args.ports == "top" else parse_ports(args.ports)
    address = socket.gethostbyname(args.host)
    if args.udp:
        return _run_udp(args, address, ports)
    open_ports = scan(address, ports, args.timeout, args.workers)
    if args.json:
        results = []
        for port in open_ports:
            probe = HTTP_PROBE if port in HTTP_PORTS else b""
            entry = {"port": port, "service": service_name(port)}
            if args.banner:
                entry["banner"] = grab_banner(address, port, args.timeout, probe)
            results.append(entry)
        output.dump({"host": args.host, "address": address, "scanned": len(ports), "open": results})
        return 0
    print("scanning %s (%s), %d ports" % (args.host, address, len(ports)))
    for port in open_ports:
        line = "%5d/tcp  open  %s" % (port, service_name(port))
        if args.banner:
            probe = HTTP_PROBE if port in HTTP_PORTS else b""
            banner = grab_banner(address, port, args.timeout, probe)
            if banner:
                line += "  | " + banner.splitlines()[0][:80]
        print(line)
    print("%d open" % len(open_ports))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("portscan", help="TCP connect scan (authorised targets only)")
    p.add_argument("host")
    p.add_argument("-p", "--ports", default="top", help="'top', or a list like 22,80,8000-8100")
    p.add_argument("-t", "--timeout", type=float, default=1.0)
    p.add_argument("-B", "--banner", action="store_true", help="read a service banner from open ports")
    p.add_argument("-u", "--udp", action="store_true", help="probe UDP instead of TCP")
    p.add_argument("-w", "--workers", type=int, default=100)
    output.add_json_flag(p)
    p.set_defaults(func=_run)
