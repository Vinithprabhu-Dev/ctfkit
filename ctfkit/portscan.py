"""A small threaded TCP connect scanner. Only scan hosts you are allowed to test."""

import socket
from concurrent.futures import ThreadPoolExecutor

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
             1433, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]


def parse_ports(spec):
    """Parse '22,80,8000-8010' into a sorted list of unique ports."""
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            low, high = chunk.split("-", 1)
            low, high = int(low), int(high)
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


def check_port(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan(host, ports, timeout=1.0, workers=100):
    """Return the sorted list of open ports."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: check_port(host, p, timeout), ports))
    return [port for port, is_open in zip(ports, results) if is_open]


def _run(args):
    ports = TOP_PORTS if args.ports == "top" else parse_ports(args.ports)
    address = socket.gethostbyname(args.host)
    print("scanning %s (%s), %d ports" % (args.host, address, len(ports)))
    open_ports = scan(address, ports, args.timeout, args.workers)
    for port in open_ports:
        print("%5d/tcp  open  %s" % (port, service_name(port)))
    print("%d open" % len(open_ports))
    return 0


def register(sub):
    p = sub.add_parser("portscan", help="TCP connect scan (authorised targets only)")
    p.add_argument("host")
    p.add_argument("-p", "--ports", default="top", help="'top', or a list like 22,80,8000-8100")
    p.add_argument("-t", "--timeout", type=float, default=1.0)
    p.add_argument("-w", "--workers", type=int, default=100)
    p.set_defaults(func=_run)
