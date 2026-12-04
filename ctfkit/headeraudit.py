"""Check a web server's security headers. Only test sites you are allowed to test."""

import argparse
import urllib.error
import urllib.request

from . import output

# (header, why it matters)
EXPECTED = [
    ("Strict-Transport-Security", "forces HTTPS on later visits"),
    ("Content-Security-Policy", "limits where scripts and other content can load from"),
    ("X-Content-Type-Options", "stops browsers guessing content types (should be nosniff)"),
    ("X-Frame-Options", "blocks clickjacking (or use CSP frame-ancestors)"),
    ("Referrer-Policy", "controls what URL information leaks to other sites"),
    ("Permissions-Policy", "restricts browser features such as camera and geolocation"),
]
LEAKY = ("Server", "X-Powered-By", "X-AspNet-Version")


def audit(headers: dict[str, str], is_https: bool = True) -> list[tuple[str, str]]:
    """Return a list of (level, message). Header names are matched case-insensitively."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings = []
    for name, reason in EXPECTED:
        if name.lower() == "strict-transport-security" and not is_https:
            continue
        if name.lower() not in lower:
            if name == "X-Frame-Options" and "frame-ancestors" in lower.get("content-security-policy", ""):
                continue
            findings.append(("missing", "%s: %s" % (name, reason)))
    if lower.get("x-content-type-options", "nosniff").lower() != "nosniff":
        findings.append(("weak", "X-Content-Type-Options should be nosniff, got %r" % lower["x-content-type-options"]))
    hsts = lower.get("strict-transport-security", "")
    if hsts:
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age=") and part[8:].isdigit() and int(part[8:]) < 15552000:
                findings.append(("weak", "HSTS max-age is under 180 days"))
    csp = lower.get("content-security-policy", "")
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        findings.append(("weak", "CSP allows unsafe-inline or unsafe-eval"))
    for name in LEAKY:
        if name.lower() in lower:
            findings.append(("info", "%s reveals software details: %s" % (name, lower[name.lower()])))
    return findings


def fetch_headers(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
    """Return (status, headers dict, final_url) using a HEAD request."""
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("url must start with http:// or https://")
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ctfkit-headeraudit"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.geturl()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), url


def _run(args: argparse.Namespace) -> int:
    status, headers, final = fetch_headers(args.url, args.timeout)
    findings = audit(headers, final.lower().startswith("https://"))
    failed = any(level in ("missing", "weak") for level, _ in findings)
    if args.json:
        output.dump({"url": final, "status": status, "failed": failed,
                     "findings": [{"level": l, "message": m} for l, m in findings]})
        return 1 if failed else 0
    print("%s -> HTTP %d" % (final, status))
    for level, message in findings:
        print("[%s] %s" % (level, message))
    if not findings:
        print("no issues found")
    return 1 if failed else 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("headeraudit", help="audit a site's HTTP security headers (authorised targets only)")
    p.add_argument("url")
    p.add_argument("-t", "--timeout", type=float, default=10.0)
    output.add_json_flag(p)
    p.set_defaults(func=_run)
