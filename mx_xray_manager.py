#!/usr/bin/env python3
"""Optional MX-SCRIPT Xray VMess/VLESS WebSocket and HTTPUpgrade manager.

The Xray listeners bind to loopback only. Nginx routes four exact, random paths
through the existing TLS/HTTP edge; no public Xray port or firewall rule is used.
"""

import base64
import grp
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.request import Request, urlopen


MANAGED_BY = "mxscript-xray-v1"
INSTALLER_REVISION = "f93961e31f713f507a0b7d1fa46714a624b3e081"
INSTALLER_SHA256 = "480a8efa4b595067c3575e6ee6d99a094caeb92d8b65049d307c31f3ecddfbfa"
INSTALLER_URL = (
    "https://raw.githubusercontent.com/XTLS/Xray-install/"
    + INSTALLER_REVISION
    + "/install-release.sh"
)

STATE_DIR = Path(os.environ.get("MX_XRAY_STATE_DIR", "/etc/mxscript/xray"))
STATE_FILE = STATE_DIR / "state.json"
CLIENTS_FILE = STATE_DIR / "clients.json"
NGINX_SNIPPET = STATE_DIR / "nginx-location.conf"
NGINX_LIMITS_FILE = Path(
    os.environ.get("MX_XRAY_NGINX_LIMITS_FILE", "/etc/nginx/conf.d/mxscript-xray-limits.conf")
)
NGINX_MAIN_CONFIG_FILE = Path(
    os.environ.get("MX_XRAY_NGINX_MAIN_CONFIG", "/etc/nginx/nginx.conf")
)
NGINX_FILE = Path(
    os.environ.get("MX_XRAY_NGINX_FILE", "/etc/nginx/sites-available/default")
)
HAPROXY_FILE = Path(
    os.environ.get("MX_XRAY_HAPROXY_FILE", "/etc/haproxy/haproxy.cfg")
)
XRAY_CONFIG = Path(
    os.environ.get("MX_XRAY_CONFIG_FILE", "/usr/local/etc/xray/config.json")
)
XRAY_BINARY = os.environ.get("MX_XRAY_BINARY", "/usr/local/bin/xray")
XRAY_API_ADDR = os.environ.get("MX_XRAY_API_ADDR", "127.0.0.1:39130")
EDGE_CONFIG_FILES = (
    Path(os.environ.get("MX_XRAY_EDGE_CONFIG", "/etc/mxscript/edge_cert.conf")),
    Path(os.environ.get("MX_XRAY_LEGACY_EDGE_CONFIG", "/etc/tdztunnel/edge_cert.conf")),
)
BACKEND_VMESS_PORT = int(os.environ.get("MX_XRAY_VMESS_PORT", "39123"))
BACKEND_VLESS_PORT = int(os.environ.get("MX_XRAY_VLESS_PORT", "39124"))
BACKEND_HTTPUPGRADE_PORT = int(os.environ.get("MX_XRAY_HTTPUPGRADE_PORT", "39125"))
BACKEND_VLESS_WS_TLS_PORT = int(os.environ.get("MX_XRAY_VLESS_WS_TLS_PORT", "39126"))
BACKEND_TROJAN_PORT = int(os.environ.get("MX_XRAY_TROJAN_PORT", "39127"))
NGINX_INCLUDE_MARKER = "# MX-SCRIPT Xray WS routes"
NGINX_INCLUDE_PATH = str(NGINX_SNIPPET)
NGINX_LIMITS_MARKER = "# MX-SCRIPT Xray per-client connection limits"
NGINX_LIMITS_ZONE = "mxscript_xray_clients"
HAPROXY_ROUTE_MARKER = "# MX-SCRIPT Xray VLESS-WS port-80 route"
HAPROXY_BACKEND_ROUTE_MARKER = "# MX-SCRIPT Xray VLESS-WS backend route"
EXPIRY_SERVICE_FILE = Path("/etc/systemd/system/mxscript-xray-expiry.service")
EXPIRY_TIMER_FILE = Path("/etc/systemd/system/mxscript-xray-expiry.timer")
CLIENT_PROTOCOLS = ("vmess", "vless", "vless_ws_tls", "httpupgrade", "trojan")
LEGACY_CLIENT_PROTOCOLS = ("vmess", "vless", "vless_ws_tls", "httpupgrade")
# Transports that must only be reachable through the TLS (HTTPS/443) edge.
# Trojan-WS is served on both edges from the same per-user path: TLS on 443
# and cleartext on port 80 (HAProxy port-80 route -> nginx_cleartext), exactly
# like VLESS-WS, so one account/password gives a TLS link and a non-TLS link.
TLS_ONLY_PROTOCOLS = ("vless_ws_tls",)
# Before Trojan was served on port 80 its routes were TLS-only; recognised so an
# existing install migrates instead of being refused as hand-edited.
LEGACY_TLS_ONLY_PROTOCOLS = ("vless_ws_tls", "trojan")
# Transports whose per-user paths are routed by the HAProxy port-80 marker route.
CLEARTEXT_ROUTE_PROTOCOLS = ("vless", "trojan")
CLIENT_PATH_STATE_KEYS = {
    "vmess": "vmess_path",
    "vless": "vless_path",
    "vless_ws_tls": "vless_ws_tls_path",
    "httpupgrade": "httpupgrade_path",
    "trojan": "trojan_path",
}
MAX_CLIENT_EXPIRY_DAYS = 36500
MAX_CLIENT_CONNECTIONS = 10000
POLICY_SCHEMA_VERSION = 1

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
WS_PATH_RE = re.compile(r"^/mxws-[A-Za-z0-9_-]{16,64}$")
# Trojan-WS paths read like the common "/trojan" style: a short word prefix,
# optionally followed by a generated per-client suffix ("/trojan-Ab12...").
TROJAN_PATH_RE = re.compile(r"^/[A-Za-z][A-Za-z0-9_]{1,23}(?:-[A-Za-z0-9_-]{12,64})?$")
DEFAULT_TROJAN_BASE_PATH = "/trojan"


def _configured_trojan_base_path():
    candidate = os.environ.get("MX_XRAY_TROJAN_PATH", DEFAULT_TROJAN_BASE_PATH).strip()
    if re.fullmatch(r"/[A-Za-z][A-Za-z0-9_]{1,23}", candidate or ""):
        return candidate
    return DEFAULT_TROJAN_BASE_PATH


TROJAN_BASE_PATH = _configured_trojan_base_path()


class XrayManagerError(RuntimeError):
    """A user-facing, safe-to-display manager error."""


def validate_domain(domain):
    domain = (domain or "").strip().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        raise XrayManagerError("Enter a valid public hostname for your own domain.")
    return domain.lower()


def validate_username(username):
    username = (username or "").strip()
    if not USERNAME_RE.fullmatch(username) or username in (".", ".."):
        raise XrayManagerError("Use 1–32 letters, numbers, dots, underscores, or hyphens.")
    return username


def validate_ws_path(path):
    if not (WS_PATH_RE.fullmatch(path or "") or TROJAN_PATH_RE.fullmatch(path or "")):
        raise XrayManagerError("The managed WebSocket path is invalid.")
    return path


def validate_trojan_path(path):
    if not TROJAN_PATH_RE.fullmatch(path or ""):
        raise XrayManagerError("The managed Trojan WebSocket path is invalid.")
    return path


def state_protocols(state):
    """Protocols this install serves: legacy installs have no Trojan keys until upgraded."""
    return tuple(
        protocol
        for protocol in CLIENT_PROTOCOLS
        if protocol in LEGACY_CLIENT_PROTOCOLS
        or (state.get(CLIENT_PATH_STATE_KEYS[protocol]) and state.get(protocol + "_port"))
    )


def _normalize_ws_paths(paths):
    if isinstance(paths, str):
        paths = [paths]
    normalized = []
    for path in paths or []:
        validate_ws_path(path)
        if path not in normalized:
            normalized.append(path)
    return normalized


def render_haproxy_vless_ws_route(paths, legacy_payload=False):
    """Match only generated cleartext VLESS-WS/Trojan-WS request paths and send them to Nginx.

    The multi-path ACL reads the whole buffered request (req.payload(0,0)), so a
    short WebSocket request (under 256 bytes) still matches; legacy_payload=True
    renders the older fixed 256-byte form, recognised only to migrate it.
    """
    paths = _normalize_ws_paths(paths)
    if not paths:
        return ""
    if len(paths) == 1:
        request_prefix = "GET {} HTTP/1.".format(paths[0])
        sample_length = len(request_prefix.encode("ascii"))
        acl = 'req.payload(0,{}) -m beg "{}"'.format(sample_length, request_prefix)
    else:
        alternatives = "|".join(path[1:] for path in paths)
        acl = 'req.payload(0,{}) -m reg "^GET /({}) HTTP/1\\."'.format(
            256 if legacy_payload else 0, alternatives
        )
    return (
        "    {}\n".format(HAPROXY_ROUTE_MARKER)
        + "    acl mxscript_xray_vless_ws {}\n".format(acl)
        + "    tcp-request content accept if mxscript_xray_vless_ws\n"
    )


def render_haproxy_vless_ws_backend_route():
    return (
        "    {}\n".format(HAPROXY_BACKEND_ROUTE_MARKER)
        + "    use_backend nginx_cleartext if mxscript_xray_vless_ws\n"
    )


def _haproxy_section_bounds(text, target_header):
    section_re = re.compile(
        r"(?m)^(?:global|defaults|frontend|backend|listen)(?:[ \t]+[^\n]*)?$"
    )
    headers = list(section_re.finditer(text))
    matches = [item for item in headers if item.group(0).strip() == target_header]
    if len(matches) != 1:
        raise XrayManagerError(
            "HAProxy config must contain exactly one {} section.".format(target_header)
        )
    match = matches[0]
    later_headers = [item for item in headers if item.start() > match.start()]
    end = later_headers[0].start() if later_headers else len(text)
    return match.start(), end


def inject_haproxy_vless_ws_route(text, paths):
    route = render_haproxy_vless_ws_route(paths)
    backend_route = render_haproxy_vless_ws_backend_route()
    start, end = _haproxy_section_bounds(text, "frontend port_80_edge")
    block = text[start:end]
    if route in block and backend_route in block:
        return text
    if HAPROXY_ROUTE_MARKER in text or HAPROXY_BACKEND_ROUTE_MARKER in text:
        raise XrayManagerError("An existing MX-SCRIPT Xray HAProxy route differs; no change was made.")
    if not re.search(r"(?m)^\s*mode\s+tcp\s*$", block):
        raise XrayManagerError("The port-80 HAProxy frontend is not in TCP mode.")
    if not re.search(r"(?m)^\s*bind\s+\*:80(?:\s|$)", block):
        raise XrayManagerError("The HTTP edge is not bound to public port 80.")
    if not re.search(r"(?m)^\s*default_backend\s+ws_ssh_bridge\s*$", block):
        raise XrayManagerError("The port-80 frontend no longer defaults to the WS-SSH bridge.")
    inspect_line = re.search(r"(?m)^\s*tcp-request\s+inspect-delay\s+[^\n]+\n", block)
    if not inspect_line:
        raise XrayManagerError("The port-80 HAProxy frontend has no TCP inspection delay.")
    direct_route = re.search(
        r"(?m)^\s*use_backend\s+direct_ssh\s+if\s+is_ssh\s*\n", block
    )
    if not direct_route:
        raise XrayManagerError("The port-80 frontend's direct SSH route is missing.")
    backend_start, backend_end = _haproxy_section_bounds(text, "backend nginx_cleartext")
    nginx_backend = text[backend_start:backend_end]
    if not re.search(r"(?m)^\s*server\s+\S+\s+127\.0\.0\.1:\d+(?:\s|$)", nginx_backend):
        raise XrayManagerError("The HAProxy Nginx HTTP backend is missing or not loopback-only.")
    block = block[: inspect_line.end()] + route + block[inspect_line.end() :]
    direct_route = re.search(
        r"(?m)^\s*use_backend\s+direct_ssh\s+if\s+is_ssh\s*\n", block
    )
    block = block[: direct_route.end()] + backend_route + block[direct_route.end() :]
    return text[:start] + block + text[end:]


def remove_haproxy_vless_ws_route(text, paths, legacy_payload=False):
    route = render_haproxy_vless_ws_route(paths, legacy_payload)
    backend_route = render_haproxy_vless_ws_backend_route()
    start, end = _haproxy_section_bounds(text, "frontend port_80_edge")
    block = text[start:end]
    has_route_marker = HAPROXY_ROUTE_MARKER in block
    has_backend_marker = HAPROXY_BACKEND_ROUTE_MARKER in block
    if not has_route_marker and not has_backend_marker:
        if HAPROXY_ROUTE_MARKER in text or HAPROXY_BACKEND_ROUTE_MARKER in text:
            raise XrayManagerError("The Xray HAProxy route marker is outside the port-80 frontend.")
        return text
    if (
        block.count(HAPROXY_ROUTE_MARKER) != 1
        or block.count(HAPROXY_BACKEND_ROUTE_MARKER) != 1
        or route not in block
        or backend_route not in block
    ):
        raise XrayManagerError("The managed Xray HAProxy route was changed; no change was made.")
    block = block.replace(route, "", 1)
    block = block.replace(backend_route, "", 1)
    return text[:start] + block + text[end:]


def replace_haproxy_vless_ws_route(text, old_paths, new_paths, old_legacy_payload=False):
    old_paths = _normalize_ws_paths(old_paths)
    new_paths = _normalize_ws_paths(new_paths)
    has_marker = HAPROXY_ROUTE_MARKER in text or HAPROXY_BACKEND_ROUTE_MARKER in text
    if has_marker:
        if not old_paths:
            raise XrayManagerError("The existing HAProxy Xray route cannot be identified safely.")
        text = remove_haproxy_vless_ws_route(text, old_paths, old_legacy_payload)
    if new_paths:
        text = inject_haproxy_vless_ws_route(text, new_paths)
    return text


def parse_edge_domain_file(path):
    """Read an EDGE_DOMAIN assignment without executing a shell config file."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return ""
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        match = re.match(r"^\s*EDGE_DOMAIN\s*=\s*(.*?)\s*$", line)
        if not match:
            continue
        raw = match.group(1)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
            raw = raw[1:-1]
        try:
            return validate_domain(raw)
        except XrayManagerError:
            return ""
    return ""


def domain_from_nginx(path):
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#") or not stripped.startswith("server_name "):
            continue
        names = stripped[len("server_name ") :].split(";", 1)[0].split()
        for name in names:
            if name != "_":
                try:
                    return validate_domain(name)
                except XrayManagerError:
                    continue
    return ""


def detect_domain(edge_config_files=None, nginx_file=None, environment=None):
    environment = os.environ if environment is None else environment
    configured = environment.get("MX_XRAY_DOMAIN", "").strip()
    if configured:
        return validate_domain(configured)
    for path in edge_config_files or EDGE_CONFIG_FILES:
        domain = parse_edge_domain_file(path)
        if domain:
            return domain
    domain = domain_from_nginx(nginx_file or NGINX_FILE)
    if domain:
        return domain
    return ""


def new_ws_path():
    return "/mxws-" + secrets_token(24)


def new_trojan_client_path(base_path=None):
    base = validate_trojan_path(base_path or TROJAN_BASE_PATH).split("-", 1)[0]
    return validate_trojan_path("{}-{}".format(base, secrets_token(12)))


def new_unique_ws_paths(count=3):
    paths = []
    while len(paths) < count:
        candidate = new_ws_path()
        if candidate not in paths:
            paths.append(candidate)
    return tuple(paths)


def secrets_token(length):
    # secrets is imported lazily to keep the pure config helpers lightweight.
    import secrets

    return secrets.token_urlsafe(length).rstrip("=")


def _client_entries(clients, protocol):
    id_field = "password" if protocol == "trojan" else "id"
    entries = []
    for username in sorted(clients):
        ids = clients[username]
        client_id = ids.get(protocol)
        if not client_id:
            continue
        try:
            parsed = uuid.UUID(client_id)
        except (ValueError, TypeError, AttributeError):
            raise XrayManagerError("The saved client registry contains an invalid ID.")
        if str(parsed) != client_id.lower():
            raise XrayManagerError("The saved client registry contains a malformed ID.")
        entries.append(
            {
                id_field: str(parsed),
                "level": 0,
                "email": "mxscript-{}@local".format(username),
            }
        )
    return entries


def build_server_config(
    domain,
    vmess_path,
    vless_path,
    clients,
    httpupgrade_path,
    vless_ws_tls_path,
    vmess_port=39123,
    vless_port=39124,
    httpupgrade_port=39125,
    vless_ws_tls_port=39126,
    trojan_path=None,
    trojan_port=39127,
):
    domain = validate_domain(domain)
    validate_ws_path(vmess_path)
    validate_ws_path(vless_path)
    validate_ws_path(httpupgrade_path)
    validate_ws_path(vless_ws_tls_path)
    paths = [vmess_path, vless_path, httpupgrade_path, vless_ws_tls_path]
    ports = [vmess_port, vless_port, httpupgrade_port, vless_ws_tls_port]
    if trojan_path is not None:
        validate_trojan_path(trojan_path)
        paths.append(trojan_path)
        ports.append(trojan_port)
    if len(set(paths)) != len(paths):
        raise XrayManagerError("Each Xray transport must use a separate WebSocket/HTTP path.")
    if len(set(ports)) != len(ports) or not all(1 <= port <= 65535 for port in ports):
        raise XrayManagerError("The local Xray listener ports are invalid.")
    if not isinstance(clients, dict):
        raise XrayManagerError("The saved client registry is invalid.")

    normalized = {}
    for username, ids in clients.items():
        safe_name = validate_username(username)
        if not isinstance(ids, dict):
            raise XrayManagerError("The saved client registry is invalid.")
        normalized[safe_name] = ids

    inbounds = [
            {
                "tag": "mxscript-vmess-ws",
                "listen": "127.0.0.1",
                "port": vmess_port,
                "protocol": "vmess",
                "settings": {"clients": _client_entries(normalized, "vmess")},
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": vmess_path, "host": domain},
                },
            },
            {
                "tag": "mxscript-vless-ws",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {
                    "users": _client_entries(normalized, "vless"),
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": vless_path, "host": domain},
                },
            },
            {
                "tag": "mxscript-vless-ws-tls-edge",
                "listen": "127.0.0.1",
                "port": vless_ws_tls_port,
                "protocol": "vless",
                "settings": {
                    "users": _client_entries(normalized, "vless_ws_tls"),
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": vless_ws_tls_path, "host": domain},
                },
            },
            {
                "tag": "mxscript-vless-httpupgrade",
                "listen": "127.0.0.1",
                "port": httpupgrade_port,
                "protocol": "vless",
                "settings": {
                    "users": _client_entries(normalized, "httpupgrade"),
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "httpupgrade",
                    "security": "none",
                    "httpupgradeSettings": {"path": httpupgrade_path, "host": domain},
                },
            },
    ]
    if trojan_path is not None:
        # Trojan over WebSocket; TLS is terminated by the shared HAProxy/Nginx 443 edge.
        inbounds.append(
            {
                "tag": "mxscript-trojan-ws-tls-edge",
                "listen": "127.0.0.1",
                "port": trojan_port,
                "protocol": "trojan",
                "settings": {"clients": _client_entries(normalized, "trojan")},
                "streamSettings": {
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": trojan_path, "host": domain},
                },
            }
        )
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        # MXT_HOT_APPLY: loopback-only API so clients are added/removed live
        "api": {"tag": "mxscript-api", "listen": XRAY_API_ADDR, "services": ["HandlerService"]},
    }


def build_vmess_link(domain, client_id, username, path, port=443):
    domain = validate_domain(domain)
    validate_username(username)
    validate_ws_path(path)
    profile = {
        "v": "2",
        "ps": "MX-SCRIPT {} VMess".format(username),
        "add": domain,
        "port": str(port),
        "id": str(uuid.UUID(client_id)),
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": domain,
        "path": path,
        "tls": "tls",
        "sni": domain,
        "alpn": "",
        "fp": "",
    }
    encoded = base64.b64encode(
        json.dumps(profile, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return "vmess://" + encoded


def build_vless_link(domain, client_id, username, path, port=80):
    """Build the requested cleartext VLESS-WS profile for the port-80 edge."""
    from urllib.parse import urlencode

    domain = validate_domain(domain)
    validate_username(username)
    validate_ws_path(path)
    query = urlencode(
        {
            "encryption": "none",
            "security": "none",
            "type": "ws",
            "host": domain,
            "path": path,
        }
    )
    label = "MX-SCRIPT {} VLESS-WS".format(username)
    return "vless://{}@{}:{}?{}#{}".format(
        uuid.UUID(client_id), domain, port, query, label
    )


def build_vless_ws_tls_link(domain, client_id, username, path, port=443):
    """Build a VLESS-WebSocket profile with TLS at the public edge."""
    from urllib.parse import urlencode

    domain = validate_domain(domain)
    validate_username(username)
    validate_ws_path(path)
    query = urlencode(
        {
            "encryption": "none",
            "security": "tls",
            "type": "ws",
            "host": domain,
            "path": path,
            "sni": domain,
            "alpn": "http/1.1",
        }
    )
    label = "MX-SCRIPT-{}-VLESS-WS-TLS".format(username)
    return "vless://{}@{}:{}?{}#{}".format(
        uuid.UUID(client_id), domain, port, query, label
    )


def build_vless_httpupgrade_link(domain, client_id, username, path, port=443):
    from urllib.parse import urlencode

    domain = validate_domain(domain)
    validate_username(username)
    validate_ws_path(path)
    query = urlencode(
        {
            "encryption": "none",
            "security": "tls",
            "type": "httpupgrade",
            "host": domain,
            "path": path,
            "sni": domain,
        }
    )
    label = "MX-SCRIPT {} VLESS-HTTPUpgrade".format(username)
    return "vless://{}@{}:{}?{}#{}".format(
        uuid.UUID(client_id), domain, port, query, label
    )


def build_trojan_ntls_link(domain, password, username, path, port=80):
    """Build the cleartext Trojan-WS link (port 80, no TLS) for a Trojan account."""
    return build_trojan_link(domain, password, username, path, port=port, tls=False)


def build_trojan_link(domain, password, username, path, port=443, tls=True):
    """Build a Trojan-WS share link in the field order MX-SCRIPT users expect.

    tls=True gives the 443 TLS link; tls=False gives the cleartext port-80 link
    for the same account, password, and path.
    """
    from urllib.parse import quote

    domain = validate_domain(domain)
    validate_username(username)
    validate_ws_path(path)
    if tls:
        query = "path={}&security=tls&host={}&type=ws&sni={}&allowInsecure=1&vcn={}".format(
            quote(path, safe="/"), domain, domain, domain
        )
    else:
        query = "path={}&security=none&host={}&type=ws".format(quote(path, safe="/"), domain)
    return "trojan://{}@{}:{}?{}#{}".format(
        uuid.UUID(password), domain, port, query, quote(username, safe="")
    )


def render_nginx_snippet(
    vmess_path,
    vless_path,
    httpupgrade_path,
    vless_ws_tls_path,
    vmess_port=39123,
    vless_port=39124,
    httpupgrade_port=39125,
    vless_ws_tls_port=39126,
    trojan_path=None,
    trojan_port=39127,
    trojan_tls_only=False,
):
    validate_ws_path(vmess_path)
    validate_ws_path(vless_path)
    validate_ws_path(httpupgrade_path)
    validate_ws_path(vless_ws_tls_path)
    routes = [
        (vmess_path, vmess_port),
        (vless_path, vless_port),
        (httpupgrade_path, httpupgrade_port),
        (vless_ws_tls_path, vless_ws_tls_port),
    ]
    if trojan_path is not None:
        routes.append((validate_trojan_path(trojan_path), trojan_port))
    if len({path for path, _ in routes}) != len(routes):
        raise XrayManagerError("Each Xray transport must use a separate WebSocket/HTTP path.")
    blocks = []
    for path, port in routes:
        tls_only = path == vless_ws_tls_path or (trojan_tls_only and path == trojan_path)
        tls_guard = "    if ($scheme != https) { return 404; }\n" if tls_only else ""
        blocks.append(
            "location = {path} {{\n"
            "{tls_guard}"
            "    proxy_pass http://127.0.0.1:{port};\n"
            "    proxy_http_version 1.1;\n"
            '    proxy_set_header Upgrade $http_upgrade;\n'
            '    proxy_set_header Connection "upgrade";\n'
            "    proxy_set_header Host $host;\n"
            "    proxy_set_header X-Real-IP $remote_addr;\n"
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            "    proxy_buffering off;\n"
            "    proxy_read_timeout 3600s;\n"
            "}}".format(path=path, port=port, tls_guard=tls_guard)
        )
    return "\n\n".join(blocks) + "\n"


def _client_route_specs(state, clients):
    specs = {}
    owners_by_path = {}
    for username in sorted(clients):
        validate_username(username)
        record = clients[username]
        if not isinstance(record, dict):
            raise XrayManagerError("The managed Xray client registry is invalid.")
        paths = record.get("paths") if isinstance(record.get("paths"), dict) else {}
        max_connections = record.get("max_connections", 0)
        if not isinstance(max_connections, int) or not 0 <= max_connections <= MAX_CLIENT_CONNECTIONS:
            raise XrayManagerError("A saved client connection limit is invalid.")
        for protocol in CLIENT_PROTOCOLS:
            if not record.get(protocol):
                continue
            if protocol not in state_protocols(state):
                raise XrayManagerError("A saved client uses a transport this install does not serve.")
            state_key = CLIENT_PATH_STATE_KEYS[protocol]
            external_path = validate_ws_path(paths.get(protocol, state[state_key]))
            internal_path = validate_ws_path(state[state_key])
            port = int(state[protocol + "_port"])
            owners_by_path.setdefault(external_path, set()).add(username)
            spec = {
                "path": external_path,
                "internal_path": internal_path,
                "protocol": protocol,
                "port": port,
                "username": username,
                "max_connections": max_connections,
                "limit_key": record.get("limit_key", ""),
            }
            existing = specs.get(external_path)
            if existing and (
                existing["protocol"] != protocol
                or existing["internal_path"] != internal_path
                or existing["port"] != port
            ):
                raise XrayManagerError("Two Xray transports use the same public WebSocket path.")
            if existing is None:
                specs[external_path] = spec

    for path, owners in owners_by_path.items():
        if len(owners) > 1 and any(clients[owner].get("max_connections", 0) for owner in owners):
            raise XrayManagerError(
                "Legacy clients share a WebSocket path; a per-client connection limit needs a unique path first."
            )
        if len(owners) == 1:
            spec = specs[path]
            if spec["max_connections"]:
                if not re.fullmatch(r"[A-Za-z0-9_-]{12,64}", spec["limit_key"] or ""):
                    raise XrayManagerError("A saved client connection-limit key is invalid.")
    return [specs[path] for path in sorted(specs)]


def _state_nginx_snippet(state, legacy=False):
    return render_nginx_snippet(
        state["vmess_path"],
        state["vless_path"],
        state["httpupgrade_path"],
        state["vless_ws_tls_path"],
        state["vmess_port"],
        state["vless_port"],
        state["httpupgrade_port"],
        state["vless_ws_tls_port"],
        **_trojan_kwargs(state, legacy)
    )


def _trojan_kwargs(state, legacy=False):
    if "trojan" not in state_protocols(state):
        return {}
    kwargs = {"trojan_path": state["trojan_path"], "trojan_port": int(state["trojan_port"])}
    if legacy:
        kwargs["trojan_tls_only"] = True
    return kwargs


def render_client_nginx_snippet(state, clients, legacy=False):
    """Render exact per-client paths, rewritten to the fixed loopback Xray paths.

    legacy=True renders the pre-port-80 layout (Trojan TLS-only) for migration checks.
    """
    if not clients:
        return _state_nginx_snippet(state, legacy)
    tls_only_protocols = LEGACY_TLS_ONLY_PROTOCOLS if legacy else TLS_ONLY_PROTOCOLS
    blocks = []
    for spec in _client_route_specs(state, clients):
        tls_guard = (
            "    if ($scheme != https) { return 404; }\n"
            if spec["protocol"] in tls_only_protocols
            else ""
        )
        limit_line = (
            "    limit_conn {} {};\n".format(NGINX_LIMITS_ZONE, spec["max_connections"])
            if spec["max_connections"]
            else ""
        )
        blocks.append(
            "location = {path} {{\n"
            "{tls_guard}"
            "{limit_line}"
            "    proxy_pass http://127.0.0.1:{port}{internal_path};\n"
            "    proxy_http_version 1.1;\n"
            '    proxy_set_header Upgrade $http_upgrade;\n'
            '    proxy_set_header Connection "upgrade";\n'
            "    proxy_set_header Host $host;\n"
            "    proxy_set_header X-Real-IP $remote_addr;\n"
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            "    proxy_buffering off;\n"
            "    proxy_read_timeout 3600s;\n"
            "}}".format(
                path=spec["path"],
                tls_guard=tls_guard,
                limit_line=limit_line,
                port=spec["port"],
                internal_path=spec["internal_path"],
            )
        )
    return "\n\n".join(blocks) + ("\n" if blocks else "")


def render_nginx_limits_file(state, clients):
    mappings = {}
    for spec in _client_route_specs(state, clients):
        if spec["max_connections"]:
            mappings[spec["path"]] = spec["limit_key"]
    lines = [
        NGINX_LIMITS_MARKER,
        "map $uri $mxscript_xray_client_key {",
        '    default "";',
    ]
    for path, key in sorted(mappings.items()):
        lines.append('    "{}" {};'.format(path, key))
    lines.extend(
        [
            "}",
            "limit_conn_zone $mxscript_xray_client_key zone={}:10m;".format(NGINX_LIMITS_ZONE),
            "",
        ]
    )
    return "\n".join(lines)


def _client_paths_for_protocol(state, clients, protocol):
    paths = []
    state_key = CLIENT_PATH_STATE_KEYS[protocol]
    for username in sorted(clients):
        record = clients[username]
        if not record.get(protocol):
            continue
        client_paths = record.get("paths") if isinstance(record.get("paths"), dict) else {}
        path = validate_ws_path(client_paths.get(protocol, state[state_key]))
        if path not in paths:
            paths.append(path)
    if not paths:
        paths.append(validate_ws_path(state[state_key]))
    return paths


def _trojan_client_paths(state, clients):
    """Public Trojan paths actually owned by clients (no base-path fallback)."""
    if "trojan" not in state_protocols(state):
        return []
    paths = []
    for username in sorted(clients):
        record = clients[username]
        if not record.get("trojan"):
            continue
        client_paths = record.get("paths") if isinstance(record.get("paths"), dict) else {}
        path = validate_ws_path(client_paths.get("trojan", state["trojan_path"]))
        if path not in paths:
            paths.append(path)
    return paths


def _cleartext_route_paths(state, clients, include_trojan=True):
    """Paths the HAProxy port-80 route sends to nginx_cleartext: VLESS-WS + Trojan-WS."""
    paths = list(_client_paths_for_protocol(state, clients, "vless"))
    if include_trojan:
        for path in _trojan_client_paths(state, clients):
            if path not in paths:
                paths.append(path)
    return paths


def _installed_cleartext_route(state, clients, frontend_text):
    """(paths, legacy_payload) of the port-80 route present now, or None.

    Besides the current form it recognises routes written by earlier releases: a
    VLESS-only route (before Trojan was served on port 80) and the fixed 256-byte
    payload ACL; both are migrated on the next apply.
    """
    combined = _cleartext_route_paths(state, clients)
    vless_only = _cleartext_route_paths(state, clients, include_trojan=False)
    for paths in (combined, vless_only):
        for legacy_payload in (False, True):
            if render_haproxy_vless_ws_route(paths, legacy_payload) in frontend_text:
                return paths, legacy_payload
    return None


def _installed_cleartext_route_paths(state, clients, frontend_text):
    found = _installed_cleartext_route(state, clients, frontend_text)
    return found[0] if found else None


def _matching_brace(text, open_index):
    depth = 0
    quote = None
    escaped = False
    in_comment = False
    for index in range(open_index, len(text)):
        char = text[index]
        if in_comment:
            if char == "\n":
                in_comment = False
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char == "#":
            in_comment = True
        elif char in ('"', "'"):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    raise XrayManagerError("Could not safely find the Nginx server-block boundary.")


def _server_block_for_domain(text, domain):
    target = validate_domain(domain)
    blocks = []
    for match in re.finditer(r"(?m)^[ \t]*server[ \t]*\{", text):
        open_index = text.find("{", match.start(), match.end())
        end_index = _matching_brace(text, open_index)
        block = text[match.start() : end_index + 1]
        for name_match in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", block):
            names = name_match.group(1).split()
            if target in names:
                blocks.append((match.start(), end_index, block))
                break
    if len(blocks) != 1:
        raise XrayManagerError(
            "Nginx must have exactly one server block for the selected domain; no config was changed."
        )
    return blocks[0]


def inject_nginx_include(text, domain, include_path):
    marker = NGINX_INCLUDE_MARKER
    line = "    include {}; {}".format(include_path, marker)
    if marker in text:
        matches = re.findall(r"(?m)^\s*include\s+([^;]+);\s*" + re.escape(marker) + r"\s*$", text)
        if matches == [include_path]:
            return text
        raise XrayManagerError("An unexpected MX-SCRIPT Xray marker already exists in Nginx.")

    start, end, block = _server_block_for_domain(text, domain)
    locations = list(re.finditer(r"(?m)^\s*location\s+/\s*\{", block))
    if len(locations) != 1:
        raise XrayManagerError(
            "Nginx needs one unambiguous `location / {` in the selected server block."
        )
    insert_at = start + locations[0].start()
    return text[:insert_at] + line + "\n" + text[insert_at:]


def remove_nginx_include(text, include_path):
    pattern = re.compile(
        r"(?m)^[ \t]*include[ \t]+" + re.escape(include_path)
        + r";[ \t]*" + re.escape(NGINX_INCLUDE_MARKER) + r"[ \t]*\r?\n?"
    )
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise XrayManagerError("Could not find exactly one managed Xray Nginx include.")
    return pattern.sub("", text, count=1)


def _atomic_write(path, data, mode=0o600, uid=None, gid=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise XrayManagerError("Refusing to replace a symbolic-link configuration file.")
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if uid is not None or gid is not None:
            os.chown(temporary, -1 if uid is None else uid, -1 if gid is None else gid)
        os.replace(temporary, str(path))
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def _write_json(path, value, mode=0o600, gid=None):
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write(path, data, mode=mode, uid=0 if os.geteuid() == 0 else None, gid=gid)


def _load_json(path, default=None):
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise XrayManagerError("Could not read a managed Xray JSON file: {}".format(exc))


def _xray_gid():
    try:
        return grp.getgrnam("xray").gr_gid
    except KeyError:
        return None


def _write_xray_config(config, destination=None):
    destination = XRAY_CONFIG if destination is None else Path(destination)
    gid = _xray_gid() if os.geteuid() == 0 else None
    _write_json(destination, config, mode=0o640, gid=gid)


def _run(command, timeout=60, check=True):
    return subprocess.run(command, check=check, timeout=timeout)


def _check_service_active(name):
    result = subprocess.run(
        ["systemctl", "is-active", "--quiet", name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.returncode == 0


def _ensure_free_loopback_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise XrayManagerError("The local backend port {} is already in use.".format(port))


def _core_is_installed():
    unit_files = (
        Path("/etc/systemd/system/xray.service"),
        Path("/usr/lib/systemd/system/xray.service"),
        Path("/lib/systemd/system/xray.service"),
    )
    return Path(XRAY_BINARY).exists() or any(path.exists() for path in unit_files)


def _download_installer():
    request = Request(INSTALLER_URL, headers={"User-Agent": "MX-SCRIPT-Xray-manager"})
    try:
        with urlopen(request, timeout=30) as response:
            data = response.read(2 * 1024 * 1024 + 1)
    except Exception as exc:
        raise XrayManagerError("Could not download the pinned official Xray installer: {}".format(exc))
    if len(data) > 2 * 1024 * 1024:
        raise XrayManagerError("The official installer response is unexpectedly large.")
    if hashlib.sha256(data).hexdigest() != INSTALLER_SHA256:
        raise XrayManagerError("The official Xray installer checksum did not match the pinned value.")
    return data


def _run_installer(data, action, check=True):
    fd, installer_path = tempfile.mkstemp(prefix="mx-xray-install-", suffix=".sh")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(installer_path, 0o700)
        return subprocess.run(["bash", installer_path, action], check=check, timeout=900)
    finally:
        try:
            os.unlink(installer_path)
        except OSError:
            pass


def _xray_test(config, work_path=None):
    if not Path(XRAY_BINARY).exists():
        raise XrayManagerError("Xray-core is not installed.")
    config_path = XRAY_CONFIG if work_path is None else Path(work_path)
    if work_path is None:
        _write_xray_config(config, config_path)
    _run([XRAY_BINARY, "run", "-test", "-config", str(config_path)], timeout=45)


def _copy_file(source, destination):
    source = Path(source)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(source), str(destination))


def _read_state():
    state = _load_json(STATE_FILE)
    if not state:
        raise XrayManagerError("The managed Xray feature is not installed.")
    if state.get("managed_by") != MANAGED_BY:
        raise XrayManagerError("The Xray state is not owned by this MX-SCRIPT manager.")
    return state


def _read_clients():
    value = _load_json(CLIENTS_FILE, {"clients": {}})
    if not isinstance(value, dict) or not isinstance(value.get("clients"), dict):
        raise XrayManagerError("The managed Xray client registry is invalid.")
    return value["clients"]


def _expected_config(state, clients):
    return build_server_config(
        state["domain"],
        state["vmess_path"],
        state["vless_path"],
        clients,
        state["httpupgrade_path"],
        state["vless_ws_tls_path"],
        state["vmess_port"],
        state["vless_port"],
        state["httpupgrade_port"],
        state["vless_ws_tls_port"],
        **_trojan_kwargs(state)
    )


def _clients_have_policy_metadata(clients):
    return all(
        isinstance(record, dict)
        and isinstance(record.get("paths"), dict)
        and bool(record.get("limit_key"))
        for record in clients.values()
    )


def _read_optional_bytes(path):
    try:
        return Path(path).read_bytes()
    except FileNotFoundError:
        return None


def _restore_file_snapshot(path, data, mode=0o600, gid=None):
    path = Path(path)
    if data is None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return
    _atomic_write(path, data, mode=mode, uid=0 if os.geteuid() == 0 else None, gid=gid)


def _client_policy_values(expiry_days, max_connections):
    try:
        expiry_days = int(expiry_days)
        max_connections = int(max_connections)
    except (TypeError, ValueError):
        raise XrayManagerError("Expiry days and maximum connections must be whole numbers.")
    if not 0 <= expiry_days <= MAX_CLIENT_EXPIRY_DAYS:
        raise XrayManagerError("Expiry days must be between 0 and {}.".format(MAX_CLIENT_EXPIRY_DAYS))
    if not 0 <= max_connections <= MAX_CLIENT_CONNECTIONS:
        raise XrayManagerError(
            "Maximum connections must be between 0 and {}.".format(MAX_CLIENT_CONNECTIONS)
        )
    return expiry_days, max_connections


def _expiry_from_days(expiry_days, now=None):
    expiry_days, _ = _client_policy_values(expiry_days, 0)
    if expiry_days == 0:
        return None
    return int(time.time() if now is None else now) + expiry_days * 86400


def _normalize_clients(state, clients, now=None):
    if not isinstance(clients, dict):
        raise XrayManagerError("The managed Xray client registry is invalid.")
    now = int(time.time() if now is None else now)
    normalized = {}
    served = state_protocols(state)
    base_paths = {
        protocol: validate_ws_path(state[CLIENT_PATH_STATE_KEYS[protocol]])
        for protocol in served
    }
    for username, old_record in clients.items():
        username = validate_username(username)
        if not isinstance(old_record, dict):
            raise XrayManagerError("The managed Xray client registry is invalid.")
        record = dict(old_record)
        paths = record.get("paths")
        if paths is None:
            paths = {}
        if not isinstance(paths, dict):
            raise XrayManagerError("A saved client's WebSocket paths are invalid.")
        normalized_paths = {}
        for protocol in CLIENT_PROTOCOLS:
            if protocol not in served:
                if record.get(protocol):
                    raise XrayManagerError(
                        "A saved client uses a transport this install does not serve."
                    )
                continue
            # A transport keeps a path when the client has an ID for it (or already
            # saved one); Trojan-only clients carry no VMess/VLESS paths.
            if not record.get(protocol) and protocol not in paths:
                continue
            normalized_paths[protocol] = validate_ws_path(paths.get(protocol, base_paths[protocol]))
        if len(set(normalized_paths.values())) != len(normalized_paths):
            raise XrayManagerError("One client cannot reuse a WebSocket path across transports.")
        record["paths"] = normalized_paths
        record["limit_key"] = record.get("limit_key") or secrets_token(18)
        if not re.fullmatch(r"[A-Za-z0-9_-]{12,64}", record["limit_key"]):
            raise XrayManagerError("A saved client connection-limit key is invalid.")
        try:
            record["created_at"] = int(record.get("created_at", now))
        except (TypeError, ValueError):
            raise XrayManagerError("A saved client creation time is invalid.")
        raw_expiry = record.get("expires_at")
        if raw_expiry in (None, "", 0, "0"):
            record["expires_at"] = None
        else:
            try:
                record["expires_at"] = int(raw_expiry)
            except (TypeError, ValueError):
                raise XrayManagerError("A saved client expiry time is invalid.")
        _, record["max_connections"] = _client_policy_values(
            0, record.get("max_connections", 0)
        )
        normalized[username] = record
    return normalized


def _new_client_paths(state, clients, protocols=None):
    protocols = tuple(protocols or state_protocols(state))
    used = {
        validate_ws_path(state[CLIENT_PATH_STATE_KEYS[protocol]])
        for protocol in state_protocols(state)
    }
    for record in clients.values():
        paths = record.get("paths") if isinstance(record, dict) else None
        if isinstance(paths, dict):
            used.update(validate_ws_path(path) for path in paths.values())
    result = {}
    for protocol in protocols:
        while True:
            if protocol == "trojan":
                candidate = new_trojan_client_path(state.get("trojan_path"))
            else:
                candidate = new_ws_path()
            if candidate not in used:
                used.add(candidate)
                result[protocol] = candidate
                break
    return result


def _assert_current_config_is_managed(state, clients):
    current = _load_json(XRAY_CONFIG)
    if _without_api(current) != _without_api(_expected_config(state, clients)):
        raise XrayManagerError(
            "The Xray config differs from MX-SCRIPT's managed version; no overwrite was made."
        )
    if clients and not _clients_have_policy_metadata(clients):
        expected_snippets = (_state_nginx_snippet(state), _state_nginx_snippet(state, legacy=True))
    else:
        expected_snippets = (
            render_client_nginx_snippet(state, clients),
            render_client_nginx_snippet(state, clients, legacy=True),
        )
    try:
        snippet = NGINX_SNIPPET.read_text(encoding="utf-8")
    except OSError:
        raise XrayManagerError("The managed Nginx route file is missing; no change was made.")
    if snippet not in expected_snippets:
        raise XrayManagerError("The managed Nginx route file was changed; no overwrite was made.")
    if state.get("client_policy_schema", 0) >= POLICY_SCHEMA_VERSION:
        try:
            current_limits = NGINX_LIMITS_FILE.read_text(encoding="utf-8")
        except OSError:
            raise XrayManagerError(
                "The managed Nginx connection-limit file is missing; no change was made."
            )
        if current_limits != render_nginx_limits_file(state, clients):
            raise XrayManagerError(
                "The managed Nginx connection-limit file was changed; no overwrite was made."
            )
    expected_backend = render_haproxy_vless_ws_backend_route()
    try:
        haproxy_text = HAPROXY_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read HAProxy config: {}".format(exc))
    start, end = _haproxy_section_bounds(haproxy_text, "frontend port_80_edge")
    frontend = haproxy_text[start:end]
    if (
        _installed_cleartext_route_paths(state, clients, frontend) is None
        or expected_backend not in frontend
    ):
        raise XrayManagerError("The managed Xray HAProxy route was changed; no overwrite was made.")


def _backup_config():
    backup = XRAY_CONFIG.with_name(XRAY_CONFIG.name + ".mxscript-backup")
    if XRAY_CONFIG.exists():
        _copy_file(XRAY_CONFIG, backup)
    return backup


def _restore_config(backup, existed):
    if existed and Path(backup).exists():
        _copy_file(backup, XRAY_CONFIG)
    elif XRAY_CONFIG.exists():
        XRAY_CONFIG.unlink()


def _normalized_ip_address(value):
    try:
        address = ipaddress.ip_address(str(value).split("%", 1)[0])
    except (TypeError, ValueError):
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _server_ip_addresses():
    try:
        result = subprocess.run(
            ["ip", "-j", "addr", "show"],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return set()
    if result.returncode != 0:
        return set()
    try:
        interfaces = json.loads(result.stdout or "[]")
    except (TypeError, json.JSONDecodeError):
        return set()
    addresses = set()
    if not isinstance(interfaces, list):
        return addresses
    for interface in interfaces:
        for info in interface.get("addr_info", []):
            address = _normalized_ip_address(info.get("local"))
            if address is not None:
                addresses.add(address)
    return addresses


def _ssh_connection_uses_this_server(ssh_connection=None, server_addresses=None):
    if ssh_connection is None:
        ssh_connection = os.environ.get("SSH_CONNECTION", "")
    fields = str(ssh_connection).split()
    if len(fields) < 4:
        return False
    peer = _normalized_ip_address(fields[0])
    local_endpoint = _normalized_ip_address(fields[2])
    if peer is None:
        return False
    if peer.is_loopback or peer == local_endpoint:
        return True
    if server_addresses is None:
        server_addresses = _server_ip_addresses()
    local_addresses = {
        address
        for address in (_normalized_ip_address(value) for value in server_addresses)
        if address is not None
    }
    return peer in local_addresses


def _assert_xray_apply_session_safe(
    xray_will_restart, ssh_connection=None, server_addresses=None
):
    if xray_will_restart and _ssh_connection_uses_this_server(
        ssh_connection, server_addresses
    ):
        raise XrayManagerError(
            "This SSH session appears to be routed through this VPS. Applying an Xray "
            "change restarts Xray and would disconnect it. Turn off the Xray tunnel, "
            "reconnect directly to the VPS, then try again. No files were changed."
        )



# ─── MXT_HOT_APPLY: change Xray users without restarting Xray ──────────────
def _without_api(config):
    if not isinstance(config, dict):
        return config
    return {k: v for k, v in config.items() if k != "api"}


def _users_key(settings):
    return "clients" if "clients" in settings else "users"


def _without_users(config):
    data = json.loads(json.dumps(_without_api(config)))
    for inbound in data.get("inbounds", []):
        settings = inbound.get("settings", {})
        settings.pop("clients", None)
        settings.pop("users", None)
    return data


def _api_is_live():
    try:
        r = subprocess.run([XRAY_BINARY, "api", "lsi", "-s", XRAY_API_ADDR],
                           capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _added_inbound_tags(old_config, new_config):
    old_tags = {i.get("tag") for i in old_config.get("inbounds", [])}
    return [i.get("tag") for i in new_config.get("inbounds", []) if i.get("tag") not in old_tags]


def _hot_apply_possible(old_config, new_config):
    """Only user lists change (or new inbounds are appended), and the API is live."""
    if not isinstance(old_config, dict) or "api" not in old_config:
        return False
    if not isinstance(new_config, dict) or "api" not in new_config:
        return False
    old_shape = _without_users(old_config)
    new_shape = _without_users(new_config)
    added = set(_added_inbound_tags(old_config, new_config))
    old_count = len(old_shape.get("inbounds", []))
    new_inbounds = new_shape.get("inbounds", [])
    # Existing inbounds must be untouched and in place; new ones may only be appended.
    if any(i.get("tag") in added for i in new_inbounds[:old_count]):
        return False
    new_shape["inbounds"] = new_inbounds[:old_count]
    if old_shape != new_shape:
        return False
    return _api_is_live()


def _hot_add_inbound(inbound):
    fd, tmp = tempfile.mkstemp(prefix=".mxscript-xray-adi-", suffix=".json", dir=str(XRAY_CONFIG.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"inbounds": [inbound]}, handle)
        r = subprocess.run([XRAY_BINARY, "api", "adi", "-s", XRAY_API_ADDR, tmp],
                           capture_output=True, text=True, timeout=30)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if r.returncode != 0:
        raise XrayManagerError("Xray live inbound add failed on {}: {}".format(
            inbound.get("tag"), (r.stderr or r.stdout).strip()[-300:]))


def _hot_apply_users(old_config, new_config):
    old_in = {i["tag"]: i for i in old_config.get("inbounds", [])}
    for inbound in new_config.get("inbounds", []):
        tag = inbound["tag"]
        if tag not in old_in:
            _hot_add_inbound(inbound)
            continue
        settings = inbound.get("settings", {})
        key = _users_key(settings)
        new_users = {u["email"]: u for u in settings.get(key, [])}
        old_settings = old_in.get(tag, {}).get("settings", {})
        old_users = {u["email"]: u for u in old_settings.get(_users_key(old_settings), [])}
        removed = [e for e in old_users if e not in new_users or old_users[e] != new_users[e]]
        added = [new_users[e] for e in new_users if e not in old_users or old_users[e] != new_users[e]]
        if removed:
            r = subprocess.run([XRAY_BINARY, "api", "rmu", "-s", XRAY_API_ADDR, "-tag=" + tag] + removed,
                               capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                raise XrayManagerError("Xray live remove failed on {}: {}".format(tag, (r.stderr or r.stdout).strip()[-300:]))
        if added:
            part = json.loads(json.dumps(inbound))
            part["settings"][key] = added
            fd, tmp = tempfile.mkstemp(prefix=".mxscript-xray-adu-", suffix=".json", dir=str(XRAY_CONFIG.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"inbounds": [part]}, handle)
                r = subprocess.run([XRAY_BINARY, "api", "adu", "-s", XRAY_API_ADDR, tmp],
                                   capture_output=True, text=True, timeout=30)
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            if r.returncode != 0:
                raise XrayManagerError("Xray live add failed on {}: {}".format(tag, (r.stderr or r.stdout).strip()[-300:]))


def _apply_clients(state, clients, start_xray=True, previous_state=None):
    previous_clients = _read_clients()
    previous_state = previous_state or state
    _assert_current_config_is_managed(previous_state, previous_clients)
    if previous_state is not state:
        previous_clients = _normalize_clients(state, previous_clients)
    clients = _normalize_clients(state, clients)
    next_state = dict(state)
    next_state["client_policy_schema"] = POLICY_SCHEMA_VERSION
    if previous_state is not state:
        for protocol in state_protocols(state):
            if protocol not in state_protocols(previous_state):
                _ensure_free_loopback_port(int(state[protocol + "_port"]))
    next_config = _expected_config(state, clients)
    next_snippet = render_client_nginx_snippet(state, clients)
    next_limits = render_nginx_limits_file(state, clients)
    next_vless_paths = _cleartext_route_paths(state, clients)
    try:
        current_haproxy = HAPROXY_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read HAProxy config: {}".format(exc))
    _fs, _fe = _haproxy_section_bounds(current_haproxy, "frontend port_80_edge")
    installed = _installed_cleartext_route(state, previous_clients, current_haproxy[_fs:_fe])
    old_vless_paths, old_legacy_payload = installed or (
        _cleartext_route_paths(state, previous_clients), False
    )
    next_haproxy = replace_haproxy_vless_ws_route(
        current_haproxy, old_vless_paths, next_vless_paths, old_legacy_payload
    )

    XRAY_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=".mxscript-xray-test-", suffix=".json", dir=str(XRAY_CONFIG.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(next_config, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(temp_name, 0o640)
        gid = _xray_gid()
        if gid is not None and os.geteuid() == 0:
            os.chown(temp_name, 0, gid)
        _xray_test(next_config, temp_name)
    finally:
        try:
            os.unlink(temp_name)
        except OSError:
            pass

    snapshots = {
        STATE_FILE: _read_optional_bytes(STATE_FILE),
        XRAY_CONFIG: _read_optional_bytes(XRAY_CONFIG),
        CLIENTS_FILE: _read_optional_bytes(CLIENTS_FILE),
        NGINX_SNIPPET: _read_optional_bytes(NGINX_SNIPPET),
        NGINX_LIMITS_FILE: _read_optional_bytes(NGINX_LIMITS_FILE),
        HAPROXY_FILE: _read_optional_bytes(HAPROXY_FILE),
    }
    xray_was_active = _check_service_active("xray.service")
    old_xray_config = _load_json(XRAY_CONFIG)
    xray_changed = old_xray_config != next_config
    hot_apply = xray_was_active and _hot_apply_possible(old_xray_config, next_config)
    nginx_changed = (
        snapshots[NGINX_SNIPPET] != next_snippet.encode("utf-8")
        or snapshots[NGINX_LIMITS_FILE] != next_limits.encode("utf-8")
    )
    haproxy_changed = snapshots[HAPROXY_FILE] != next_haproxy.encode("utf-8")
    haproxy_mode = HAPROXY_FILE.stat().st_mode & 0o777
    _assert_xray_apply_session_safe(
        xray_was_active and not hot_apply and (xray_changed or start_xray)
    )
    xray_touched = False
    try:
        _write_json(STATE_FILE, next_state, mode=0o600)
        _write_xray_config(next_config)
        _write_json(CLIENTS_FILE, {"clients": clients}, mode=0o600)
        _atomic_write(NGINX_SNIPPET, next_snippet.encode("utf-8"), mode=0o644, uid=0)
        _atomic_write(NGINX_LIMITS_FILE, next_limits.encode("utf-8"), mode=0o644, uid=0)
        if haproxy_changed:
            _atomic_write(
                HAPROXY_FILE,
                next_haproxy.encode("utf-8"),
                mode=haproxy_mode,
                uid=0,
            )
        if nginx_changed:
            _run(["nginx", "-t"], timeout=45)
        if haproxy_changed:
            _run(["haproxy", "-c", "-f", str(HAPROXY_FILE)], timeout=45)
        if hot_apply:
            if xray_changed:
                xray_touched = True
                _hot_apply_users(old_xray_config, next_config)
        elif xray_changed or start_xray:
            if xray_was_active or start_xray:
                xray_touched = True
                _run(["systemctl", "restart", "xray.service"], timeout=90)
        if nginx_changed:
            _run(["systemctl", "reload", "nginx.service"], timeout=90)
        if haproxy_changed:
            _run(["systemctl", "reload", "haproxy.service"], timeout=90)
    except Exception as exc:
        rollback_incomplete = False
        for path, data in snapshots.items():
            try:
                mode = (
                    0o640
                    if path == XRAY_CONFIG
                    else (0o600 if path in (STATE_FILE, CLIENTS_FILE) else 0o644)
                )
                if path == HAPROXY_FILE:
                    mode = haproxy_mode
                gid = _xray_gid() if path == XRAY_CONFIG else None
                _restore_file_snapshot(path, data, mode=mode, gid=gid)
            except Exception:
                rollback_incomplete = True
        if nginx_changed:
            if subprocess.run(["nginx", "-t"], check=False).returncode == 0:
                if subprocess.run(["systemctl", "reload", "nginx.service"], check=False).returncode != 0:
                    rollback_incomplete = True
            else:
                rollback_incomplete = True
        if haproxy_changed:
            if subprocess.run(["haproxy", "-c", "-f", str(HAPROXY_FILE)], check=False).returncode == 0:
                if subprocess.run(["systemctl", "reload", "haproxy.service"], check=False).returncode != 0:
                    rollback_incomplete = True
            else:
                rollback_incomplete = True
        if xray_touched:
            action = "restart" if xray_was_active else "stop"
            if subprocess.run(["systemctl", action, "xray.service"], check=False).returncode != 0:
                rollback_incomplete = True
        if rollback_incomplete:
            raise XrayManagerError(
                "The Xray policy update failed and rollback was incomplete; inspect Nginx, HAProxy, and Xray."
            ) from exc
        raise


def _server_has_certificate(text, domain):
    try:
        start, end, block = _server_block_for_domain(text, domain)
    except XrayManagerError:
        return False
    cert_lines = re.findall(r"(?m)^\s*ssl_certificate\s+([^;]+);", block)
    key_lines = re.findall(r"(?m)^\s*ssl_certificate_key\s+([^;]+);", block)
    return bool(cert_lines and key_lines and Path(cert_lines[0].strip()).is_file() and Path(key_lines[0].strip()).is_file())


def _nginx_conf_d_is_included():
    try:
        text = NGINX_MAIN_CONFIG_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read the main Nginx config: {}".format(exc))
    include_pattern = re.compile(
        r"(?m)^\s*include\s+{}\/\*\.conf\s*;".format(
            re.escape(str(NGINX_LIMITS_FILE.parent))
        )
    )
    for match in re.finditer(r"(?m)^\s*http\s*\{", text):
        open_index = text.find("{", match.start(), match.end())
        end_index = _matching_brace(text, open_index)
        if include_pattern.search(text[open_index + 1 : end_index]):
            return True
    return False


def _expiry_unit_contents(manager_path=None):
    manager_path = Path(manager_path or __file__).resolve()
    service = (
        "[Unit]\n"
        "Description=MX-SCRIPT managed Xray client expiry cleanup\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/bin/python3 {} --cleanup-expired\n"
    ).format(manager_path)
    timer = (
        "[Unit]\n"
        "Description=MX-SCRIPT managed Xray client expiry cleanup timer\n\n"
        "[Timer]\n"
        "OnBootSec=1min\n"
        "OnUnitActiveSec=1min\n"
        "AccuracySec=15s\n"
        "Persistent=true\n"
        "Unit=mxscript-xray-expiry.service\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def install_expiry_timer():
    if os.geteuid() != 0:
        raise XrayManagerError("Run the Xray manager as root to install expiry enforcement.")
    service_text, timer_text = _expiry_unit_contents()
    expected = ((EXPIRY_SERVICE_FILE, service_text), (EXPIRY_TIMER_FILE, timer_text))
    snapshots = {path: _read_optional_bytes(path) for path, _ in expected}
    for path, content in expected:
        old = snapshots[path]
        if old is not None and old.decode("utf-8", errors="replace") != content:
            raise XrayManagerError("An existing Xray expiry systemd unit differs; no change was made.")
    try:
        for path, content in expected:
            _atomic_write(path, content.encode("utf-8"), mode=0o644, uid=0)
        _run(["systemctl", "daemon-reload"], timeout=45)
        _run(["systemctl", "enable", "--now", "mxscript-xray-expiry.timer"], timeout=90)
    except Exception:
        for path, old in snapshots.items():
            try:
                _restore_file_snapshot(path, old, mode=0o644)
            except Exception:
                pass
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise


def remove_expiry_timer():
    for path in (EXPIRY_SERVICE_FILE, EXPIRY_TIMER_FILE):
        if path.exists():
            try:
                content = path.read_text(encoding="utf-8")
            except OSError as exc:
                raise XrayManagerError("Could not inspect an Xray expiry systemd unit: {}".format(exc))
            if "MX-SCRIPT managed Xray client expiry cleanup" not in content:
                raise XrayManagerError("An Xray expiry systemd unit is not owned by MX-SCRIPT; no change was made.")
    subprocess.run(["systemctl", "disable", "--now", "mxscript-xray-expiry.timer"], check=False)
    for path in (EXPIRY_TIMER_FILE, EXPIRY_SERVICE_FILE):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    _run(["systemctl", "daemon-reload"], timeout=45)


def _state_with_trojan(state):
    """Return (state, migrated) with the Trojan-WS-TLS listener keys present."""
    if "trojan" in state_protocols(state):
        return state, False
    used_paths = {state.get(key) for key in CLIENT_PATH_STATE_KEYS.values()}
    used_ports = {state.get(p + "_port") for p in LEGACY_CLIENT_PROTOCOLS}
    if TROJAN_BASE_PATH in used_paths:
        raise XrayManagerError("The Trojan path collides with another managed path.")
    if BACKEND_TROJAN_PORT in used_ports or BACKEND_TROJAN_PORT == int(XRAY_API_ADDR.rsplit(":", 1)[1]):
        raise XrayManagerError("The Trojan backend port collides with another managed port.")
    migrated = dict(state)
    migrated["trojan_path"] = validate_trojan_path(TROJAN_BASE_PATH)
    migrated["trojan_port"] = BACKEND_TROJAN_PORT
    return migrated, True


def enable_trojan():
    """Add the Trojan-WS-TLS inbound and Nginx route to an existing install, live."""
    state = _read_state()
    next_state, migrated = _state_with_trojan(state)
    if migrated:
        clients = _normalize_clients(next_state, _read_clients())
        _apply_clients(next_state, clients, start_xray=False, previous_state=state)
    return next_state


def upgrade_existing(start_xray=False):
    if not STATE_FILE.exists():
        return False
    state = _read_state()
    policy_schema_is_current = state.get("client_policy_schema", 0) >= POLICY_SCHEMA_VERSION
    current = _read_clients()
    normalized = _normalize_clients(state, current)
    limits_expected = render_nginx_limits_file(state, normalized)
    snippet_expected = render_client_nginx_snippet(state, normalized)
    try:
        existing_limits = NGINX_LIMITS_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        existing_limits = None
    except OSError as exc:
        raise XrayManagerError("Could not read the Nginx connection-limit file: {}".format(exc))
    try:
        existing_snippet = NGINX_SNIPPET.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read the managed Nginx route file: {}".format(exc))
    if existing_limits is not None and existing_limits != limits_expected and not policy_schema_is_current:
        raise XrayManagerError("An existing Nginx connection-limit file is not owned by this manager.")
    try:
        haproxy_text = HAPROXY_FILE.read_text(encoding="utf-8")
        _fs, _fe = _haproxy_section_bounds(haproxy_text, "frontend port_80_edge")
        port80_route_current = render_haproxy_vless_ws_route(
            _cleartext_route_paths(state, normalized)
        ) in haproxy_text[_fs:_fe]
    except OSError as exc:
        raise XrayManagerError("Could not read HAProxy config: {}".format(exc))
    if (
        not policy_schema_is_current
        or normalized != current
        or existing_limits != limits_expected
        or existing_snippet != snippet_expected
        or not port80_route_current
    ):
        _apply_clients(state, normalized, start_xray=start_xray)
    if start_xray:
        _run(["systemctl", "enable", "--now", "xray.service"], timeout=90)
    install_expiry_timer()
    return True


def cleanup_expired_clients(now=None):
    if not STATE_FILE.exists():
        return 0
    state = _read_state()
    clients = _normalize_clients(state, _read_clients(), now=now)
    current_time = int(time.time() if now is None else now)
    expired = [
        username
        for username, record in clients.items()
        if record.get("expires_at") is not None and record["expires_at"] <= current_time
    ]
    if not expired:
        return 0
    remaining = {name: record for name, record in clients.items() if name not in set(expired)}
    _apply_clients(state, remaining, start_xray=False)
    return len(expired)


def install_feature(domain=""):
    if os.geteuid() != 0:
        raise XrayManagerError("Run the Xray manager as root from the MX-SCRIPT menu.")
    if STATE_FILE.exists() or STATE_DIR.exists() and any(STATE_DIR.iterdir()):
        raise XrayManagerError("MX-SCRIPT Xray state already exists; inspect it before installing again.")
    if _core_is_installed() or XRAY_CONFIG.exists():
        raise XrayManagerError(
            "An Xray installation or config already exists. It was left untouched; manual review is required."
        )
    if not _check_service_active("nginx.service"):
        raise XrayManagerError("Nginx must be active before adding the Xray WebSocket routes.")
    if not _check_service_active("haproxy.service"):
        raise XrayManagerError("HAProxy must be active before adding the port-80 Xray route.")
    if not _nginx_conf_d_is_included():
        raise XrayManagerError("Nginx must load the conf.d directory before client limits can be enforced.")
    if NGINX_LIMITS_FILE.exists():
        raise XrayManagerError("The Xray connection-limit include already exists; inspect it before installing.")

    domain = validate_domain(domain or detect_domain())
    try:
        nginx_text = NGINX_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read the active Nginx site config: {}".format(exc))
    try:
        haproxy_text = HAPROXY_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read the active HAProxy config: {}".format(exc))
    _server_block_for_domain(nginx_text, domain)
    if not _server_has_certificate(nginx_text, domain):
        raise XrayManagerError("The selected Nginx server block has no readable TLS certificate and key.")
    for port in (
        BACKEND_VMESS_PORT,
        BACKEND_VLESS_PORT,
        BACKEND_HTTPUPGRADE_PORT,
        BACKEND_VLESS_WS_TLS_PORT,
        BACKEND_TROJAN_PORT,
    ):
        _ensure_free_loopback_port(port)

    vmess_path, vless_path, httpupgrade_path, vless_ws_tls_path = new_unique_ws_paths(4)
    clients = {}
    state = {
        "managed_by": MANAGED_BY,
        "client_policy_schema": POLICY_SCHEMA_VERSION,
        "domain": domain,
        "vmess_path": vmess_path,
        "vless_path": vless_path,
        "httpupgrade_path": httpupgrade_path,
        "vless_ws_tls_path": vless_ws_tls_path,
        "vmess_port": BACKEND_VMESS_PORT,
        "vless_port": BACKEND_VLESS_PORT,
        "httpupgrade_port": BACKEND_HTTPUPGRADE_PORT,
        "vless_ws_tls_port": BACKEND_VLESS_WS_TLS_PORT,
        "trojan_path": validate_trojan_path(TROJAN_BASE_PATH),
        "trojan_port": BACKEND_TROJAN_PORT,
    }
    route_text = _state_nginx_snippet(state)
    modified_nginx = inject_nginx_include(nginx_text, domain, NGINX_INCLUDE_PATH)
    modified_haproxy = inject_haproxy_vless_ws_route(haproxy_text, vless_path)

    installer_data = _download_installer()
    original_nginx_backup = STATE_DIR / "nginx-before-xray.conf"
    original_haproxy_backup = STATE_DIR / "haproxy-before-xray.conf"
    installer_started = False
    nginx_touched = False
    haproxy_touched = False
    default_config_backup = STATE_DIR / "xray-default-config.json"
    try:
        STATE_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(STATE_DIR, 0o700)
        _atomic_write(original_nginx_backup, nginx_text.encode("utf-8"), mode=0o600, uid=0)
        _atomic_write(original_haproxy_backup, haproxy_text.encode("utf-8"), mode=0o600, uid=0)
        installer_started = True
        _run_installer(installer_data, "install", check=True)
        if not Path(XRAY_BINARY).exists():
            raise XrayManagerError("The official installer finished without an Xray binary.")
        if XRAY_CONFIG.exists():
            _copy_file(XRAY_CONFIG, default_config_backup)
        initial_config = _expected_config(state, clients)
        _xray_test(initial_config, None)
        _write_xray_config(initial_config)
        _atomic_write(NGINX_SNIPPET, route_text.encode("utf-8"), mode=0o644, uid=0)
        _atomic_write(NGINX_FILE, modified_nginx.encode("utf-8"), mode=NGINX_FILE.stat().st_mode & 0o777, uid=0)
        nginx_touched = True
        _atomic_write(
            HAPROXY_FILE,
            modified_haproxy.encode("utf-8"),
            mode=HAPROXY_FILE.stat().st_mode & 0o777,
            uid=0,
        )
        haproxy_touched = True
        _run(["nginx", "-t"], timeout=45)
        _run(["haproxy", "-c", "-f", str(HAPROXY_FILE)], timeout=45)
        _run(["systemctl", "restart", "xray.service"], timeout=90)
        _run(["systemctl", "reload", "nginx.service"], timeout=90)
        _run(["systemctl", "reload", "haproxy.service"], timeout=90)
        _write_json(CLIENTS_FILE, {"clients": clients}, mode=0o600)
        _write_json(STATE_FILE, state, mode=0o600)
        _atomic_write(
            NGINX_LIMITS_FILE,
            render_nginx_limits_file(state, clients).encode("utf-8"),
            mode=0o644,
            uid=0,
        )
        _run(["nginx", "-t"], timeout=45)
        _run(["systemctl", "reload", "nginx.service"], timeout=90)
        install_expiry_timer()
    except Exception as exc:
        rollback_incomplete = False
        if nginx_touched:
            try:
                _atomic_write(
                    NGINX_FILE,
                    nginx_text.encode("utf-8"),
                    mode=NGINX_FILE.stat().st_mode & 0o777 if NGINX_FILE.exists() else 0o644,
                    uid=0,
                )
                test_result = subprocess.run(["nginx", "-t"], check=False)
                if test_result.returncode != 0:
                    rollback_incomplete = True
                else:
                    reload_result = subprocess.run(
                        ["systemctl", "reload", "nginx.service"], check=False
                    )
                    if reload_result.returncode != 0:
                        rollback_incomplete = True
            except Exception:
                rollback_incomplete = True
        if haproxy_touched:
            try:
                _atomic_write(
                    HAPROXY_FILE,
                    haproxy_text.encode("utf-8"),
                    mode=HAPROXY_FILE.stat().st_mode & 0o777 if HAPROXY_FILE.exists() else 0o644,
                    uid=0,
                )
                test_result = subprocess.run(
                    ["haproxy", "-c", "-f", str(HAPROXY_FILE)], check=False
                )
                if test_result.returncode != 0:
                    rollback_incomplete = True
                else:
                    reload_result = subprocess.run(
                        ["systemctl", "reload", "haproxy.service"], check=False
                    )
                    if reload_result.returncode != 0:
                        rollback_incomplete = True
            except Exception:
                rollback_incomplete = True
        for path in (NGINX_SNIPPET, NGINX_LIMITS_FILE, STATE_FILE, CLIENTS_FILE):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                rollback_incomplete = True
        if installer_started:
            try:
                subprocess.run(["systemctl", "stop", "xray.service"], check=False)
            except OSError:
                pass
            try:
                _run_installer(installer_data, "remove", check=False)
            except Exception:
                rollback_incomplete = True
            if XRAY_CONFIG.exists():
                try:
                    XRAY_CONFIG.unlink()
                except OSError:
                    rollback_incomplete = True
            if _core_is_installed():
                rollback_incomplete = True
        try:
            if default_config_backup.exists():
                default_config_backup.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            rollback_incomplete = True
        try:
            original_nginx_backup.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            rollback_incomplete = True
        try:
            original_haproxy_backup.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            rollback_incomplete = True
        try:
            STATE_DIR.rmdir()
        except FileNotFoundError:
            pass
        except OSError:
            if STATE_DIR.exists() and any(STATE_DIR.iterdir()):
                rollback_incomplete = True
        if rollback_incomplete:
            raise XrayManagerError(
                "Xray setup failed and automatic rollback was incomplete; inspect the Xray service and files manually."
            ) from exc
        raise

    return state


LINK_BUILDERS = {
    "vmess": build_vmess_link,
    "vless": build_vless_link,
    "httpupgrade": build_vless_httpupgrade_link,
    "vless_ws_tls": build_vless_ws_tls_link,
    "trojan": build_trojan_link,
    "trojan_ntls": build_trojan_ntls_link,
}


def _client_links(state, username, record):
    saved = record.get("paths") if isinstance(record.get("paths"), dict) else {}
    links = {}
    for protocol in CLIENT_PROTOCOLS:
        if not record.get(protocol):
            continue
        path = saved.get(protocol) or state[CLIENT_PATH_STATE_KEYS[protocol]]
        links[protocol] = LINK_BUILDERS[protocol](
            state["domain"], record[protocol], username, path
        )
        if protocol == "trojan":
            # Same account, password, and path over the cleartext port-80 edge.
            links["trojan_ntls"] = build_trojan_ntls_link(
                state["domain"], record[protocol], username, path
            )
    return links


def add_client(username, expiry_days=0, max_connections=0, protocols=None):
    """Create a client. protocols=None keeps the classic VMess/VLESS bundle;
    ("trojan",) creates a Trojan-WS-TLS-only client."""
    username = validate_username(username)
    expiry_days, max_connections = _client_policy_values(expiry_days, max_connections)
    protocols = tuple(protocols or LEGACY_CLIENT_PROTOCOLS)
    if not protocols or any(p not in CLIENT_PROTOCOLS for p in protocols):
        raise XrayManagerError("Unknown Xray transport requested.")
    previous_state = _read_state()
    state = previous_state
    if "trojan" in protocols:
        state, _ = _state_with_trojan(previous_state)
    clients = _normalize_clients(state, _read_clients())
    if username in clients:
        raise XrayManagerError("That client name already exists.")
    now = int(time.time())
    record = {protocol: str(uuid.uuid4()) for protocol in protocols}
    record.update(
        {
            "paths": _new_client_paths(state, clients, protocols),
            "limit_key": secrets_token(18),
            "created_at": now,
            "expires_at": _expiry_from_days(expiry_days, now),
            "max_connections": max_connections,
        }
    )
    clients[username] = record
    if state is previous_state:
        _apply_clients(state, clients)
    else:
        _apply_clients(state, clients, previous_state=previous_state)
    return _client_links(state, username, clients[username])


def add_trojan_client(username, expiry_days=0, max_connections=0):
    return add_client(username, expiry_days, max_connections, protocols=("trojan",))


def client_links(username, protocol=None):
    username = validate_username(username)
    state = _read_state()
    clients = _normalize_clients(state, _read_clients())
    if username not in clients:
        raise XrayManagerError("That Xray client name was not found.")
    links = _client_links(state, username, clients[username])
    if protocol is not None:
        if protocol not in links:
            raise XrayManagerError("That client has no {} profile.".format(protocol.split("_")[0]))
        return links[protocol]
    return links


def trojan_clients():
    state = _read_state()
    clients = _normalize_clients(state, _read_clients())
    return {name: rec for name, rec in clients.items() if rec.get("trojan")}


def set_client_policy(username, expiry_days, max_connections):
    username = validate_username(username)
    expiry_days, max_connections = _client_policy_values(expiry_days, max_connections)
    state = _read_state()
    clients = _normalize_clients(state, _read_clients())
    if username not in clients:
        raise XrayManagerError("That Xray client name was not found.")
    now = int(time.time())
    clients[username]["expires_at"] = _expiry_from_days(expiry_days, now)
    clients[username]["max_connections"] = max_connections
    _apply_clients(state, clients)
    return clients[username]


def _format_client_expiry(record):
    expires_at = record.get("expires_at")
    if not expires_at:
        return "Never"
    return time.strftime("%d-%m-%Y %H:%M", time.localtime(int(expires_at)))


def _client_policy_summary(record):
    maximum = int(record.get("max_connections", 0))
    return "expires {} | max connections {}".format(
        _format_client_expiry(record), maximum if maximum else "unlimited"
    )


def remove_client(username):
    username = validate_username(username)
    state = _read_state()
    clients = _read_clients()
    if username not in clients:
        raise XrayManagerError("That Xray client name was not found.")
    del clients[username]
    _apply_clients(state, clients)


def remove_trojan_client(username):
    """Remove a client's Trojan profile; a Trojan-only client is removed entirely."""
    username = validate_username(username)
    state = _read_state()
    clients = _normalize_clients(state, _read_clients())
    record = clients.get(username)
    if not record or not record.get("trojan"):
        raise XrayManagerError("That Trojan client name was not found.")
    others = [p for p in CLIENT_PROTOCOLS if p != "trojan" and record.get(p)]
    if not others:
        del clients[username]
    else:
        record = dict(record)
        record.pop("trojan", None)
        record["paths"] = {k: v for k, v in record["paths"].items() if k != "trojan"}
        clients[username] = record
    _apply_clients(state, clients)
    return not others


def remove_feature():
    if os.geteuid() != 0:
        raise XrayManagerError("Run the Xray manager as root from the MX-SCRIPT menu.")
    state = _read_state()
    clients = _read_clients()
    _assert_current_config_is_managed(state, clients)
    try:
        current_nginx = NGINX_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read Nginx config: {}".format(exc))
    modified_nginx = remove_nginx_include(current_nginx, NGINX_INCLUDE_PATH)
    try:
        current_haproxy = HAPROXY_FILE.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayManagerError("Could not read HAProxy config: {}".format(exc))
    _fs, _fe = _haproxy_section_bounds(current_haproxy, "frontend port_80_edge")
    installed = _installed_cleartext_route(state, clients, current_haproxy[_fs:_fe])
    modified_haproxy = remove_haproxy_vless_ws_route(
        current_haproxy,
        *(installed or (_cleartext_route_paths(state, clients), False))
    )
    try:
        snippet = NGINX_SNIPPET.read_text(encoding="utf-8")
    except OSError:
        raise XrayManagerError("The managed Nginx route file is missing; no change was made.")
    if snippet not in (
        render_client_nginx_snippet(state, clients),
        render_client_nginx_snippet(state, clients, legacy=True),
    ):
        raise XrayManagerError("The managed Nginx route file was changed; no change was made.")
    try:
        limits_file = NGINX_LIMITS_FILE.read_text(encoding="utf-8")
    except OSError:
        raise XrayManagerError("The managed Nginx connection-limit file is missing; no change was made.")
    if limits_file != render_nginx_limits_file(state, clients):
        raise XrayManagerError("The managed Nginx connection-limit file was changed; no change was made.")

    backup_config = STATE_DIR / "xray-default-config.json"
    config_had_default = backup_config.exists()
    config_backup = XRAY_CONFIG.with_name(XRAY_CONFIG.name + ".mxscript-remove-backup")
    _copy_file(XRAY_CONFIG, config_backup)
    original_nginx_bytes = current_nginx.encode("utf-8")
    original_haproxy_bytes = current_haproxy.encode("utf-8")
    nginx_mode = NGINX_FILE.stat().st_mode & 0o777
    haproxy_mode = HAPROXY_FILE.stat().st_mode & 0o777
    haproxy_changed = modified_haproxy != current_haproxy
    timer_removed = False
    try:
        timer_removed = True
        remove_expiry_timer()
        _atomic_write(NGINX_FILE, modified_nginx.encode("utf-8"), mode=nginx_mode, uid=0)
        NGINX_LIMITS_FILE.unlink()
        if haproxy_changed:
            _atomic_write(HAPROXY_FILE, modified_haproxy.encode("utf-8"), mode=haproxy_mode, uid=0)
        _run(["nginx", "-t"], timeout=45)
        if haproxy_changed:
            _run(["haproxy", "-c", "-f", str(HAPROXY_FILE)], timeout=45)
        _run(["systemctl", "reload", "nginx.service"], timeout=90)
        if haproxy_changed:
            _run(["systemctl", "reload", "haproxy.service"], timeout=90)
        _run(["systemctl", "stop", "xray.service"], timeout=90)
        _run(["systemctl", "disable", "xray.service"], timeout=90)
        if config_had_default:
            _copy_file(backup_config, XRAY_CONFIG)
        else:
            XRAY_CONFIG.unlink()
    except Exception:
        _atomic_write(NGINX_FILE, original_nginx_bytes, mode=nginx_mode, uid=0)
        if haproxy_changed:
            _atomic_write(HAPROXY_FILE, original_haproxy_bytes, mode=haproxy_mode, uid=0)
        _atomic_write(NGINX_SNIPPET, expected_snippet.encode("utf-8"), mode=0o644, uid=0)
        _atomic_write(NGINX_LIMITS_FILE, limits_file.encode("utf-8"), mode=0o644, uid=0)
        subprocess.run(["nginx", "-t"], check=False)
        if haproxy_changed:
            subprocess.run(["haproxy", "-c", "-f", str(HAPROXY_FILE)], check=False)
        subprocess.run(["systemctl", "reload", "nginx.service"], check=False)
        if haproxy_changed:
            subprocess.run(["systemctl", "reload", "haproxy.service"], check=False)
        subprocess.run(["systemctl", "restart", "xray.service"], check=False)
        _copy_file(config_backup, XRAY_CONFIG)
        if timer_removed:
            try:
                install_expiry_timer()
            except Exception:
                pass
        raise
    finally:
        try:
            config_backup.unlink()
        except OSError:
            pass

    for path in (
        STATE_FILE,
        CLIENTS_FILE,
        NGINX_SNIPPET,
        NGINX_LIMITS_FILE,
        backup_config,
        STATE_DIR / "nginx-before-xray.conf",
        STATE_DIR / "haproxy-before-xray.conf",
    ):
        try:
            path.unlink()
        except OSError:
            pass
    try:
        STATE_DIR.rmdir()
    except OSError:
        pass



# ─── MXT_UI: MISTER X theme for the interactive menu (display only) ─────
_TC = sys.stdout.isatty()
def _c(r, g, b): return "\033[38;2;{};{};{}m".format(r, g, b) if _TC else ""
_R = "\033[0m" if _TC else ""; _B = "\033[1m" if _TC else ""
V1, V2, V3, V4 = _c(76, 29, 149), _c(124, 58, 237), _c(168, 85, 247), _c(206, 170, 255)
SILVER, STEEL, DIM = _c(236, 234, 246), _c(160, 154, 184), _c(92, 84, 120)
OK, WARN, BAD = _c(94, 245, 190), _c(255, 196, 92), _c(255, 72, 120)
CHIP = "\033[48;2;88;28;135m" if _TC else ""
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

def _box_width():
    try:
        cols = shutil.get_terminal_size((68, 24)).columns
    except Exception:
        cols = 68
    return max(24, min(64, cols - 4))

def _vis(s): return len(_ANSI.sub("", s))

def _fit(s, n):
    if _vis(s) <= n: return s
    plain = _ANSI.sub("", s)
    return plain[: max(0, n - 3)] + "..."

def ui_top(color=None): print("  {}╭{}╮{}".format(color or V2, "─" * _box_width(), _R))
def ui_bot(color=None): print("  {}╰{}╯{}".format(color or V2, "─" * _box_width(), _R))
def ui_div(): print("  {}│{}{}{}│{}".format(V2, DIM, "┈" * _box_width(), V2, _R))

def ui_row(text, color=None):
    w = _box_width(); text = _fit(text, w - 2)
    print("  {}│{} {}{} {}│{}".format(color or V2, _R, text, " " * (w - 2 - _vis(text)), color or V2, _R))

def ui_header(title, danger=False):
    w = _box_width(); chip = "\033[48;2;120;20;60m" if (danger and _TC) else CHIP
    badge = " {}{}{} ◆ {} {}".format(chip, _B, SILVER, _fit(title, w - 10), _R)
    rest = max(0, w - _vis(badge) - 2)
    print("  {}│{} {}{} {}│{}".format(V2, badge, BAD if danger else V3, "━" * rest, V2, _R))

def ui_item(num, text, danger=False):
    nc = BAD if danger else V3
    ui_row("{}❮{}{}{:0>2}{}{}❯{} {}{}{}".format(V1, _B, nc, num, _R, V1, _R, SILVER, text, _R))

def ui_kv(label, value, color=None):
    ui_row("{}{:<8}{}› {}{}{}".format(V4, label, DIM, color or SILVER, value, _R))

def ui_msg(kind, text):
    icon, col, lab = {"ok": ("✔", OK, "DONE"), "warn": ("▲", WARN, "WARNING"),
                      "info": ("◆", V4, "INFO")}.get(kind, ("✖", BAD, "ERROR"))
    print("\n  {}{} {}{}{}  {}{}{}".format(col, icon, _B, lab, _R, SILVER, text, _R))

def ui_note(text): print("  {}▸ {}{}{}".format(V3, STEEL, text, _R))

def ui_link(title, link, note=""):
    print("\n  {}◆ {}{}{}{}".format(V3, _B, SILVER, title, _R) + ("  {}{}{}".format(WARN, note, _R) if note else ""))
    print("  {}{}{}".format(V4, link, _R))

def ui_input(label):
    return input("  {}╰─{}❯ {}{}{} {}❯{} ".format(V2, V3, V4, label, _R, V3, _R))

def ui_status_rows():
    if not STATE_FILE.exists():
        ui_kv("STATUS", "Not installed", WARN); return
    try:
        state = _read_state(); clients = _read_clients()
        xr = _check_service_active("xray.service")
        tm = _check_service_active("mxscript-xray-expiry.timer")
        ui_kv("DOMAIN", state["domain"])
        ui_kv("CLIENTS", str(len(clients)))
        ui_row("{}{:<8}{}› {}  {}".format(V4, "SERVICE", DIM,
               ("{}●{} {}Xray{}".format(OK, _R, SILVER, _R) if xr else "{}○{} {}Xray{}".format(BAD, _R, DIM, _R)),
               ("{}●{} {}Expiry timer{}".format(OK, _R, SILVER, _R) if tm else "{}○{} {}Expiry timer{}".format(BAD, _R, DIM, _R))))
        ui_kv("ROUTES", "VMess-WS/TLS · VLESS-WS/80 · WS/TLS · HTTPUpgrade", STEEL)
        if "trojan" in state_protocols(state):
            ui_kv("TROJAN", "WS · TLS 443 / NTLS 80 · {} users".format(
                sum(1 for r in clients.values() if r.get("trojan"))), STEEL)
        else:
            ui_kv("TROJAN", "enabled on first Trojan user (live, no restart)", STEEL)
    except XrayManagerError:
        ui_kv("STATUS", "State needs manual review", BAD)

def ui_menu():
    if _TC: print("\033[2J\033[H", end="")
    print()
    ui_top(); ui_header("XRAY · VMESS / VLESS / TROJAN MANAGER"); ui_status_rows(); ui_bot()
    ui_note("Client changes apply live: no Xray restart, active tunnels stay connected.")
    print()
    ui_top(); ui_header("CLIENTS")
    ui_item(1, "Add client + share links"); ui_item(2, "List clients & policies")
    ui_item(3, "Change expiry / max conn"); ui_item(4, "Remove client")
    ui_bot(); print()
    ui_top(); ui_header("TROJAN · WS · TLS 443 / NTLS 80")
    ui_item(7, "Create Trojan user + links"); ui_item(8, "List Trojan users")
    ui_item(9, "Renew Trojan user (expiry / max)"); ui_item(10, "Delete Trojan user", danger=True)
    ui_item(11, "Show Trojan links (TLS 443 + NTLS 80)")
    ui_bot(); print()
    ui_top(); ui_header("SETUP")
    ui_item(5, "Install managed inbounds"); ui_item(6, "Remove managed inbounds", danger=True)
    ui_bot(); print()
    ui_top(BAD); ui_item(0, "Back to main menu", danger=True); ui_bot(BAD)
    print()

def _status_text():
    if not STATE_FILE.exists():
        return "Not installed"
    try:
        state = _read_state()
        clients = _read_clients()
        xray_status = "active" if _check_service_active("xray.service") else "inactive"
        timer_status = "active" if _check_service_active("mxscript-xray-expiry.timer") else "timer inactive"
        return "Installed for {} ({}) with {} client(s); Xray {} / expiry {}".format(
            state["domain"],
            "VMess-WS/TLS + VLESS-WS/80 + VLESS-WS/TLS + VLESS-HTTPUpgrade/TLS"
            + (" + Trojan-WS/TLS + Trojan-WS/80" if "trojan" in state_protocols(state) else ""),
            len(clients),
            xray_status,
            timer_status,
        )
    except XrayManagerError:
        return "State needs manual review"


def _prompt_username():
    try:
        return validate_username(ui_input("client name"))
    except EOFError:
        return ""


def _prompt_policy_value(label):
    try:
        raw = ui_input("{} (0 = unlimited)".format(label.lower())).strip()
    except EOFError:
        return None
    if not raw:
        raw = "0"
    try:
        return int(raw)
    except ValueError:
        raise XrayManagerError("Enter a whole number for {}.".format(label.lower()))


def main():
    if sys.argv[1:] == ["--render-haproxy-vless-ws-route"]:
        try:
            state = _read_state()
            sys.stdout.write(render_haproxy_vless_ws_route(state["vless_path"]))
            return 0
        except (XrayManagerError, KeyError) as exc:
            print("[ERROR] {}".format(exc), file=sys.stderr)
            return 1
    if sys.argv[1:] == ["--render-haproxy-vless-ws-backend-route"]:
        sys.stdout.write(render_haproxy_vless_ws_backend_route())
        return 0
    if sys.argv[1:2] == ["--trojan-link"] and len(sys.argv) in (3, 4):
        # --trojan-link <user> [--tls|--ntls]: both links by default, one with a flag.
        which = sys.argv[3] if len(sys.argv) == 4 else ""
        if which not in ("", "--tls", "--ntls"):
            print("[ERROR] Use --tls or --ntls to print one Trojan link.", file=sys.stderr)
            return 2
        try:
            if which == "--tls":
                print(client_links(sys.argv[2], "trojan"))
            elif which == "--ntls":
                print(client_links(sys.argv[2], "trojan_ntls"))
            else:
                print(client_links(sys.argv[2], "trojan"))
                print(client_links(sys.argv[2], "trojan_ntls"))
            return 0
        except (XrayManagerError, KeyError) as exc:
            print("[ERROR] {}".format(exc), file=sys.stderr)
            return 1
    if sys.argv[1:] == ["--upgrade-existing"]:
        # Re-render managed routes for this release (e.g. add Trojan paths to the
        # port-80 route); client changes stay live, Xray is not restarted.
        try:
            changed = upgrade_existing(start_xray=False)
            print("Xray routes are up to date." if changed else "Xray manager is not installed.")
            return 0
        except (XrayManagerError, OSError, subprocess.SubprocessError) as exc:
            print("[ERROR] {}".format(exc), file=sys.stderr)
            return 1
    if sys.argv[1:] == ["--cleanup-expired"]:
        try:
            removed = cleanup_expired_clients()
            if removed:
                print("Removed {} expired Xray client(s).".format(removed))
            return 0
        except (XrayManagerError, OSError, subprocess.SubprocessError, ValueError) as exc:
            print("[ERROR] {}".format(exc), file=sys.stderr)
            return 1
    if os.geteuid() != 0:
        print("Run this manager from the root MX-SCRIPT menu.")
        return 1
    while True:
        ui_menu()
        try:
            choice = ui_input("select").strip()
        except EOFError:
            return 0
        try:
            choice = choice.lstrip("0") or "0"
            choice = {"1": "2", "2": "3", "3": "4", "4": "5", "5": "1",
                      "7": "t1", "8": "t2", "9": "t3", "10": "t4", "11": "t5"}.get(choice, choice)
            if choice == "0":
                return 0
            if choice == "1":
                if STATE_FILE.exists():
                    ui_msg("info", "The managed feature is already installed.")
                    continue
                domain = detect_domain()
                if not domain:
                    domain = validate_domain(ui_input("your domain"))
                ui_kv("DOMAIN", domain)
                ui_note("Xray listens only on 127.0.0.1 ports {}, {}, {}, and {}.".format(
                    BACKEND_VMESS_PORT,
                    BACKEND_VLESS_PORT,
                    BACKEND_HTTPUPGRADE_PORT,
                    BACKEND_VLESS_WS_TLS_PORT,
                ))
                ui_note("Nginx receives four exact paths; the new VLESS-WS-TLS route is limited to HTTPS on port 443.")
                ui_note("HAProxy sends only the separate cleartext VLESS-WS path on port 80 to Nginx.")
                ui_note("Other HTTP and raw SSH keep their existing WS-SSH/direct-SSH routes.")
                ui_note("VLESS-WS uses security=none on port 80: the client-to-edge hop is unencrypted.")
                ui_note("VLESS-WS-TLS uses TLS on port 443; the Xray backend remains loopback-only.")
                ui_note("Cloudflare documents port 80 and proxied WebSockets generally, but not this exact Xray setup or your zone; compatibility is unverified.")
                if ui_input("install and reload Nginx/HAProxy? [y/N]").strip().lower() != "y":
                    continue
                state = install_feature(domain)
                ui_msg("ok", "Installed for {}.".format(state["domain"]))
                ui_note("Use option 01 to create clients and share links.")
            elif choice == "2":
                username = _prompt_username()
                if not username:
                    continue
                expiry_days = _prompt_policy_value("Expiry days")
                if expiry_days is None:
                    continue
                max_connections = _prompt_policy_value("Maximum concurrent connections")
                if max_connections is None:
                    continue
                links = add_client(username, expiry_days, max_connections)
                ui_msg("ok", "Client {} created".format(username))
                ui_note("Policy: {}".format(_client_policy_summary(_read_clients()[username])))
                ui_link("VMess · WS/TLS · 443", links["vmess"])
                ui_link("VLESS · WS · 80", links["vless"], "no TLS")
                ui_link("VLESS · WS/TLS · 443", links["vless_ws_tls"])
                ui_link("VLESS · HTTPUpgrade/TLS · 443", links["httpupgrade"])
                ui_note("Treat these links like passwords.")
            elif choice == "t1":
                username = _prompt_username()
                if not username:
                    continue
                expiry_days = _prompt_policy_value("Expiry days")
                if expiry_days is None:
                    continue
                max_connections = _prompt_policy_value("Maximum concurrent connections")
                if max_connections is None:
                    continue
                links = add_trojan_client(username, expiry_days, max_connections)
                ui_msg("ok", "Trojan user {} created".format(username))
                ui_note("Policy: {}".format(_client_policy_summary(_read_clients()[username])))
                ui_link("TROJAN · WS/TLS · 443", links["trojan"])
                ui_link("TROJAN · WS · 80", links["trojan_ntls"], "no TLS")
                ui_note("Treat this link like a password.")
            elif choice == "t2":
                clients = trojan_clients()
                print()
                ui_top(); ui_header("TROJAN USERS · {}".format(len(clients)))
                if not clients:
                    ui_row("{}No Trojan users yet.{}".format(STEEL, _R))
                for username in sorted(clients):
                    rec = clients[username]; mx = int(rec.get("max_connections", 0))
                    ui_row("{}◆ {}{:<14}{} {}exp {}{} {}· max {}{}".format(V3, SILVER, username, _R, STEEL, SILVER,
                           _format_client_expiry(rec), STEEL, SILVER, mx if mx else "∞") + _R)
                ui_bot()
            elif choice == "t3":
                username = _prompt_username()
                if username:
                    if username not in trojan_clients():
                        raise XrayManagerError("That Trojan client name was not found.")
                    expiry_days = _prompt_policy_value("Expiry days")
                    if expiry_days is None:
                        continue
                    max_connections = _prompt_policy_value("Maximum concurrent connections")
                    if max_connections is None:
                        continue
                    record = set_client_policy(username, expiry_days, max_connections)
                    ui_msg("ok", "Renewed {}: {}".format(username, _client_policy_summary(record)))
            elif choice == "t4":
                username = _prompt_username()
                if username:
                    if ui_input("delete Trojan user {}? [y/N]".format(username)).strip().lower() != "y":
                        continue
                    whole = remove_trojan_client(username)
                    ui_msg("ok", "Trojan user {} {}.".format(
                        username, "removed" if whole else "profile removed (other routes kept)"))
            elif choice == "t5":
                username = _prompt_username()
                if username:
                    links = client_links(username)
                    if "trojan" not in links:
                        raise XrayManagerError("That Trojan client name was not found.")
                    ui_link("TROJAN · WS/TLS · 443", links["trojan"])
                    ui_link("TROJAN · WS · 80", links["trojan_ntls"], "no TLS")
            elif choice == "3":
                state = _read_state()
                clients = _normalize_clients(state, _read_clients())
                print()
                ui_top(); ui_header("CLIENTS · {}".format(len(clients)))
                if not clients:
                    ui_row("{}No clients yet.{}".format(STEEL, _R))
                for username in sorted(clients):
                    rec = clients[username]; mx = int(rec.get("max_connections", 0))
                    ui_row("{}◆ {}{:<14}{} {}exp {}{} {}· max {}{}".format(V3, SILVER, username, _R, STEEL, SILVER,
                           _format_client_expiry(rec), STEEL, SILVER, mx if mx else "∞") + _R)
                ui_bot()
            elif choice == "4":
                username = _prompt_username()
                if username:
                    expiry_days = _prompt_policy_value("Expiry days")
                    if expiry_days is None:
                        continue
                    max_connections = _prompt_policy_value("Maximum concurrent connections")
                    if max_connections is None:
                        continue
                    record = set_client_policy(username, expiry_days, max_connections)
                    ui_msg("ok", "Updated {}: {}".format(username, _client_policy_summary(record)))
            elif choice == "5":
                username = _prompt_username()
                if username:
                    remove_client(username)
                    ui_msg("ok", "Client removed from all of its Xray routes.")
            elif choice == "6":
                if ui_input("remove managed inbounds + Nginx/HAProxy routes? [y/N]").strip().lower() == "y":
                    remove_feature()
                    ui_msg("ok", "Managed inbounds removed. Xray-core stays installed (disabled).")
            else:
                ui_msg("warn", "Choose 0–11.")
        except (XrayManagerError, OSError, subprocess.SubprocessError, ValueError) as exc:
            ui_msg("error", str(exc))
        if choice != "0":
            try:
                ui_input("press Enter to continue")
            except EOFError:
                return 0


if __name__ == "__main__":
    sys.exit(main())
