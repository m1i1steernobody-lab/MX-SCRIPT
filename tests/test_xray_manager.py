import base64
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import mx_xray_manager as manager


DOMAIN = "example.com"
VMESS_PATH = "/mxws-vmess_0123456789abcdef"
VLESS_PATH = "/mxws-vless_0123456789abcdef"
HTTPUPGRADE_PATH = "/mxws-httpup_0123456789abcdef"
VLESS_WS_TLS_PATH = "/mxws-vless-tls_0123456789abcdef"
CLIENT_VMESS_PATH = "/mxws-clientvmess_0123456789abcdef"
CLIENT_VLESS_PATH = "/mxws-clientvless_0123456789abcdef"
CLIENT_HTTPUPGRADE_PATH = "/mxws-clienthttpup_0123456789abcdef"
CLIENT_VLESS_WS_TLS_PATH = "/mxws-clienttls_0123456789abcdef"
TROJAN_PATH = "/trojan"
CLIENT_TROJAN_PATH = "/trojan-client_0123456789ab"
TROJAN_LINK_RE = (
    r"^trojan://(?P<pw>[0-9a-f-]{36})@(?P<d>[^:]+):443\?path=(?P<path>[^&]+)"
    r"&security=tls&host=(?P=d)&type=ws&sni=(?P=d)&allowInsecure=1&vcn=(?P=d)#(?P<name>.+)$"
)
HAPROXY_FIXTURE = """global
    daemon
defaults
    mode tcp
frontend port_80_edge
    bind *:80
    mode tcp
    tcp-request inspect-delay 500ms
    tcp-request content accept if HTTP
    use_backend direct_ssh if is_ssh
    default_backend ws_ssh_bridge
frontend port_443_edge
    bind *:443
    mode tcp
    default_backend loopback_ssl_terminator
backend ws_ssh_bridge
    mode tcp
    server ws_bridge 127.0.0.1:8890
backend nginx_cleartext
    mode tcp
    server nginx_http 127.0.0.1:8770
"""


def sample_state():
    return {
        "managed_by": manager.MANAGED_BY,
        "domain": DOMAIN,
        "vmess_path": VMESS_PATH,
        "vless_path": VLESS_PATH,
        "httpupgrade_path": HTTPUPGRADE_PATH,
        "vless_ws_tls_path": VLESS_WS_TLS_PATH,
        "vmess_port": 39123,
        "vless_port": 39124,
        "httpupgrade_port": 39125,
        "vless_ws_tls_port": 39126,
    }


def sample_client(paths=None, max_connections=0, expires_at=None):
    return {
        "vmess": str(uuid.uuid4()),
        "vless": str(uuid.uuid4()),
        "httpupgrade": str(uuid.uuid4()),
        "vless_ws_tls": str(uuid.uuid4()),
        "paths": paths or {
            "vmess": CLIENT_VMESS_PATH,
            "vless": CLIENT_VLESS_PATH,
            "httpupgrade": CLIENT_HTTPUPGRADE_PATH,
            "vless_ws_tls": CLIENT_VLESS_WS_TLS_PATH,
        },
        "limit_key": "client_key_0123456789",
        "created_at": 100,
        "expires_at": expires_at,
        "max_connections": max_connections,
    }


def trojan_state():
    state = sample_state()
    state["trojan_path"] = TROJAN_PATH
    state["trojan_port"] = 39127
    return state


def trojan_client(path=CLIENT_TROJAN_PATH, max_connections=0, expires_at=None):
    return {
        "trojan": str(uuid.uuid4()),
        "paths": {"trojan": path},
        "limit_key": "trojan_key_0123456789",
        "created_at": 100,
        "expires_at": expires_at,
        "max_connections": max_connections,
    }


class XrayManagerTests(unittest.TestCase):
    def test_server_config_uses_loopback_and_separate_transport_routes(self):
        vmess_id = str(uuid.uuid4())
        vless_id = str(uuid.uuid4())
        httpupgrade_id = str(uuid.uuid4())
        vless_ws_tls_id = str(uuid.uuid4())
        clients = {
            "misteerx": {
                "vmess": vmess_id,
                "vless": vless_id,
                "httpupgrade": httpupgrade_id,
                "vless_ws_tls": vless_ws_tls_id,
            }
        }
        config = manager.build_server_config(
            DOMAIN,
            VMESS_PATH,
            VLESS_PATH,
            clients,
            HTTPUPGRADE_PATH,
            VLESS_WS_TLS_PATH,
            39123,
            39124,
            39125,
            39126,
        )

        self.assertEqual(len(config["inbounds"]), 4)
        vmess, vless_ws, vless_ws_tls, vless_upgrade = config["inbounds"]
        self.assertEqual(vmess["listen"], "127.0.0.1")
        self.assertEqual(vless_ws["listen"], "127.0.0.1")
        self.assertEqual(vless_ws_tls["listen"], "127.0.0.1")
        self.assertEqual(vless_upgrade["listen"], "127.0.0.1")
        self.assertEqual(vmess["settings"]["clients"][0]["id"], vmess_id)
        self.assertEqual(vless_ws["settings"]["users"][0]["id"], vless_id)
        self.assertNotIn("clients", vless_ws["settings"])
        self.assertEqual(vless_ws["settings"]["decryption"], "none")
        self.assertEqual(vless_ws["streamSettings"]["network"], "ws")
        self.assertEqual(vless_ws_tls["settings"]["users"][0]["id"], vless_ws_tls_id)
        self.assertEqual(vless_ws_tls["streamSettings"]["network"], "ws")
        self.assertEqual(vless_ws_tls["streamSettings"]["security"], "none")
        self.assertEqual(vless_ws_tls["streamSettings"]["wsSettings"]["path"], VLESS_WS_TLS_PATH)
        self.assertEqual(vless_ws_tls["port"], 39126)
        self.assertEqual(vless_upgrade["settings"]["users"][0]["id"], httpupgrade_id)
        self.assertEqual(vless_upgrade["streamSettings"]["network"], "httpupgrade")
        self.assertEqual(vless_upgrade["streamSettings"]["httpupgradeSettings"]["host"], DOMAIN)
        self.assertEqual(
            [item["streamSettings"]["wsSettings"]["path"] for item in config["inbounds"][:3]],
            [VMESS_PATH, VLESS_PATH, VLESS_WS_TLS_PATH],
        )
        self.assertEqual(
            vless_upgrade["streamSettings"]["httpupgradeSettings"]["path"], HTTPUPGRADE_PATH
        )

    def test_vmess_link_contains_only_own_profile_fields(self):
        client_id = str(uuid.uuid4())
        link = manager.build_vmess_link(DOMAIN, client_id, "misteerx", VMESS_PATH)
        decoded = json.loads(base64.b64decode(link[len("vmess://") :]))
        self.assertEqual(decoded["add"], DOMAIN)
        self.assertEqual(decoded["host"], DOMAIN)
        self.assertEqual(decoded["sni"], DOMAIN)
        self.assertEqual(decoded["id"], client_id)
        self.assertEqual(decoded["path"], VMESS_PATH)
        self.assertEqual(decoded["port"], "443")
        self.assertEqual(decoded["tls"], "tls")
        self.assertEqual(decoded["net"], "ws")

    def test_vless_ws_link_uses_security_none_on_port80_without_sni(self):
        client_id = str(uuid.uuid4())
        link = manager.build_vless_link(DOMAIN, client_id, "misteerx", VLESS_PATH)
        parsed = urlparse(link)
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "vless")
        self.assertEqual(parsed.hostname, DOMAIN)
        self.assertEqual(parsed.port, 80)
        self.assertEqual(parsed.username, client_id)
        self.assertEqual(query["encryption"], ["none"])
        self.assertEqual(query["security"], ["none"])
        self.assertEqual(query["type"], ["ws"])
        self.assertEqual(query["host"], [DOMAIN])
        self.assertEqual(query["path"], [VLESS_PATH])
        self.assertNotIn("sni", query)

    def test_vless_ws_tls_link_uses_tls_on_port443_with_owned_domain_and_path(self):
        client_id = str(uuid.uuid4())
        link = manager.build_vless_ws_tls_link(
            DOMAIN, client_id, "misteerx", VLESS_WS_TLS_PATH
        )
        self.assertNotIn(" ", link)
        parsed = urlparse(link)
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "vless")
        self.assertEqual(parsed.hostname, DOMAIN)
        self.assertEqual(parsed.port, 443)
        self.assertEqual(parsed.username, client_id)
        self.assertEqual(query["encryption"], ["none"])
        self.assertEqual(query["security"], ["tls"])
        self.assertEqual(query["type"], ["ws"])
        self.assertEqual(query["host"], [DOMAIN])
        self.assertEqual(query["path"], [VLESS_WS_TLS_PATH])
        self.assertEqual(query["sni"], [DOMAIN])
        self.assertEqual(query["alpn"], ["http/1.1"])

    def test_vless_httpupgrade_link_uses_standard_transport_and_no_custom_encryption(self):
        client_id = str(uuid.uuid4())
        link = manager.build_vless_httpupgrade_link(
            DOMAIN, client_id, "misteerx", HTTPUPGRADE_PATH
        )
        parsed = urlparse(link)
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.hostname, DOMAIN)
        self.assertEqual(parsed.port, 443)
        self.assertEqual(parsed.username, client_id)
        self.assertEqual(query["encryption"], ["none"])
        self.assertEqual(query["security"], ["tls"])
        self.assertEqual(query["type"], ["httpupgrade"])
        self.assertEqual(query["host"], [DOMAIN])
        self.assertEqual(query["path"], [HTTPUPGRADE_PATH])
        self.assertEqual(query["sni"], [DOMAIN])
        self.assertNotIn("flow", query)

    def test_nginx_snippet_has_four_exact_loopback_routes_with_tls_guard(self):
        snippet = manager.render_nginx_snippet(
            VMESS_PATH,
            VLESS_PATH,
            HTTPUPGRADE_PATH,
            VLESS_WS_TLS_PATH,
            39123,
            39124,
            39125,
            39126,
        )
        self.assertEqual(snippet.count("location = "), 4)
        for path, port in (
            (VMESS_PATH, 39123),
            (VLESS_PATH, 39124),
            (HTTPUPGRADE_PATH, 39125),
            (VLESS_WS_TLS_PATH, 39126),
        ):
            self.assertIn("location = {} {{".format(path), snippet)
            self.assertIn("proxy_pass http://127.0.0.1:{};".format(port), snippet)
            self.assertIn('proxy_set_header Connection "upgrade";', snippet)
        self.assertIn(
            "location = {} {{\n    if ($scheme != https) {{ return 404; }}".format(
                VLESS_WS_TLS_PATH
            ),
            snippet,
        )
        self.assertNotIn("listen ", snippet)

    def test_haproxy_routes_only_exact_generated_vless_path_to_nginx_and_removes_cleanly(self):
        request_prefix = "GET {} HTTP/1.".format(VLESS_PATH)
        route = manager.render_haproxy_vless_ws_route(VLESS_PATH)
        backend_route = manager.render_haproxy_vless_ws_backend_route()
        self.assertIn(
            'req.payload(0,{}) -m beg "{}"'.format(
                len(request_prefix), request_prefix
            ),
            route,
        )
        self.assertIn("tcp-request content accept if mxscript_xray_vless_ws", route)
        self.assertNotIn("use_backend", route)
        self.assertIn("use_backend nginx_cleartext if mxscript_xray_vless_ws", backend_route)

        updated = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, VLESS_PATH)
        frontend_start = updated.index("frontend port_80_edge")
        tls_start = updated.index("frontend port_443_edge")
        frontend = updated[frontend_start:tls_start]
        self.assertEqual(updated.count(manager.HAPROXY_ROUTE_MARKER), 1)
        self.assertEqual(updated.count(manager.HAPROXY_BACKEND_ROUTE_MARKER), 1)
        self.assertIn(route, frontend)
        self.assertIn(backend_route, frontend)
        self.assertIn("default_backend ws_ssh_bridge", frontend)
        self.assertLess(
            frontend.index("tcp-request content accept if HTTP"),
            frontend.index("use_backend nginx_cleartext if mxscript_xray_vless_ws"),
        )
        self.assertIn("server ws_bridge 127.0.0.1:8890", updated)
        self.assertIn("default_backend loopback_ssl_terminator", updated)
        self.assertEqual(
            manager.remove_haproxy_vless_ws_route(updated, VLESS_PATH), HAPROXY_FIXTURE
        )

    def test_haproxy_route_rejects_non_80_frontend_or_missing_nginx_backend(self):
        with self.assertRaises(manager.XrayManagerError):
            manager.inject_haproxy_vless_ws_route(
                HAPROXY_FIXTURE.replace("bind *:80", "bind *:2080"), VLESS_PATH
            )
        with self.assertRaises(manager.XrayManagerError):
            manager.inject_haproxy_vless_ws_route(
                HAPROXY_FIXTURE.replace("backend nginx_cleartext\n", ""), VLESS_PATH
            )

    def test_haproxy_route_updates_to_each_client_vless_path(self):
        updated = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, VLESS_PATH)
        replaced = manager.replace_haproxy_vless_ws_route(
            updated, [VLESS_PATH], [CLIENT_VLESS_PATH]
        )
        self.assertNotIn('"{}"'.format(VLESS_PATH), replaced)
        self.assertIn(CLIENT_VLESS_PATH, replaced)
        self.assertIn("default_backend ws_ssh_bridge", replaced)
        restored = manager.remove_haproxy_vless_ws_route(replaced, [CLIENT_VLESS_PATH])
        self.assertEqual(restored, HAPROXY_FIXTURE)

    def test_nginx_conf_d_include_is_detected_only_inside_http_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            main = root / "nginx.conf"
            conf_d = root / "conf.d"
            limits_file = conf_d / "mxscript-xray-limits.conf"
            main.write_text(
                "events {{ worker_connections 10; }}\nhttp {{\n    include {}/*.conf;\n}}\n".format(conf_d),
                encoding="utf-8",
            )
            with ExitStack() as stack:
                stack.enter_context(patch.object(manager, "NGINX_MAIN_CONFIG_FILE", main))
                stack.enter_context(patch.object(manager, "NGINX_LIMITS_FILE", limits_file))
                self.assertTrue(manager._nginx_conf_d_is_included())
                main.write_text(
                    "events {{ worker_connections 10; }}\ninclude {}/*.conf;\nhttp {{}}\n".format(conf_d),
                    encoding="utf-8",
                )
                self.assertFalse(manager._nginx_conf_d_is_included())

    def test_client_nginx_routes_rewrite_unique_paths_and_share_connection_cap(self):
        state = sample_state()
        client = sample_client(max_connections=2)
        clients = {"misteerx": client}
        snippet = manager.render_client_nginx_snippet(state, clients)
        limits = manager.render_nginx_limits_file(state, clients)
        self.assertEqual(snippet.count("location = "), 4)
        self.assertEqual(snippet.count("limit_conn {} 2;".format(manager.NGINX_LIMITS_ZONE)), 4)
        for external_path, internal_path, port in (
            (CLIENT_VMESS_PATH, VMESS_PATH, 39123),
            (CLIENT_VLESS_PATH, VLESS_PATH, 39124),
            (CLIENT_HTTPUPGRADE_PATH, HTTPUPGRADE_PATH, 39125),
            (CLIENT_VLESS_WS_TLS_PATH, VLESS_WS_TLS_PATH, 39126),
        ):
            self.assertIn("location = {} {{".format(external_path), snippet)
            self.assertIn(
                "proxy_pass http://127.0.0.1:{}{};".format(port, internal_path), snippet
            )
            self.assertIn('"{}" {};'.format(external_path, client["limit_key"]), limits)
        self.assertIn("limit_conn_zone $mxscript_xray_client_key zone=", limits)

    def test_connection_cap_refuses_legacy_shared_paths(self):
        state = sample_state()
        shared_paths = {
            "vmess": VMESS_PATH,
            "vless": VLESS_PATH,
            "httpupgrade": HTTPUPGRADE_PATH,
            "vless_ws_tls": VLESS_WS_TLS_PATH,
        }
        clients = {
            "first": sample_client(shared_paths, max_connections=1),
            "second": sample_client(shared_paths, max_connections=0),
        }
        with self.assertRaisesRegex(manager.XrayManagerError, "share a WebSocket path"):
            manager.render_client_nginx_snippet(state, clients)

    def test_expiry_cleanup_removes_only_expired_client_ids_and_routes(self):
        state = sample_state()
        expired = sample_client(expires_at=99)
        active = sample_client(expires_at=200)
        with tempfile.TemporaryDirectory() as directory:
            state_file = Path(directory) / "state.json"
            clients_file = Path(directory) / "clients.json"
            state_file.write_text(json.dumps(state), encoding="utf-8")
            clients_file.write_text(
                json.dumps({"clients": {"expired": expired, "active": active}}),
                encoding="utf-8",
            )
            with ExitStack() as stack:
                stack.enter_context(patch.object(manager, "STATE_FILE", state_file))
                stack.enter_context(patch.object(manager, "CLIENTS_FILE", clients_file))
                apply = stack.enter_context(patch.object(manager, "_apply_clients"))
                self.assertEqual(manager.cleanup_expired_clients(now=100), 1)
            apply.assert_called_once()
            self.assertEqual(set(apply.call_args.args[1]), {"active"})

    def test_legacy_client_migration_preserves_ids_and_existing_paths(self):
        state = sample_state()
        legacy = {
            "vmess": str(uuid.uuid4()),
            "vless": str(uuid.uuid4()),
            "httpupgrade": str(uuid.uuid4()),
            "vless_ws_tls": str(uuid.uuid4()),
        }
        with ExitStack() as stack:
            stack.enter_context(patch.object(manager, "_read_state", return_value=state))
            stack.enter_context(patch.object(manager, "_read_clients", return_value={"legacy": legacy}))
            apply = stack.enter_context(patch.object(manager, "_apply_clients"))
            links = manager.add_client("new-client", expiry_days=3, max_connections=2)
        migrated = apply.call_args.args[1]
        self.assertEqual(
            {key: migrated["legacy"][key] for key in manager.LEGACY_CLIENT_PROTOCOLS}, legacy
        )
        self.assertEqual(
            migrated["legacy"]["paths"],
            {
                "vmess": VMESS_PATH,
                "vless": VLESS_PATH,
                "httpupgrade": HTTPUPGRADE_PATH,
                "vless_ws_tls": VLESS_WS_TLS_PATH,
            },
        )
        self.assertTrue(set(migrated["new-client"]["paths"].values()).isdisjoint(
            {VMESS_PATH, VLESS_PATH, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH}
        ))
        self.assertEqual(migrated["new-client"]["max_connections"], 2)
        self.assertIsNotNone(migrated["new-client"]["expires_at"])
        self.assertEqual(parse_qs(urlparse(links["vless_ws_tls"]).query)["path"],
                         [migrated["new-client"]["paths"]["vless_ws_tls"]])

    def test_policy_edit_and_timer_units_have_real_expiry_cleanup(self):
        state = sample_state()
        client = sample_client()
        with ExitStack() as stack:
            stack.enter_context(patch.object(manager, "_read_state", return_value=state))
            stack.enter_context(patch.object(manager, "_read_clients", return_value={"misteerx": client}))
            stack.enter_context(patch.object(manager.time, "time", return_value=1000))
            apply = stack.enter_context(patch.object(manager, "_apply_clients"))
            updated = manager.set_client_policy("misteerx", 2, 4)
        self.assertEqual(updated["expires_at"], 1000 + 2 * 86400)
        self.assertEqual(updated["max_connections"], 4)
        self.assertEqual(apply.call_args.args[1]["misteerx"]["max_connections"], 4)
        service, timer = manager._expiry_unit_contents("/usr/local/lib/mx-script/mx_xray_manager.py")
        self.assertIn("--cleanup-expired", service)
        self.assertIn("OnUnitActiveSec=1min", timer)

    def test_nginx_include_inserts_before_generic_route_and_removes_cleanly(self):
        original = (
            "server {\n"
            "    listen 127.0.0.1:8770;\n"
            "    listen 127.0.0.1:8771 ssl;\n"
            "    server_name " + DOMAIN + ";\n"
            + "    location / { proxy_pass http://127.0.0.1:8890; }\n"
            + "}\n"
        )
        updated = manager.inject_nginx_include(original, DOMAIN, "/etc/mxscript/xray/nginx-location.conf")
        include_pos = updated.index("# MX-SCRIPT Xray WS routes")
        generic_pos = updated.index("location / {")
        self.assertLess(include_pos, generic_pos)
        self.assertIn("proxy_pass http://127.0.0.1:8890;", updated)
        restored = manager.remove_nginx_include(updated, "/etc/mxscript/xray/nginx-location.conf")
        self.assertEqual(restored, original)

    def test_nginx_injection_rejects_ambiguous_server_or_generic_route(self):
        duplicate_server = (
            "server { server_name " + DOMAIN + "; location / { return 200; } }\n"
            + "server { server_name " + DOMAIN + "; location / { return 200; } }\n"
        )
        with self.assertRaises(manager.XrayManagerError):
            manager.inject_nginx_include(
                duplicate_server, DOMAIN, "/etc/mxscript/xray/nginx-location.conf"
            )
        ambiguous_location = (
            "server {\n"
            "    server_name " + DOMAIN + ";\n"
            + "    location / { return 200; }\n"
            + "    location / { return 404; }\n"
            + "}\n"
        )
        with self.assertRaises(manager.XrayManagerError):
            manager.inject_nginx_include(
                ambiguous_location, DOMAIN, "/etc/mxscript/xray/nginx-location.conf"
            )

    def test_domain_detection_prefers_configured_domain_and_handles_missing_values(self):
        with tempfile.TemporaryDirectory() as directory:
            edge_file = Path(directory) / "edge.conf"
            nginx_file = Path(directory) / "nginx.conf"
            edge_file.write_text('EDGE_DOMAIN="{}"\n'.format(DOMAIN), encoding="utf-8")
            nginx_file.write_text(
                "server {\n    server_name fallback.example.net;\n}\n", encoding="utf-8"
            )
            self.assertEqual(
                manager.detect_domain([edge_file], nginx_file, {}), DOMAIN
            )
            self.assertEqual(
                manager.detect_domain(
                    [edge_file], nginx_file, {"MX_XRAY_DOMAIN": "chosen.example.org"}
                ),
                "chosen.example.org",
            )
            self.assertEqual(
                manager.detect_domain([], Path(directory) / "missing.conf", {}), ""
            )

    def test_unique_path_generation_retries_any_duplicate_pair(self):
        with patch.object(
            manager,
            "new_ws_path",
            side_effect=[
                VMESS_PATH,
                VMESS_PATH,
                VLESS_PATH,
                HTTPUPGRADE_PATH,
                VLESS_WS_TLS_PATH,
            ],
        ):
            paths = manager.new_unique_ws_paths(4)
        self.assertEqual(paths, (VMESS_PATH, VLESS_PATH, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH))

    def test_config_and_nginx_reject_shared_transport_paths(self):
        with self.assertRaises(manager.XrayManagerError):
            manager.build_server_config(
                DOMAIN,
                VMESS_PATH,
                VLESS_PATH,
                {},
                VLESS_PATH,
                VLESS_WS_TLS_PATH,
            )
        with self.assertRaises(manager.XrayManagerError):
            manager.render_nginx_snippet(
                VMESS_PATH,
                VLESS_PATH,
                VLESS_PATH,
                VLESS_WS_TLS_PATH,
                39123,
                39124,
                39125,
                39126,
            )

    def test_installer_and_menu_expose_opt_in_module(self):
        installer = (PROJECT_ROOT / "install.sh").read_text(encoding="utf-8")
        menu = (PROJECT_ROOT / "menu.sh").read_text(encoding="utf-8")
        theme = (PROJECT_ROOT / "mx_theme.sh").read_text(encoding="utf-8")
        manager_source = (PROJECT_ROOT / "mx_xray_manager.py").read_text(encoding="utf-8")
        readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("mx_xray_manager.py", installer)
        self.assertIn("mx_theme.sh", installer)
        self.assertIn("MX_THEME_FILE", menu)
        self.assertIn('14 "Xray VLESS/Trojan"', theme)
        self.assertIn('17 "Block Torrent"', theme)
        self.assertIn("_assert_xray_apply_session_safe", manager_source)
        self.assertIn("no Xray restart", manager_source)
        self.assertIn("[23]", menu)
        self.assertIn("23) xray_manager_menu", menu)
        self.assertIn("--render-haproxy-vless-ws-route", menu)
        self.assertIn("--render-haproxy-vless-ws-backend-route", menu)
        self.assertIn('[[ "$EDGE_PUBLIC_HTTP_PORT" != "80" ]]', menu)
        self.assertIn("default_backend ws_ssh_bridge", menu)
        self.assertIn("HTTPUpgrade", readme)
        self.assertIn("VLESS-WS-TLS", readme)
        self.assertIn("HTTPS on port 443", readme)
        self.assertIn("encryption=none", readme)
        self.assertIn("security=none", readme)
        self.assertIn("client-to-edge hop", readme)
        self.assertIn("remains unverified", readme)
        self.assertIn("deprecation warnings", readme)

    # ── Trojan over WebSocket + TLS ──────────────────────────────────────
    def test_trojan_inbound_renders_on_loopback_with_password_clients(self):
        password = str(uuid.uuid4())
        config = manager.build_server_config(
            DOMAIN, VMESS_PATH, VLESS_PATH, {"tj": {"trojan": password}},
            HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH, 39123, 39124, 39125, 39126,
            trojan_path=TROJAN_PATH, trojan_port=39127,
        )
        self.assertEqual(len(config["inbounds"]), 5)
        trojan = config["inbounds"][-1]
        self.assertEqual(trojan["protocol"], "trojan")
        self.assertEqual(trojan["listen"], "127.0.0.1")
        self.assertEqual(trojan["port"], 39127)
        self.assertEqual(trojan["tag"], "mxscript-trojan-ws-tls-edge")
        self.assertEqual(
            trojan["settings"]["clients"],
            [{"password": password, "level": 0, "email": "mxscript-tj@local"}],
        )
        self.assertEqual(trojan["streamSettings"]["network"], "ws")
        self.assertEqual(trojan["streamSettings"]["security"], "none")
        self.assertEqual(trojan["streamSettings"]["wsSettings"]["path"], TROJAN_PATH)
        # Other inbounds get no Trojan users.
        for inbound in config["inbounds"][:4]:
            key = "clients" if "clients" in inbound["settings"] else "users"
            self.assertEqual(inbound["settings"][key], [])

    def test_legacy_state_renders_without_trojan_inbound(self):
        config = manager._expected_config(sample_state(), {})
        self.assertEqual(len(config["inbounds"]), 4)
        self.assertNotIn("trojan", manager.state_protocols(sample_state()))
        self.assertIn("trojan", manager.state_protocols(trojan_state()))

    def test_trojan_path_must_be_unique_and_valid(self):
        with self.assertRaises(manager.XrayManagerError):
            manager.build_server_config(
                DOMAIN, VMESS_PATH, VLESS_PATH, {}, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH,
                trojan_path=VLESS_WS_TLS_PATH,
            )
        with self.assertRaises(manager.XrayManagerError):
            manager.build_server_config(
                DOMAIN, VMESS_PATH, VLESS_PATH, {}, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH,
                trojan_path=TROJAN_PATH, trojan_port=39126,
            )
        with self.assertRaises(manager.XrayManagerError):
            manager.render_nginx_snippet(
                VMESS_PATH, VLESS_PATH, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH,
                trojan_path=VMESS_PATH,
            )
        for bad in ("/", "trojan", "/tro jan", "/../etc", "/trojan;x", "/trojan-short", "/1abc"):
            with self.assertRaises(manager.XrayManagerError):
                manager.validate_trojan_path(bad)
        self.assertEqual(manager.validate_trojan_path(TROJAN_PATH), TROJAN_PATH)
        state = trojan_state()
        clients = {"a": trojan_client()}
        paths = manager._new_client_paths(state, clients, ("trojan",))
        self.assertRegex(paths["trojan"], r"^/trojan-[A-Za-z0-9_-]{16}$")
        self.assertNotIn(paths["trojan"], {CLIENT_TROJAN_PATH, TROJAN_PATH})
        with patch.object(manager, "secrets_token", side_effect=["client_0123456789ab", "fresh_0123456789abc"]):
            retry = manager._new_client_paths(state, clients, ("trojan",))
        self.assertEqual(retry["trojan"], "/trojan-fresh_0123456789abc")

    def test_trojan_link_matches_requested_shape_exactly(self):
        password = "0f8c1c1e-4a3b-4d4e-9f00-123456789abc"
        link = manager.build_trojan_link(DOMAIN, password, "trojantest", "/trojan")
        self.assertEqual(
            link,
            "trojan://0f8c1c1e-4a3b-4d4e-9f00-123456789abc@example.com:443"
            "?path=/trojan&security=tls&host=example.com&type=ws&sni=example.com"
            "&allowInsecure=1&vcn=example.com#trojantest",
        )
        generated = manager.build_trojan_link(DOMAIN, password, "u.1", CLIENT_TROJAN_PATH)
        match = __import__("re").fullmatch(TROJAN_LINK_RE, generated)
        self.assertIsNotNone(match)
        self.assertEqual(match.group("path"), CLIENT_TROJAN_PATH)
        self.assertEqual(match.group("name"), "u.1")
        self.assertEqual(list(parse_qs(urlparse(generated).query)),
                         ["path", "security", "host", "type", "sni", "allowInsecure", "vcn"])

    def test_trojan_nginx_routes_serve_both_edges_and_rewrite_to_loopback(self):
        snippet = manager.render_nginx_snippet(
            VMESS_PATH, VLESS_PATH, HTTPUPGRADE_PATH, VLESS_WS_TLS_PATH,
            39123, 39124, 39125, 39126, trojan_path=TROJAN_PATH, trojan_port=39127,
        )
        self.assertEqual(snippet.count("location = "), 5)
        self.assertIn(
            "location = /trojan {\n    proxy_pass http://127.0.0.1:39127;", snippet,
        )
        state = trojan_state()
        clients = {"full": sample_client(), "tj": trojan_client(max_connections=3)}
        client_snippet = manager.render_client_nginx_snippet(state, clients)
        self.assertEqual(client_snippet.count("location = "), 5)
        self.assertIn(
            "location = {} {{\n"
            "    limit_conn {} 3;\n    proxy_pass http://127.0.0.1:39127{};".format(
                CLIENT_TROJAN_PATH, manager.NGINX_LIMITS_ZONE, TROJAN_PATH),
            client_snippet,
        )
        limits = manager.render_nginx_limits_file(state, clients)
        self.assertIn('"{}" trojan_key_0123456789;'.format(CLIENT_TROJAN_PATH), limits)
        with self.assertRaises(manager.XrayManagerError):
            manager.render_client_nginx_snippet(sample_state(), {"tj": trojan_client()})

    def test_add_trojan_client_migrates_state_and_keeps_existing_clients(self):
        state = sample_state()
        existing = sample_client(max_connections=2)
        with ExitStack() as stack:
            stack.enter_context(patch.object(manager, "_read_state", return_value=state))
            stack.enter_context(patch.object(manager, "_read_clients", return_value={"old": existing}))
            apply = stack.enter_context(patch.object(manager, "_apply_clients"))
            links = manager.add_trojan_client("trojantest", expiry_days=1, max_connections=0)
        next_state, clients = apply.call_args.args[:2]
        self.assertIs(apply.call_args.kwargs["previous_state"], state)
        self.assertEqual(next_state["trojan_path"], "/trojan")
        self.assertEqual(next_state["trojan_port"], manager.BACKEND_TROJAN_PORT)
        self.assertEqual(
            {k: clients["old"][k] for k in manager.LEGACY_CLIENT_PROTOCOLS},
            {k: existing[k] for k in manager.LEGACY_CLIENT_PROTOCOLS},
        )
        self.assertNotIn("trojan", clients["old"])
        self.assertNotIn("trojan", clients["old"]["paths"])
        record = clients["trojantest"]
        self.assertEqual(set(links), {"trojan", "trojan_ntls"})
        self.assertEqual(
            links["trojan_ntls"],
            "trojan://{}@example.com:80?path={}&security=none&host=example.com&type=ws#trojantest".format(
                record["trojan"], record["paths"]["trojan"]),
        )
        self.assertEqual([p for p in manager.CLIENT_PROTOCOLS if record.get(p)], ["trojan"])
        self.assertEqual(set(record["paths"]), {"trojan"})
        self.assertIsNotNone(record["expires_at"])
        match = __import__("re").fullmatch(TROJAN_LINK_RE, links["trojan"])
        self.assertEqual(match.group("pw"), record["trojan"])
        self.assertEqual(match.group("path"), record["paths"]["trojan"])
        self.assertEqual(match.group("name"), "trojantest")
        config = manager._expected_config(next_state, manager._normalize_clients(next_state, clients))
        self.assertEqual(config["inbounds"][-1]["settings"]["clients"][0]["password"], record["trojan"])

    def test_trojan_ntls_link_matches_requested_shape_exactly(self):
        password = "0f8c1c1e-4a3b-4d4e-9f00-123456789abc"
        self.assertEqual(
            manager.build_trojan_ntls_link(DOMAIN, password, "trojantest", "/trojan-9KPpNRQ9D63n1dp2"),
            "trojan://0f8c1c1e-4a3b-4d4e-9f00-123456789abc@example.com:80"
            "?path=/trojan-9KPpNRQ9D63n1dp2&security=none&host=example.com&type=ws#trojantest",
        )
        state = trojan_state()
        record = trojan_client()
        links = manager._client_links(state, "tj", record)
        self.assertEqual(set(links), {"trojan", "trojan_ntls"})
        tls, ntls = urlparse(links["trojan"]), urlparse(links["trojan_ntls"])
        self.assertEqual((tls.username, tls.port), (record["trojan"], 443))
        self.assertEqual((ntls.username, ntls.port), (record["trojan"], 80))
        self.assertEqual(parse_qs(tls.query)["path"], parse_qs(ntls.query)["path"])
        self.assertEqual(parse_qs(ntls.query)["security"], ["none"])
        self.assertNotIn("sni", parse_qs(ntls.query))
        # VLESS-only clients get no Trojan links.
        self.assertNotIn("trojan_ntls", manager._client_links(state, "full", sample_client()))

    def test_port80_route_matches_vless_and_only_generated_trojan_paths(self):
        state = trojan_state()
        clients = {"full": sample_client(), "tj": trojan_client(max_connections=3)}
        paths = manager._cleartext_route_paths(state, clients)
        self.assertEqual(paths, [CLIENT_VLESS_PATH, CLIENT_TROJAN_PATH])
        # The Trojan base path is never routed on 80 by itself; no Trojan users => VLESS only.
        self.assertEqual(manager._cleartext_route_paths(state, {"full": sample_client()}), [CLIENT_VLESS_PATH])
        self.assertNotIn(TROJAN_PATH, paths)
        route = manager.render_haproxy_vless_ws_route(paths)
        self.assertIn("|trojan-client_0123456789ab) HTTP/1", route)
        acl = __import__("re").search(r'-m reg "(.+)"', route).group(1).replace("\\\\", "\\")
        rx = __import__("re").compile(acl)
        self.assertTrue(rx.match("GET {} HTTP/1.1\r\n".format(CLIENT_TROJAN_PATH)))
        self.assertTrue(rx.match("GET {} HTTP/1.1\r\n".format(CLIENT_VLESS_PATH)))
        for other in ("GET / HTTP/1.1", "GET /trojan HTTP/1.1", "GET /ssh HTTP/1.1",
                      "GET {}x HTTP/1.1".format(CLIENT_TROJAN_PATH), "SSH-2.0-OpenSSH"):
            self.assertIsNone(rx.match(other), other)
        updated = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, paths)
        self.assertIn("default_backend ws_ssh_bridge", updated)
        self.assertEqual(manager.remove_haproxy_vless_ws_route(updated, paths), HAPROXY_FIXTURE)
        # Per-client limit covers the shared path, so it counts 80 and 443 together.
        snippet = manager.render_client_nginx_snippet(state, clients)
        self.assertEqual(snippet.count("location = {} ".format(CLIENT_TROJAN_PATH)), 1)
        self.assertIn('"{}" trojan_key_0123456789;'.format(CLIENT_TROJAN_PATH),
                      manager.render_nginx_limits_file(state, clients))

    def test_legacy_vless_only_port80_route_is_recognised_and_migrated(self):
        state = trojan_state()
        clients = {"full": sample_client(), "tj": trojan_client()}
        legacy = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, [CLIENT_VLESS_PATH])
        start, end = manager._haproxy_section_bounds(legacy, "frontend port_80_edge")
        self.assertEqual(
            manager._installed_cleartext_route_paths(state, clients, legacy[start:end]),
            [CLIENT_VLESS_PATH],
        )
        migrated = manager.replace_haproxy_vless_ws_route(
            legacy, [CLIENT_VLESS_PATH], manager._cleartext_route_paths(state, clients))
        start, end = manager._haproxy_section_bounds(migrated, "frontend port_80_edge")
        self.assertEqual(
            manager._installed_cleartext_route_paths(state, clients, migrated[start:end]),
            [CLIENT_VLESS_PATH, CLIENT_TROJAN_PATH],
        )
        self.assertEqual(migrated.count(manager.HAPROXY_ROUTE_MARKER), 1)
        self.assertIsNone(manager._installed_cleartext_route_paths(
            state, clients, HAPROXY_FIXTURE))
        # Older releases used a fixed 256-byte payload ACL; it is recognised and replaced
        # by the whole-buffer form so short (<256 byte) WebSocket requests still match.
        paths = manager._cleartext_route_paths(state, clients)
        new_route = manager.render_haproxy_vless_ws_route(paths)
        self.assertIn("req.payload(0,0) -m reg", new_route)
        old256 = HAPROXY_FIXTURE.replace(
            "    tcp-request inspect-delay 500ms\n",
            "    tcp-request inspect-delay 500ms\n"
            + manager.render_haproxy_vless_ws_route([CLIENT_VLESS_PATH, "/mxws-other_0123456789abcdef"], True), 1)
        self.assertIn("req.payload(0,256) -m reg", old256)
        legacy256 = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, [CLIENT_VLESS_PATH])
        legacy256 = manager.remove_haproxy_vless_ws_route(legacy256, [CLIENT_VLESS_PATH])
        two = {"full": sample_client(), "tj": trojan_client()}
        with_old = manager.inject_haproxy_vless_ws_route(HAPROXY_FIXTURE, paths).replace(
            new_route, manager.render_haproxy_vless_ws_route(paths, True))
        start, end = manager._haproxy_section_bounds(with_old, "frontend port_80_edge")
        self.assertEqual(manager._installed_cleartext_route(state, two, with_old[start:end]), (paths, True))
        upgraded = manager.replace_haproxy_vless_ws_route(with_old, paths, paths, True)
        self.assertIn(new_route, upgraded)
        self.assertNotIn("req.payload(0,256)", upgraded)

    def test_legacy_tls_only_trojan_snippet_is_accepted_for_migration(self):
        state = trojan_state()
        clients = {"full": sample_client(), "tj": trojan_client(max_connections=3)}
        legacy = manager.render_client_nginx_snippet(state, clients, legacy=True)
        current = manager.render_client_nginx_snippet(state, clients)
        self.assertIn("location = {} {{\n    if ($scheme != https)".format(CLIENT_TROJAN_PATH), legacy)
        self.assertNotIn("location = {} {{\n    if ($scheme != https)".format(CLIENT_TROJAN_PATH), current)
        self.assertEqual(legacy.replace("    if ($scheme != https) { return 404; }\n", ""),
                         current.replace("    if ($scheme != https) { return 404; }\n", ""))
        # VLESS-WS-TLS stays TLS-only in both layouts.
        self.assertIn("location = {} {{\n    if ($scheme != https)".format(CLIENT_VLESS_WS_TLS_PATH), current)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snippet_file = root / "snippet.conf"; limits_file = root / "limits.conf"; haproxy_file = root / "haproxy.cfg"
            limits_file.write_text(manager.render_nginx_limits_file(state, clients))
            haproxy_file.write_text(manager.inject_haproxy_vless_ws_route(
                HAPROXY_FIXTURE, manager._cleartext_route_paths(state, clients, include_trojan=False)))
            with ExitStack() as stack:
                for name, value in (("NGINX_SNIPPET", snippet_file), ("NGINX_LIMITS_FILE", limits_file),
                                    ("HAPROXY_FILE", haproxy_file)):
                    stack.enter_context(patch.object(manager, name, value))
                stack.enter_context(patch.object(manager, "_load_json",
                                                 return_value=manager._expected_config(state, clients)))
                st = dict(state, client_policy_schema=1)
                for text in (legacy, current):
                    snippet_file.write_text(text)
                    manager._assert_current_config_is_managed(st, clients)
                snippet_file.write_text(current + "# hand edit\n")
                with self.assertRaises(manager.XrayManagerError):
                    manager._assert_current_config_is_managed(st, clients)

    def test_trojan_link_cli_prints_both_or_one(self):
        links = {"trojan": "trojan://tls", "trojan_ntls": "trojan://ntls"}
        def fake(username, protocol=None):
            return links[protocol]
        import io
        from contextlib import redirect_stdout
        for argv, expected in ((["x", "--trojan-link", "u"], "trojan://tls\ntrojan://ntls\n"),
                               (["x", "--trojan-link", "u", "--tls"], "trojan://tls\n"),
                               (["x", "--trojan-link", "u", "--ntls"], "trojan://ntls\n")):
            out = io.StringIO()
            with patch.object(manager, "client_links", side_effect=fake), patch.object(sys, "argv", argv), redirect_stdout(out):
                self.assertEqual(manager.main(), 0)
            self.assertEqual(out.getvalue(), expected)

    def test_remove_trojan_client_drops_only_trojan_profile(self):
        state = trojan_state()
        full = sample_client()
        full["trojan"] = str(uuid.uuid4())
        full["paths"]["trojan"] = "/trojan-mixedclient_0123"
        with ExitStack() as stack:
            stack.enter_context(patch.object(manager, "_read_state", return_value=state))
            stack.enter_context(patch.object(
                manager, "_read_clients",
                return_value={"tj": trojan_client(), "both": json.loads(json.dumps(full))}))
            apply = stack.enter_context(patch.object(manager, "_apply_clients"))
            self.assertTrue(manager.remove_trojan_client("tj"))
            self.assertNotIn("tj", apply.call_args.args[1])
            self.assertFalse(manager.remove_trojan_client("both"))
            kept = apply.call_args.args[1]["both"]
            with self.assertRaises(manager.XrayManagerError):
                manager.remove_trojan_client("missing")
        self.assertNotIn("trojan", kept)
        self.assertNotIn("trojan", kept["paths"])
        self.assertEqual(kept["vless"], full["vless"])

    def test_trojan_clients_expire_like_other_clients(self):
        state = trojan_state()
        with ExitStack() as stack:
            stack.enter_context(patch.object(manager, "_read_state", return_value=state))
            stack.enter_context(patch.object(manager, "STATE_FILE", Path(__file__)))
            stack.enter_context(patch.object(manager, "_read_clients", return_value={
                "tj-old": trojan_client(expires_at=50),
                "tj-new": trojan_client(path="/trojan-other_0123456789", expires_at=500)}))
            apply = stack.enter_context(patch.object(manager, "_apply_clients"))
            self.assertEqual(manager.cleanup_expired_clients(now=100), 1)
        self.assertEqual(set(apply.call_args.args[1]), {"tj-new"})

    def test_new_trojan_inbound_and_users_apply_live_without_restart(self):
        state = trojan_state()
        old_config = manager._expected_config(sample_state(), {"full": sample_client()})
        clients = {"full": sample_client(), "tj": trojan_client()}
        clients["full"]["vmess"] = old_config["inbounds"][0]["settings"]["clients"][0]["id"]
        clients["full"]["vless"] = old_config["inbounds"][1]["settings"]["users"][0]["id"]
        clients["full"]["vless_ws_tls"] = old_config["inbounds"][2]["settings"]["users"][0]["id"]
        clients["full"]["httpupgrade"] = old_config["inbounds"][3]["settings"]["users"][0]["id"]
        new_config = manager._expected_config(state, clients)
        with patch.object(manager, "_api_is_live", return_value=True):
            self.assertTrue(manager._hot_apply_possible(old_config, new_config))
            changed = json.loads(json.dumps(new_config))
            changed["inbounds"][0]["port"] = 40000
            self.assertFalse(manager._hot_apply_possible(old_config, changed))
            reordered = json.loads(json.dumps(new_config))
            reordered["inbounds"].insert(0, reordered["inbounds"].pop())
            self.assertFalse(manager._hot_apply_possible(old_config, reordered))
        calls = []

        def fake_run(cmd, **kwargs):
            payload = None
            if cmd[2] in ("adi", "adu"):
                payload = json.loads(Path(cmd[-1]).read_text(encoding="utf-8"))
            calls.append((cmd[2], payload))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            with ExitStack() as stack:
                stack.enter_context(patch.object(manager, "XRAY_CONFIG", Path(directory) / "config.json"))
                stack.enter_context(patch.object(manager.subprocess, "run", side_effect=fake_run))
                manager._hot_apply_users(old_config, new_config)
            self.assertEqual([c[0] for c in calls], ["adi"])
            added = calls[0][1]["inbounds"][0]
            self.assertEqual(added["protocol"], "trojan")
            self.assertEqual(added["settings"]["clients"][0]["password"], clients["tj"]["trojan"])
            # remove a trojan user live
            calls.clear()
            after = manager._expected_config(state, {"full": clients["full"]})
            with ExitStack() as stack:
                stack.enter_context(patch.object(manager, "XRAY_CONFIG", Path(directory) / "config.json"))
                stack.enter_context(patch.object(manager.subprocess, "run", side_effect=fake_run))
                manager._hot_apply_users(new_config, after)
        self.assertEqual([c[0] for c in calls], ["rmu"])

    def test_ssh_session_routed_from_this_server_is_detected(self):
        self.assertTrue(
            manager._ssh_connection_uses_this_server(
                "203.0.113.10 45678 203.0.113.10 22",
                server_addresses={"203.0.113.10"},
            )
        )
        self.assertTrue(
            manager._ssh_connection_uses_this_server(
                "127.0.0.1 45678 127.0.0.1 22",
                server_addresses=set(),
            )
        )
        self.assertFalse(
            manager._ssh_connection_uses_this_server(
                "198.51.100.20 45678 203.0.113.10 22",
                server_addresses={"203.0.113.10"},
            )
        )

    def test_xray_restart_guard_blocks_self_tunneled_ssh_only_when_restarting(self):
        connection = "203.0.113.10 45678 203.0.113.10 22"
        with self.assertRaisesRegex(manager.XrayManagerError, "reconnect directly"):
            manager._assert_xray_apply_session_safe(
                True,
                ssh_connection=connection,
                server_addresses={"203.0.113.10"},
            )
        manager._assert_xray_apply_session_safe(
            False,
            ssh_connection=connection,
            server_addresses={"203.0.113.10"},
        )

    def test_partial_installer_failure_attempts_removal_and_cleans_state_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_dir = root / "xray-state"
            state_file = state_dir / "state.json"
            clients_file = state_dir / "clients.json"
            snippet_file = state_dir / "nginx-location.conf"
            nginx_file = root / "nginx.conf"
            nginx_main_file = root / "nginx-main.conf"
            limits_file = root / "conf.d" / "mxscript-xray-limits.conf"
            haproxy_file = root / "haproxy.cfg"
            config_file = root / "xray" / "config.json"
            binary_file = root / "xray" / "xray"
            nginx_file.write_text(
                "server {\n    server_name " + DOMAIN + ";\n"
                "    location / { return 200; }\n}\n",
                encoding="utf-8",
            )
            nginx_main_file.write_text(
                "http {{\n    include {}/*.conf;\n}}\n".format(limits_file.parent),
                encoding="utf-8",
            )
            haproxy_file.write_text(HAPROXY_FIXTURE, encoding="utf-8")
            installer_actions = []

            def run_installer(data, action, check=True):
                installer_actions.append(action)
                if action == "install":
                    binary_file.parent.mkdir(parents=True, exist_ok=True)
                    binary_file.write_bytes(b"partial binary")
                    config_file.write_text("partial config", encoding="utf-8")
                    raise subprocess.CalledProcessError(1, ["bash", "install-release.sh"])
                for path in (binary_file, config_file):
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                return subprocess.CompletedProcess(["bash", "install-release.sh"], 0)

            def write_fixture(path, data, **_kwargs):
                Path(path).write_bytes(data)

            with ExitStack() as stack:
                for target, attribute, replacement in (
                    (manager, "STATE_DIR", state_dir),
                    (manager, "STATE_FILE", state_file),
                    (manager, "CLIENTS_FILE", clients_file),
                    (manager, "NGINX_SNIPPET", snippet_file),
                    (manager, "NGINX_INCLUDE_PATH", str(snippet_file)),
                    (manager, "NGINX_FILE", nginx_file),
                    (manager, "NGINX_MAIN_CONFIG_FILE", nginx_main_file),
                    (manager, "NGINX_LIMITS_FILE", limits_file),
                    (manager, "HAPROXY_FILE", haproxy_file),
                    (manager, "XRAY_CONFIG", config_file),
                    (manager, "XRAY_BINARY", str(binary_file)),
                ):
                    stack.enter_context(patch.object(target, attribute, replacement))
                stack.enter_context(patch.object(manager.os, "geteuid", return_value=0))
                stack.enter_context(patch.object(manager, "_check_service_active", return_value=True))
                stack.enter_context(
                    patch.object(manager, "_core_is_installed", side_effect=[False, False])
                )
                stack.enter_context(
                    patch.object(manager, "_server_has_certificate", return_value=True)
                )
                stack.enter_context(patch.object(manager, "_ensure_free_loopback_port"))
                stack.enter_context(
                    patch.object(manager, "_download_installer", return_value=b"verified installer")
                )
                stack.enter_context(
                    patch.object(manager, "_run_installer", side_effect=run_installer)
                )
                stack.enter_context(
                    patch.object(manager, "_atomic_write", side_effect=write_fixture)
                )
                stack.enter_context(
                    patch.object(
                        manager.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(["systemctl"], 0),
                    )
                )
                with self.assertRaises(subprocess.CalledProcessError):
                    manager.install_feature(DOMAIN)

            self.assertEqual(installer_actions, ["install", "remove"])
            self.assertFalse(state_dir.exists())
            self.assertFalse(config_file.exists())
            self.assertFalse(binary_file.exists())


if __name__ == "__main__":
    unittest.main()
