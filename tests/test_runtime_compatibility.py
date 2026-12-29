import subprocess
import os
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MENU_SCRIPT = PROJECT_ROOT / "menu.sh"


class RuntimeCompatibilityTests(unittest.TestCase):
    def test_preservation_mode_skips_runtime_sync_and_blocks_setup_updates(self):
        script = r'''source "$1" --source-only
export MX_PRESERVE_EXISTING_RUNTIME=1
cleanup_legacy_bandwidth_runtime() { echo SIDE_EFFECT; exit 91; }
check_environment() { echo SIDE_EFFECT; exit 92; }
sync_runtime_components_if_needed || exit 93
initial_setup >/dev/null
initial_rc=$?
update_setup >/dev/null
update_rc=$?
[[ "$initial_rc" -eq 1 && "$update_rc" -eq 1 ]] || exit 94
printf 'preservation-guard-ok\n'
'''
        result = subprocess.run(
            ["bash", "-c", script, "--", str(MENU_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout, "preservation-guard-ok\n")
        self.assertNotIn("SIDE_EFFECT", result.stdout)

    def test_library_directory_can_be_overridden_for_isolated_install(self):
        script = r'''source "$1" --source-only
printf '%s\n' "$MX_LIB_DIR"
'''
        env = dict(os.environ, MX_LIB_DIR="/opt/MX-SCRIPT")
        result = subprocess.run(
            ["bash", "-c", script, "--", str(MENU_SCRIPT)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout, "/opt/MX-SCRIPT\n")

    def test_legacy_ws_bridge_unit_is_recognized_as_active(self):
        script = r'''source "$1" --source-only
systemctl() {
    [[ "$*" == "is-active --quiet mx-ws-ssh-bridge.service" ]] && return 3
    [[ "$*" == "is-active --quiet tdz-ws-ssh-bridge.service" ]] && return 0
    return 1
}
mx_ws_bridge_service_active || exit 94
printf 'legacy-bridge-active\n'
'''
        result = subprocess.run(
            ["bash", "-c", script, "--", str(MENU_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout, "legacy-bridge-active\n")

    def test_saved_server_message_is_loaded_without_replacement(self):
        script = r'''source "$1" --source-only
BANNER_IDENTITY_CONF="$2"
load_banner_identity_config
printf '%s\n' "$BANNER_SERVER_MESSAGE"
'''
        with tempfile.TemporaryDirectory() as temp_dir:
            identity_file = Path(temp_dir) / "banner_identity.conf"
            identity_file.write_text(
                "ADMIN_USERNAME=Misteerx\n"
                "CHANNEL_USERNAME=PharaohNetArab\n"
                "SERVER_MESSAGE=https://example.com/custom-message\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", "-c", script, "--", str(MENU_SCRIPT), str(identity_file)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout, "https://example.com/custom-message\n")

    def test_dashboard_domain_uses_legacy_config_and_defaults_when_missing(self):
        script = r'''source "$1" --source-only
EDGE_CERT_INFO_FILE="$2/edge_cert.conf"
EDGE_CERT_INFO_FALLBACK_FILE="$3"
dashboard_domain_display_value
'''
        with tempfile.TemporaryDirectory() as temp_dir:
            primary_file = Path(temp_dir) / "edge_cert.conf"
            fallback_file = Path(temp_dir) / "legacy-edge_cert.conf"
            fallback_file.write_text(
                "EDGE_CERT_MODE=certbot\nEDGE_DOMAIN=misterx-vps-88.loc.cc\n",
                encoding="utf-8",
            )
            configured = subprocess.run(
                ["bash", "-c", script, "--", str(MENU_SCRIPT), str(primary_file), str(fallback_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            fallback_file.unlink()
            missing = subprocess.run(
                ["bash", "-c", script, "--", str(MENU_SCRIPT), str(primary_file), str(fallback_file)],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(configured.returncode, 0, configured.stderr + configured.stdout)
        self.assertEqual(configured.stdout, "misterx-vps-88.loc.cc\n")
        self.assertEqual(missing.returncode, 0, missing.stderr + missing.stdout)
        self.assertEqual(missing.stdout, "None\n")


if __name__ == "__main__":
    unittest.main()
