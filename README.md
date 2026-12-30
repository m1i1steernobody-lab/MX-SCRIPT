# MX-SCRIPT

A Bash-based VPS management panel branded for **Misteerx**. The terminal palette and login portal use a violet-and-silver theme, and the `menu` command remains the entry point.

## Install command

Install from the public `master` branch with:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/m1i1steernobody-lab/MX-SCRIPT/master/install.sh)
```

## Branding and saved message

The menu and generated SSH banner use `By: @Misteerx`, the channel `https://t.me/PharaohNetArab`, and the saved Server Message `https://t.me/PharaohNetArab`. The Server Message is stored in `/etc/mxscript/banner_identity.conf`; installer updates preserve that file, and fresh installations use the same URL as their default. The banner settings screen lets the owner change the message and Telegram contacts.

The logo asset is `assets/misteerx-logo.png` and is used by the OpenVPN portal.

## Features

- SSH account creation, editing, expiry, locks, trials, traffic quotas, and usage tracking
- OpenVPN suite, WebSocket-to-SSH bridge, DNSTT, BadVPN/UDPGW, ZiVPN, certificates, and proxy management
- Optional Xray manager for VMess-WS-TLS, VLESS-WS, VLESS-WS-TLS, VLESS-HTTPUpgrade, and Trojan-WS (TLS 443 and non-TLS 80)
- User data backup and restore, service management, monitoring, and cleanup
- Responsive terminal dashboard and web portal with a violet/silver theme

## Optional Xray manager

Open main-menu option **14** in the MISTER X theme to manage the optional Xray feature. Without the theme, the original menu uses option **23**. The manager can install managed inbounds, add and remove clients, list policies, and update a client's expiry and concurrent-connection cap. It generates fresh UUIDs and random paths for new clients; runtime client profiles are kept on the server and are not part of this repository.

Adding, renewing, or removing clients is applied live through Xray's loopback API with no Xray restart, so active tunnels stay connected; enabling Trojan on an existing install also adds its inbound live. A change that alters the listener layout may still restart Xray and disconnect its active tunnels. Connect to the VPS directly over SSH before applying changes; the manager blocks changes when it detects that the SSH session appears to be routed through the same VPS. Detection may not identify every possible tunnel or proxy route.

The four Xray listeners bind only to `127.0.0.1` on separate local ports. Nginx routes each generated path exactly to its corresponding listener. VMess-WS-TLS, VLESS-WS-TLS, and VLESS-HTTPUpgrade use TLS over HTTPS on port 443; VLESS-WS without TLS uses port 80, and HAProxy sends only its exact generated request path to Nginx. VLESS links use the standard `encryption=none` parameter; the VLESS-WS profile with `security=none` is an unencrypted client-to-edge hop. Other HTTP/WebSocket traffic continues to the existing WS-to-SSH bridge, and raw SSH continues directly to sshd. Cloudflare's generic WebSocket support does not verify this exact Xray route or zone configuration; compatibility remains unverified.

Client expiry is enforced from stored timestamps by a systemd cleanup timer that runs every minute. The maximum-connections policy is enforced by Nginx across the client's managed paths with one shared per-client connection key. A value of `0` means no expiry or no connection cap. Existing client UUIDs and paths are preserved during migration; if legacy clients share a path, the manager refuses to apply a per-client cap until that ambiguity is resolved.

Xray-core 26.12.22 accepted the generated configuration in a real `xray run -test` check. That release emitted deprecation warnings for VMess, WebSocket, and HTTPUpgrade, so revalidate these transports when updating Xray-core.

### Trojan-WS (TLS 443 + non-TLS 80)

The manager's **Trojan · WS · TLS 443 / NTLS 80** section creates, lists, renews (expiry / max connections), deletes, and shows links for Trojan users. Trojan listens only on `127.0.0.1:39127` (override with `MX_XRAY_TROJAN_PORT`). Each Trojan user gets a generated WebSocket path in the `/trojan-<random>` style (the prefix can be changed with `MX_XRAY_TROJAN_PATH`, e.g. `/trojan`), unique among all managed paths. The Trojan password is a fresh UUID.

Like VLESS-WS, the same account is reachable two ways, with the same password and path and the same backend inbound:

- **TLS on 443** through the shared HAProxy/Nginx TLS edge.
- **Without TLS on port 80**: the HAProxy port-80 route (`# MX-SCRIPT Xray VLESS-WS port-80 route`) matches only generated VLESS-WS and Trojan-WS request paths exactly and sends them to `nginx_cleartext`; every other port-80 request, including SSH-WS, keeps going to the WS-to-SSH bridge, and raw SSH still goes to sshd. The `/trojan` base path is never routed on port 80 by itself. The route reads the whole buffered request line, so short WebSocket requests (under 256 bytes) match too; older installs' fixed 256-byte route is migrated automatically.

The per-client connection cap is one Nginx limit on the user's path, so it counts port-80 and port-443 connections together. Expiry, renewals, and removals cover both links. Links use this field order:

```
trojan://<password>@<domain>:443?path=/trojan-<id>&security=tls&host=<domain>&type=ws&sni=<domain>&allowInsecure=1&vcn=<domain>#<username>
trojan://<password>@<domain>:80?path=/trojan-<id>&security=none&host=<domain>&type=ws#<username>
```

The port-80 link carries no TLS between the client and the edge; use it only where that is acceptable.

The first Trojan user on an existing install adds the Trojan inbound and Nginx route live (Xray API `adi`, Nginx and HAProxy graceful reloads); existing VMess/VLESS users, SSH, and WS-SSH routes are untouched. Installs from the TLS-only Trojan release migrate on the next client change or upgrade: the port-80 route gains the existing Trojan paths without an Xray restart. `python3 mx_xray_manager.py --trojan-link <user>` prints both links; add `--tls` or `--ntls` to print one.

Third-party components retain their own licenses and notices.
