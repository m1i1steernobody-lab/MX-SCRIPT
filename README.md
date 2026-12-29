# MX-SCRIPT

A Bash-based VPS management panel branded for **Misteerx**. The terminal palette and login portal use a violet-and-silver theme, and the `menu` command remains the entry point.

## Install command

After the public repository is created, install from its `master` branch with:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/m1i1steernobody-lab/MX-SCRIPT/master/install.sh)
```

## Branding and saved message

The menu and generated SSH banner use `By: @Misteerx`, the channel `https://t.me/PharaohNetArab`, and the saved Server Message `https://t.me/PharaohNetArab`. The Server Message is stored in `/etc/mxscript/banner_identity.conf`; installer updates preserve that file, and fresh installations use the same URL as their default. The banner settings screen lets the owner change the message and Telegram contacts.

The logo asset is `assets/misteerx-logo.png` and is used by the OpenVPN portal.

## Features

- SSH account creation, editing, expiry, locks, trials, traffic quotas, and usage tracking
- OpenVPN suite, WebSocket-to-SSH bridge, DNSTT, BadVPN/UDPGW, ZiVPN, certificates, and proxy management
- User data backup and restore, service management, monitoring, and cleanup
- Responsive terminal dashboard and web portal with a violet/silver theme

Third-party components retain their own licenses and notices.
