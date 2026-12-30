# ════════════════════════════════════════════════════════════════════════
#  MX-SCRIPT  ·  "MISTER X" THEME  (neon violet · chrome silver · black)
#  Sourced at the end of menu.sh: it only overrides how things LOOK.
#  Remove the `source` line in menu.sh to go back to the old design.
# ════════════════════════════════════════════════════════════════════════

# ── Palette (truecolor, from the MISTER X logo) ─────────────────────────
MXT_V1=$'\033[38;2;76;29;149m'      # deep violet (shadow)
MXT_V2=$'\033[38;2;124;58;237m'     # violet (borders)
MXT_V3=$'\033[38;2;168;85;247m'     # neon purple (accent)
MXT_V4=$'\033[38;2;206;170;255m'    # lilac glow
MXT_SILVER=$'\033[38;2;236;234;246m' # chrome white
MXT_STEEL=$'\033[38;2;160;154;184m'  # brushed steel (labels)
MXT_DIM=$'\033[38;2;92;84;120m'      # dim violet-gray (dividers)
MXT_OK=$'\033[38;2;94;245;190m'      # mint (running)
MXT_WARN=$'\033[38;2;255;196;92m'    # amber
MXT_BAD=$'\033[38;2;255;72;120m'     # neon pink-red (stopped / danger)
MXT_CHIP=$'\033[48;2;88;28;135m'     # chip background (title badges)
MXT_CHIP_BAD=$'\033[48;2;120;20;60m'

C_RED="$MXT_BAD"; C_GREEN="$MXT_OK"; C_YELLOW="$MXT_WARN"
C_NAVY="$MXT_V2"; C_BLUE="$MXT_V3"; C_PURPLE="$MXT_V4"; C_CYAN="$MXT_V4"
C_WHITE="$MXT_SILVER"; C_GRAY="$MXT_STEEL"; C_ORANGE="$MXT_WARN"
C_TITLE="$MXT_V2"; C_CHOICE="$MXT_V3"; C_PROMPT="$MXT_V3"
C_WARN="$MXT_WARN"; C_DANGER="$MXT_BAD"
C_STATUS_A="$MXT_OK"; C_STATUS_I="$MXT_DIM"; C_ACCENT="$MXT_V4"

_mxt_rep() { local ch="$1" n="$2" out=""; (( n > 0 )) && printf -v out "%${n}s" "" && out=${out// /$ch}; printf '%s' "$out"; }

# ── Boxes: rounded, violet frame, dotted inner dividers ─────────────────
mx_box_top() {
    local color="${1:-$C_TITLE}"
    printf "  %s╭%s╮%s\n" "$color" "$(_mxt_rep ─ "$MX_BOX_WIDTH")" "$C_RESET"
}
mx_box_bot() {
    local color="${1:-$C_TITLE}"
    printf "  %s╰%s╯%s\n" "$color" "$(_mxt_rep ─ "$MX_BOX_WIDTH")" "$C_RESET"
}
mx_box_divider() {
    local color="${1:-$C_TITLE}"
    printf "  %s│%s%s%s│%s\n" "$color" "$MXT_DIM" "$(_mxt_rep ┈ "$MX_BOX_WIDTH")" "$color" "$C_RESET"
}

# Title badge:  │ ▌◆ TITLE ▐ ─────────────── │
mx_box_header() {
    local text="$1" color="${2:-$C_TITLE}" chip="$MXT_CHIP" glow="$MXT_V3"
    if [[ "$color" == "$C_DANGER" ]]; then chip="$MXT_CHIP_BAD"; glow="$MXT_BAD"; fi
    text=$(_mx_fit "$text" $((MX_BOX_WIDTH - 10)))
    local badge=" ${chip}${C_BOLD}${MXT_SILVER} ◆ ${text} ${C_RESET}"
    local w; w=$(_mx_w "$badge")
    local rest=$(( MX_BOX_WIDTH - w - 2 ))
    (( rest < 0 )) && rest=0
    printf "  %s│%s %s%s %s│%s\n" "$color" "$badge" "$glow" "$(_mxt_rep ━ "$rest")" "$color" "$C_RESET"
}

mx_row() {
    local text="$1" color="${2:-$C_TITLE}"
    text=$(_mx_fit "$text" $((MX_BOX_WIDTH - 2)))
    local content=" $text "
    local w; w=$(_mx_w "$content")
    local pad=$(( MX_BOX_WIDTH - w )); (( pad < 0 )) && pad=0
    printf "  %s│%s%s%*s%s│%s\n" "$color" "$C_RESET" "$content" "$pad" "" "$color" "$C_RESET"
}

mx_row2() {
    local left="$1" right="$2" color="${3:-$C_TITLE}"
    local half=$(( (MX_BOX_WIDTH - 1) / 2 ))
    local rhalf=$(( MX_BOX_WIDTH - 1 - half ))
    left=$(_mx_fit "$left" $((half - 1)))
    right=$(_mx_fit "$right" $((rhalf - 1)))
    local lw rw; lw=$(_mx_w "$left"); rw=$(_mx_w "$right")
    local lpad=$(( half - lw - 1 )); (( lpad < 0 )) && lpad=0
    local rpad=$(( rhalf - rw - 1 )); (( rpad < 0 )) && rpad=0
    printf "  %s│%s %s%*s%s┊%s %s%*s%s│%s\n" \
        "$color" "$C_RESET" "$left" "$lpad" "" "$MXT_DIM" \
        "$C_RESET" "$right" "$rpad" "" "$color" "$C_RESET"
}

mx_kv2() {
    local l_label="$1" l_val="$2" r_label="$3" r_val="$4" color="${5:-$C_TITLE}"
    local ll rl; printf -v ll "%-7s" "$l_label"; printf -v rl "%-4s" "$r_label"
    mx_row2 "${MXT_V4}${ll}${MXT_DIM}› ${MXT_SILVER}${l_val}${C_RESET}" \
            "${MXT_V4}${rl}${MXT_DIM}› ${MXT_SILVER}${r_val}${C_RESET}" "$color"
}

# "[ 7]" -> "07" badge
_mxt_num() {
    local n="${1//[\[\] ]/}"
    [[ "$n" =~ ^[0-9]$ ]] && n="0$n"
    printf '%s' "$n"
}
_mxt_item() {
    local num text="$2" danger="${3:-}" nc="$MXT_V3" tc="$MXT_SILVER"
    num=$(_mxt_num "$1")
    [[ -n "$danger" ]] && { nc="$MXT_BAD"; }
    printf '%s' "${MXT_V1}❮${C_BOLD}${nc}${num}${C_RESET}${MXT_V1}❯${C_RESET} ${tc}${text}${C_RESET}"
}
mx_menu2() {
    local l_num="$1" l_text="$2" r_num="$3" r_text="$4" color="${5:-$C_TITLE}" d=""
    [[ "$color" == "$C_DANGER" ]] && d=1
    local right=""
    [[ -n "$r_num" ]] && right=$(_mxt_item "$r_num" "$r_text" "$d")
    mx_row2 "$(_mxt_item "$l_num" "$l_text" "$d")" "$right" "$color"
}
mx_menu1() {
    local num="$1" text="$2" color="${3:-$C_TITLE}" d=""
    [[ "$color" == "$C_DANGER" ]] && d=1
    mx_row "$(_mxt_item "$num" "$text" "$d")" "$color"
}
mx_menu_status() {
    local num="$1" text="$2" status="$3" status_color="${4:-$C_GREEN}" color="${5:-$C_TITLE}"
    local left; left=$(_mxt_item "$num" "$text")
    local right="${status_color}● ${C_BOLD}${status}${C_RESET}"
    local available=$((MX_BOX_WIDTH - 2)) rw lw gap
    right=$(_mx_fit "$right" 20); rw=$(_mx_w "$right")
    left=$(_mx_fit "$left" $((available - rw - 1))); lw=$(_mx_w "$left")
    gap=$((available - lw - rw)); (( gap < 1 )) && gap=1
    mx_row "${left}$(printf '%*s' "$gap" '')${right}" "$color"
}

# Bars: ▰▰▰▱▱ with violet→pink as load rises
mx_bar() {
    local pct="${1:-0}" color="${2:-}" i bar="" filled
    pct=${pct%.*}; [[ "$pct" =~ ^[0-9]+$ ]] || pct=0
    (( pct > 100 )) && pct=100
    filled=$(( (pct + 5) / 10 ))
    [[ -z "$color" || "$color" == "$C_GREEN" ]] && color="$MXT_V3"
    for ((i=0; i<10; i++)); do
        if (( i < filled )); then bar+="▰"; else bar+="${MXT_DIM}▱"; fi
    done
    printf "%s%s%s" "$color" "$bar" "$C_RESET"
}
_mxt_load_color() { local p="$1"; (( p >= 90 )) && { printf '%s' "$MXT_BAD"; return; }; (( p >= 70 )) && { printf '%s' "$MXT_WARN"; return; }; printf '%s' "$MXT_V3"; }
mx_kv_bar() {
    local l_label="$1" l_pct="$2" l_extra="$3" r_label="$4" r_pct="$5" r_extra="$6"
    local ll rl; printf -v ll "%-5s" "$l_label"; printf -v rl "%-5s" "$r_label"
    mx_row2 "${MXT_V4}${ll}${C_RESET}$(mx_bar "$l_pct" "$(_mxt_load_color "$l_pct")") ${MXT_SILVER}${l_pct}%${C_RESET}${l_extra:+ ${MXT_STEEL}${l_extra}${C_RESET}}" \
            "${MXT_V4}${rl}${C_RESET}$(mx_bar "$r_pct" "$(_mxt_load_color "$r_pct")") ${MXT_SILVER}${r_pct}%${C_RESET}${r_extra:+ ${MXT_STEEL}${r_extra}${C_RESET}}"
}

mx_section() {
    local title="$1" content w pad
    title=$(_mx_fit "$title" $((MX_BOX_WIDTH - 6)))
    content="${MXT_V3}◆ ${C_BOLD}${MXT_SILVER}${title}${C_RESET} "
    w=$(_mx_w "$content"); pad=$((MX_BOX_WIDTH - w)); (( pad < 0 )) && pad=0
    printf "  %s%s%s%s\n" "$content" "$MXT_V2" "$(_mxt_rep ━ "$pad")" "$C_RESET"
}
mx_detail() {
    local label="$1" value="$2" value_color="${3:-$C_WHITE}"
    printf "  %s▸ %s%-19s%s %s%s%s\n" "$MXT_V3" "$MXT_STEEL" "${label}" "$C_RESET" "$value_color" "$value" "$C_RESET"
}
mx_message() {
    local kind="${1^^}" message="$2" color icon label line first=true
    local wrap_width=$((MX_BOX_WIDTH - 10)); (( wrap_width < 16 )) && wrap_width=16
    case "$kind" in
        OK|SUCCESS) color="$MXT_OK"; icon="✔"; label="DONE" ;;
        WARNING|WARN) color="$MXT_WARN"; icon="▲"; label="WARNING" ;;
        INFO) color="$MXT_V4"; icon="◆"; label="INFO" ;;
        CANCELLED|CANCELED) color="$MXT_WARN"; icon="◇"; label="CANCELLED" ;;
        *) color="$MXT_BAD"; icon="✖"; label="ERROR" ;;
    esac
    echo
    while IFS= read -r line; do
        if $first; then
            printf "  %s%s %s%s%s  %s%s%s\n" "$color" "$icon" "$C_BOLD" "$label" "$C_RESET" "$MXT_SILVER" "$line" "$C_RESET"
            first=false
        else
            printf "  %*s  %s%s%s\n" "$(( ${#label} + 2 ))" "" "$MXT_SILVER" "$line" "$C_RESET"
        fi
    done < <(printf '%s\n' "$message" | fold -s -w "$wrap_width")
}

# ── Banner: chrome MISTER X logo with violet shadow ─────────────────────
MXT_LOGO=(
"███╗   ███╗██╗███████╗████████╗███████╗██████╗     ██╗  ██╗"
"████╗ ████║██║██╔════╝╚══██╔══╝██╔════╝██╔══██╗    ╚██╗██╔╝"
"██╔████╔██║██║███████╗   ██║   █████╗  ██████╔╝     ╚███╔╝ "
"██║╚██╔╝██║██║╚════██║   ██║   ██╔══╝  ██╔══██╗     ██╔██╗ "
"██║ ╚═╝ ██║██║███████║   ██║   ███████╗██║  ██║    ██╔╝ ██╗"
"╚═╝     ╚═╝╚═╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝    ╚═╝  ╚═╝"
)
MXT_LOGO_SMALL=(
"███╗   ███╗██╗  ██╗"
"████╗ ████║╚██╗██╔╝"
"██╔████╔██║ ╚███╔╝ "
"██║╚██╔╝██║ ██╔██╗ "
"██║ ╚═╝ ██║██╔╝ ██╗"
"╚═╝     ╚═╝╚═╝  ╚═╝"
)
# chrome gradient top→bottom
MXT_CHROME=($'\033[38;2;250;250;255m' $'\033[38;2;232;230;245m' $'\033[38;2;212;208;232m' $'\033[38;2;190;184;220m' $'\033[38;2;168;160;205m' $'\033[38;2;140;130;190m')
MXT_SHADOW=($'\033[38;2;192;132;252m' $'\033[38;2;178;110;250m' $'\033[38;2;168;85;247m' $'\033[38;2;147;64;235m' $'\033[38;2;124;58;237m' $'\033[38;2;100;40;200m')

_mxt_center() {   # text visible-width
    local text="$1" total="$2" w left
    w=$(_mx_w "$text"); left=$(( (total - w) / 2 )); (( left < 0 )) && left=0
    printf '%*s%s' "$left" "" "$text"
}

show_banner() {
    mx_refresh_box_width
    load_banner_identity_config
    refresh_banner_cache
    refresh_dashboard_cache
    [[ -t 1 ]] && clear
    local -a logo; local i line full=$((MX_BOX_WIDTH + 2))
    if (( MX_BOX_WIDTH >= 60 )); then logo=("${MXT_LOGO[@]}")
    elif (( MX_BOX_WIDTH >= 20 )); then logo=("${MXT_LOGO_SMALL[@]}")
    else logo=(); fi
    echo
    for i in "${!logo[@]}"; do
        line="${logo[$i]}"
        line="${line//█/${MXT_CHROME[$i]}█}"
        line=$(printf '%s' "$line" | sed -E "s/([╗╔╝╚═║]+)/${MXT_SHADOW[$i]//\\/\\\\}\1/g")
        printf "  %s%s\n" "$(_mxt_center "$line" "$full")" "$C_RESET"
    done
    (( ${#logo[@]} == 0 )) && printf "  %s\n" "$(_mxt_center "${C_BOLD}${MXT_SILVER}MISTER X${C_RESET}" "$full")"
    local tag="${MXT_V2}━━━━${MXT_V3}━━ ${MXT_V4}◆ ${C_BOLD}${MXT_SILVER}S E R V E R   C O N T R O L${C_RESET} ${MXT_V4}◆ ${MXT_V3}━━${MXT_V2}━━━━"
    (( MX_BOX_WIDTH < 50 )) && tag="${MXT_V3}━━ ${MXT_V4}◆ ${C_BOLD}${MXT_SILVER}SERVER CONTROL${C_RESET} ${MXT_V4}◆ ${MXT_V3}━━"
    printf "  %s%s\n" "$(_mxt_center "$tag" "$full")" "$C_RESET"
    if [[ -n "${BANNER_SERVER_MESSAGE:-}" ]]; then
        printf "  %s\n" "$(_mxt_center "${MXT_STEEL}$(_mx_fit "${BANNER_SERVER_MESSAGE}" $((MX_BOX_WIDTH - 2)))${C_RESET}" "$full")"
    fi
    printf "  %s\n" "$(_mxt_center "${MXT_DIM}by ${MXT_V4}@Misteerx ${MXT_DIM}·${MXT_V4} t.me/PharaohNetArab${C_RESET}" "$full")"
}

mx_screen_title() {
    local title="$1" description="${2:-}" border_color="${3:-$C_TITLE}"
    echo
    mx_box_top "$border_color"
    mx_box_header "$title" "$border_color"
    if [[ -n "$description" ]]; then
        mx_row "${MXT_STEEL}${description}${C_RESET}" "$border_color"
    fi
    mx_box_bot "$border_color"
    echo
}

_mxt_pill() {   # name, active(0/1)
    if [[ "$2" == 1 ]]; then printf '%s' "${MXT_OK}●${C_RESET} ${MXT_SILVER}$1${C_RESET}"
    else printf '%s' "${MXT_BAD}○${C_RESET} ${MXT_DIM}$1${C_RESET}"; fi
}

# ── Responsive helpers: 2 columns on wide screens, 1 column on phones ───
mxt_narrow() { (( MX_BOX_WIDTH < 56 )); }
# _mxt_grid NUM TEXT NUM TEXT ...   (items in reading order)
_mxt_grid() {
    local -a n=() t=(); while (( $# )); do n+=("$1"); t+=("$2"); shift 2; done
    local cnt=${#n[@]} i
    if mxt_narrow; then
        for ((i=0; i<cnt; i++)); do mx_menu1 "${n[$i]}" "${t[$i]}"; done
        return
    fi
    local half=$(( (cnt + 1) / 2 ))
    for ((i=0; i<half; i++)); do
        mx_menu2 "${n[$i]}" "${t[$i]}" "${n[$((i+half))]:-}" "${t[$((i+half))]:-}"
    done
}
_mxt_kv() {   # LABEL VALUE LABEL VALUE
    if mxt_narrow; then
        local a b; printf -v a "%-7s" "$1"; printf -v b "%-7s" "$3"
        mx_row "${MXT_V4}${a}${MXT_DIM}› ${MXT_SILVER}$2${C_RESET}"
        mx_row "${MXT_V4}${b}${MXT_DIM}› ${MXT_SILVER}$4${C_RESET}"
    else mx_kv2 "$@"; fi
}
_mxt_barcell() { printf '%s' "${MXT_V4}$(printf '%-6s' "$1")${C_RESET}$(mx_bar "$2" "$(_mxt_load_color "$2")") ${MXT_SILVER}$2%${C_RESET}${3:+ ${MXT_STEEL}$3${C_RESET}}"; }

# ── Main menu: clean layout, numbers in reading order ───────────────────
main_menu() {
    while true; do
        export UNINSTALL_MODE="interactive"
        show_banner
        refresh_dashboard_cache

        local a_hap=0 a_ngx=0 a_ws=0 a_bvp=0 a_xray=0
        systemctl is-active --quiet haproxy && a_hap=1
        systemctl is-active --quiet nginx && a_ngx=1
        mx_ws_bridge_service_active && a_ws=1
        systemctl is-active --quiet badvpn && a_bvp=1
        systemctl is-active --quiet xray && a_xray=1

        local _cpu_pct _disk="${DASH_CACHE_DISK_PCT:-0}" _ram="${DASH_CACHE_RAM_PCT:-0}"
        _cpu_pct=$(compute_cpu_pct)
        [[ "$_disk" =~ ^[0-9]+$ ]] || _disk=0
        local _users="${MXT_V4}$(printf '%-6s' USERS)${MXT_SILVER}${DASH_CACHE_TOTAL_USERS}${MXT_DIM} total  ${MXT_OK}${DASH_CACHE_ONLINE_USERS}${MXT_DIM} online${C_RESET}"

        echo
        mx_box_top
        mx_box_header "SERVER"
        _mxt_kv "IP"     "${DASH_CACHE_PUBLIC_IP}"  "LOC" "${DASH_CACHE_LOCATION}"
        _mxt_kv "DOMAIN" "${DASH_CACHE_DOMAIN}"     "ISP" "${DASH_CACHE_ISP}"
        _mxt_kv "OS"     "${DASH_CACHE_OS_NAME}"    "UP"  "${DASH_CACHE_UPTIME}"
        mx_box_divider
        if mxt_narrow; then
            mx_row "$(_mxt_barcell CPU "$_cpu_pct" "${DASH_CACHE_CPU_CORES} cores")"
            mx_row "$(_mxt_barcell RAM "$_ram" "${DASH_CACHE_RAM_USED}")"
            mx_row "$(_mxt_barcell DISK "$_disk")"
            mx_row "$_users"
            mx_box_divider
            mx_row "$(_mxt_pill "HAProxy" $a_hap)  $(_mxt_pill "Nginx" $a_ngx)  $(_mxt_pill "WS" $a_ws)"
            mx_row "$(_mxt_pill "UDPGW" $a_bvp)  $(_mxt_pill "Xray" $a_xray)"
        else
            mx_row2 "$(_mxt_barcell CPU "$_cpu_pct" "${DASH_CACHE_CPU_CORES}c")" "$(_mxt_barcell RAM "$_ram")"
            mx_row2 "$(_mxt_barcell DISK "$_disk")" "$_users"
            mx_box_divider
            mx_row "$(_mxt_pill "HAProxy" $a_hap)  $(_mxt_pill "Nginx" $a_ngx)  $(_mxt_pill "WS" $a_ws)  $(_mxt_pill "UDPGW" $a_bvp)  $(_mxt_pill "Xray" $a_xray)"
        fi
        mx_box_bot

        echo
        mx_box_top
        mx_box_header "USERS"
        _mxt_grid 1 "Create User" 2 "Create Trial" 3 "Bulk Create" 4 "Renew Account" \
                  5 "Edit Details" 6 "Delete User" 7 "List Users" 8 "Trial Accounts" \
                  9 "Bandwidth Usage" 10 "Client Config" 11 "Lock User" 12 "Unlock User"
        mx_box_bot

        echo
        mx_box_top
        mx_box_header "PROTOCOLS & NETWORK"
        _mxt_grid 13 "Protocol Manager" 14 "Xray VLESS/Trojan" 15 "Port Management" \
                  16 "Traffic Monitor" 17 "Block Torrent"
        mx_box_bot

        echo
        mx_box_top
        mx_box_header "SYSTEM"
        _mxt_grid 18 "Domain & SSL" 19 "SSH Banner" 20 "Auto-Reboot" \
                  21 "Backup Data" 22 "Restore Data" 23 "Clean Expired"
        mx_box_bot

        echo
        mx_box_top "$C_DANGER"
        if mxt_narrow; then
            mx_menu1 "99" "Uninstall Script" "$C_DANGER"; mx_menu1 "0" "Exit" "$C_DANGER"
        else
            mx_menu2 "99" "Uninstall Script" "0" "Exit" "$C_DANGER"
        fi
        mx_box_bot "$C_DANGER"

        echo
        if ! read -r -p "  ${MXT_V2}╰─${MXT_V3}❯ ${C_BOLD}${MXT_SILVER}MISTER X${C_RESET} ${MXT_DIM}›${C_RESET} ${MXT_V4}select${C_RESET} ${MXT_V3}❯${C_RESET} " choice; then
            echo; exit 0
        fi
        choice="${choice//[[:space:]]/}"
        [[ "$choice" =~ ^0[0-9]$ ]] && choice="${choice#0}"
        case $choice in
            1) mx_run_action create_user ;;
            2) mx_run_action create_trial_account ;;
            3) mx_run_action bulk_create_users ;;
            4) mx_run_action renew_user ;;
            5) mx_run_action edit_user ;;
            6) mx_run_action delete_user ;;
            7) mx_run_action list_users ;;
            8) mx_run_action list_trial_accounts ;;
            9) mx_run_action view_user_bandwidth ;;
            10) mx_run_action client_config_menu ;;
            11) mx_run_action lock_user ;;
            12) mx_run_action unlock_user ;;
            13) protocol_menu ;;
            14) xray_manager_menu ;;
            15) edge_public_port_menu ;;
            16) traffic_monitor_menu ;;
            17) torrent_block_menu ;;
            18) mx_run_action domain_cert_menu ;;
            19) ssh_banner_menu ;;
            20) auto_reboot_menu ;;
            21) backup_data_menu ;;
            22) mx_run_action restore_user_data ;;
            23) mx_run_action cleanup_expired ;;
            99) uninstall_script ;;
            0) exit 0 ;;
            *) invalid_option ;;
        esac
    done
}

# Prompt used by every sub-menu
MX_SELECT_PROMPT="  ${MXT_V2}╰─${MXT_V3}❯ ${MXT_V4}select${C_RESET} ${MXT_V3}❯${C_RESET} "
