#!/bin/sh
set -eu

# Cat VPN OpenVPN --up / --down DNS hook
# Supports systemd-resolved (resolvectl), resolvconf, and atomic /etc/resolv.conf fallback.

ACTION="${script_type:-}"
IFACE="${dev:-}"
RUNTIME_DIR="/run/cat-vpn"
SHARED_BACKUP="${RUNTIME_DIR}/resolv.conf.catvpn-orig"
CONFIG_FILE="${RUNTIME_DIR}/dns-config.${IFACE}"
METHOD_FILE="${RUNTIME_DIR}/dns-method.${IFACE}"
TMP_RESOLV="${RUNTIME_DIR}/resolv.catvpn.tmp"

[ -n "$IFACE" ] || exit 0
mkdir -p "$RUNTIME_DIR"

collect_foreign_options() {
    DNS_SERVERS=""
    DOMAINS=""
    i=1
    while true; do
        eval "opt=\${foreign_option_${i}:-}"
        [ -n "$opt" ] || break
        set -- $opt
        if [ "${1:-}" = "dhcp-option" ]; then
            case "${2:-}" in
                DNS|dns)
                    if [ -n "${3:-}" ]; then
                        DNS_SERVERS="${DNS_SERVERS} ${3}"
                    fi
                    ;;
                DOMAIN|DOMAIN-SEARCH|domain|domain-search)
                    if [ -n "${3:-}" ]; then
                        DOMAINS="${DOMAINS} ${3}"
                    fi
                    ;;
            esac
        fi
        i=$((i + 1))
    done

    DNS_SERVERS="$(echo "$DNS_SERVERS" | xargs 2>/dev/null || echo "$DNS_SERVERS")"
    DOMAINS="$(echo "$DOMAINS" | xargs 2>/dev/null || echo "$DOMAINS")"
}

systemd_resolved_active() {
    command -v resolvectl >/dev/null 2>&1 \
        && command -v systemctl >/dev/null 2>&1 \
        && systemctl is-active --quiet systemd-resolved 2>/dev/null
}

apply_up() {
    collect_foreign_options
    if [ -z "$DNS_SERVERS" ] && [ -z "$DOMAINS" ]; then
        exit 0
    fi

    if systemd_resolved_active; then
        echo "resolvectl" > "$METHOD_FILE"
        if [ -n "$DNS_SERVERS" ]; then
            # shellcheck disable=SC2086
            resolvectl dns "$IFACE" $DNS_SERVERS || true
        fi
        if [ -n "$DOMAINS" ]; then
            # shellcheck disable=SC2086
            resolvectl domain "$IFACE" $DOMAINS || true
        else
            resolvectl domain "$IFACE" "~." || true
        fi
        exit 0
    fi

    if command -v resolvconf >/dev/null 2>&1; then
        echo "resolvconf" > "$METHOD_FILE"
        {
            if [ -n "$DOMAINS" ]; then
                printf 'search %s\n' "$DOMAINS"
            fi
            for ns in $DNS_SERVERS; do
                printf 'nameserver %s\n' "$ns"
            done
        } | resolvconf -a "${IFACE}.catvpn" -m 0 -x 2>/dev/null || true
        exit 0
    fi

    echo "resolv_conf" > "$METHOD_FILE"
    if [ -f /etc/resolv.conf ] && [ ! -f "$SHARED_BACKUP" ]; then
        cp -p /etc/resolv.conf "$SHARED_BACKUP" 2>/dev/null || true
    fi
    {
        if [ -n "$DOMAINS" ]; then
            printf 'search %s\n' "$DOMAINS"
        fi
        for ns in $DNS_SERVERS; do
            printf 'nameserver %s\n' "$ns"
        done
    } > "$CONFIG_FILE"
    {
        for f in "$RUNTIME_DIR"/dns-config.*; do
            [ -f "$f" ] || continue
            iface_name="${f##*/dns-config.}"
            echo "# Managed by Cat VPN (${iface_name})"
            cat "$f"
        done
        if [ -f "$SHARED_BACKUP" ]; then
            echo "# Previous resolver configuration:"
            cat "$SHARED_BACKUP"
        fi
    } > "$TMP_RESOLV"
    cat "$TMP_RESOLV" > /etc/resolv.conf 2>/dev/null || true
    rm -f "$TMP_RESOLV"
}

apply_down() {
    METHOD="auto"
    if [ -f "$METHOD_FILE" ]; then
        METHOD="$(cat "$METHOD_FILE" 2>/dev/null || echo "auto")"
        rm -f "$METHOD_FILE"
    fi

    case "$METHOD" in
        resolvectl)
            if command -v resolvectl >/dev/null 2>&1; then
                resolvectl revert "$IFACE" 2>/dev/null || true
            fi
            ;;
        resolvconf)
            if command -v resolvconf >/dev/null 2>&1; then
                resolvconf -d "${IFACE}.catvpn" 2>/dev/null || true
            fi
            ;;
        resolv_conf)
            rm -f "$CONFIG_FILE"
            if ls "$RUNTIME_DIR"/dns-config.* >/dev/null 2>&1; then
                {
                    for f in "$RUNTIME_DIR"/dns-config.*; do
                        [ -f "$f" ] || continue
                        iface_name="${f##*/dns-config.}"
                        echo "# Managed by Cat VPN (${iface_name})"
                        cat "$f"
                    done
                    if [ -f "$SHARED_BACKUP" ]; then
                        echo "# Previous resolver configuration:"
                        cat "$SHARED_BACKUP"
                    fi
                } > "$TMP_RESOLV"
                cat "$TMP_RESOLV" > /etc/resolv.conf 2>/dev/null || true
                rm -f "$TMP_RESOLV"
            elif [ -f "$SHARED_BACKUP" ]; then
                cat "$SHARED_BACKUP" > /etc/resolv.conf 2>/dev/null || true
                rm -f "$SHARED_BACKUP"
            fi
            ;;
        *)
            rm -f "$CONFIG_FILE"
            if [ -f "$SHARED_BACKUP" ]; then
                cat "$SHARED_BACKUP" > /etc/resolv.conf 2>/dev/null || true
                rm -f "$SHARED_BACKUP"
            fi
            ;;
    esac
}

case "$ACTION" in
    up)
        apply_up
        ;;
    down)
        apply_down
        ;;
esac

exit 0
