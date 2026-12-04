#!/usr/bin/env bash

set -Eeuo pipefail

readonly XUI_VERSION="v2.8.5"
readonly INSTALLER_COMMIT="acbb879f800380ceb8005df5b5e755b348971028"
readonly INSTALLER_SHA256="088be42617636acc9d90e4492daabf72522f51adbafb95bcf97f3eed85a44385"
readonly DEFAULT_PANEL_PORT="34567"
readonly CERT_DIR="/etc/ssl/3x-ui"
readonly CERT_FILE="${CERT_DIR}/self.crt"
readonly KEY_FILE="${CERT_DIR}/self.key"
readonly DEFAULT_INBOUND_PORT="34561"
readonly REALITY_SNI="www.grubhub.com"
readonly REALITY_TARGET="www.grubhub.com:443"

PANEL_USERNAME=""
PANEL_PASSWORD=""
PANEL_PORT=""
PUBLIC_IPV4=""
XRAY_BIN=""
INBOUND_CLIENT_EMAIL=""
INBOUND_CLIENT_ID=""
REALITY_PRIVATE_KEY=""
REALITY_PUBLIC_KEY=""
REALITY_SHORT_IDS_JSON=""
REALITY_SHORT_ID_PRIMARY=""
INBOUND_SETTINGS=""
INBOUND_STREAM_SETTINGS=""
INBOUND_SNIFFING=""
SESSION_COOKIE_FILE=""

die() {
    echo "Error: $*" >&2
    exit 1
}

is_valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535))
}

is_valid_ipv4() {
    local address="$1"
    local octets
    local octet

    [[ "$address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -r -a octets <<< "$address"
    for octet in "${octets[@]}"; do
        ((10#$octet <= 255)) || return 1
    done
}

# Always read credentials from the controlling terminal so `curl | bash` still works.
tty_read() {
    local prompt="$1"
    local -n _var="$2"
    local silent="${3:-0}"

    [[ -r /dev/tty ]] || die "interactive terminal (/dev/tty) is required"

    if [[ "$silent" == "1" ]]; then
        read -r -s -p "$prompt" _var < /dev/tty || true
        echo > /dev/tty
    else
        read -r -p "$prompt" _var < /dev/tty || true
    fi
}

prompt_credentials() {
    local confirm=""

    while true; do
        tty_read "Panel username: " PANEL_USERNAME 0
        PANEL_USERNAME="${PANEL_USERNAME#"${PANEL_USERNAME%%[![:space:]]*}"}"
        PANEL_USERNAME="${PANEL_USERNAME%"${PANEL_USERNAME##*[![:space:]]}"}"
        if [[ -n "$PANEL_USERNAME" ]]; then
            break
        fi
        echo "Username cannot be empty." > /dev/tty
    done

    while true; do
        tty_read "Panel password: " PANEL_PASSWORD 1
        if [[ -z "$PANEL_PASSWORD" ]]; then
            echo "Password cannot be empty." > /dev/tty
            continue
        fi
        tty_read "Confirm password: " confirm 1
        if [[ "$PANEL_PASSWORD" == "$confirm" ]]; then
            break
        fi
        echo "Passwords do not match. Try again." > /dev/tty
    done
}

choose_panel_port() {
    local selected=""

    if [[ -r /dev/tty ]]; then
        while true; do
            tty_read "Panel port [${DEFAULT_PANEL_PORT}]: " selected 0
            selected="${selected:-$DEFAULT_PANEL_PORT}"
            if is_valid_port "$selected"; then
                PANEL_PORT="$selected"
                return
            fi
            echo "Please enter a port from 1 to 65535." > /dev/tty
        done
    fi

    PANEL_PORT="$DEFAULT_PANEL_PORT"
    echo "No interactive terminal detected; using panel port ${PANEL_PORT}."
}

detect_public_ipv4() {
    local endpoint
    local detected=""
    local endpoints=(
        "https://api4.ipify.org"
        "https://ipv4.icanhazip.com"
        "https://ifconfig.me/ip"
    )

    for endpoint in "${endpoints[@]}"; do
        detected=$(curl -4fsS --connect-timeout 5 --max-time 10 "$endpoint" 2>/dev/null | tr -d '[:space:]"') || true
        if is_valid_ipv4 "$detected"; then
            PUBLIC_IPV4="$detected"
            return
        fi
    done

    if [[ -r /dev/tty ]]; then
        while true; do
            tty_read "Public IPv4 could not be detected. Enter it manually: " detected 0
            detected=$(printf '%s' "$detected" | tr -d '[:space:]"')
            if is_valid_ipv4 "$detected"; then
                PUBLIC_IPV4="$detected"
                return
            fi
            echo "Please enter a valid public IPv4 address." > /dev/tty
        done
    fi

    die "public IPv4 detection failed and no interactive terminal is available"
}

find_xray_bin() {
    local candidate
    local matches=()

    for candidate in \
        /usr/local/x-ui/bin/xray-linux-amd64 \
        /usr/local/x-ui/bin/xray-linux-arm64 \
        /usr/local/x-ui/bin/xray-linux-arm \
        /usr/local/x-ui/bin/xray
    do
        if [[ -x "$candidate" ]]; then
            XRAY_BIN="$candidate"
            return
        fi
    done

    if compgen -G "/usr/local/x-ui/bin/xray*" > /dev/null; then
        mapfile -t matches < <(compgen -G "/usr/local/x-ui/bin/xray*")
        for candidate in "${matches[@]}"; do
            if [[ -x "$candidate" && -f "$candidate" ]]; then
                XRAY_BIN="$candidate"
                return
            fi
        done
    fi

    if command -v xray >/dev/null 2>&1; then
        XRAY_BIN=$(command -v xray)
        return
    fi

    die "xray binary not found under /usr/local/x-ui/bin"
}

generate_inbound_material() {
    local key_out=""
    local short_ids=()
    local hex_len
    local sid
    local first=1
    local json="["

    find_xray_bin

    INBOUND_CLIENT_ID=$("$XRAY_BIN" uuid | tr -d '[:space:]')
    [[ "$INBOUND_CLIENT_ID" =~ ^[0-9a-fA-F-]{36}$ ]] || die "failed to generate client UUID via xray"

    INBOUND_CLIENT_EMAIL=$(openssl rand -hex 4)
    [[ -n "$INBOUND_CLIENT_EMAIL" ]] || die "failed to generate client email"

    key_out=$("$XRAY_BIN" x25519)
    REALITY_PRIVATE_KEY=$(printf '%s\n' "$key_out" | awk -F': *' 'BEGIN{IGNORECASE=1} /Private/ {print $2; exit}' | tr -d '[:space:]')
    REALITY_PUBLIC_KEY=$(printf '%s\n' "$key_out" | awk -F': *' 'BEGIN{IGNORECASE=1} /Public|Password/ {print $2; exit}' | tr -d '[:space:]')

    [[ -n "$REALITY_PRIVATE_KEY" ]] || die "failed to parse Reality private key from: $key_out"
    [[ -n "$REALITY_PUBLIC_KEY" ]] || die "failed to parse Reality public key from: $key_out"

    # Reality shortId: even-length hex, 2-16 chars.
    for hex_len in 14 2 12 10 4 6 16 8; do
        sid=$(openssl rand -hex $((hex_len / 2)))
        short_ids+=("$sid")
    done
    REALITY_SHORT_ID_PRIMARY="${short_ids[0]}"

    for sid in "${short_ids[@]}"; do
        if [[ "$first" -eq 1 ]]; then
            first=0
        else
            json+=","
        fi
        json+="\"${sid}\""
    done
    json+="]"
    REALITY_SHORT_IDS_JSON="$json"

    INBOUND_SETTINGS=$(cat <<EOF
{
  "clients": [
    {
      "email": "${INBOUND_CLIENT_EMAIL}",
      "flow": "xtls-rprx-vision",
      "id": "${INBOUND_CLIENT_ID}",
      "password": "",
      "limitIp": 0,
      "totalGB": 0,
      "expiryTime": 0,
      "enable": true,
      "tgId": "",
      "subId": "",
      "comment": "",
      "reset": 0
    }
  ],
  "decryption": "none",
  "encryption": "none"
}
EOF
)

    # Nested realitySettings.settings is required by 3x-ui share-link export (pbk/fp/spx).
    # Xray server itself only uses privateKey; publicKey is for clients / panel UI.
    INBOUND_STREAM_SETTINGS=$(cat <<EOF
{
  "network": "tcp",
  "realitySettings": {
    "maxClientVer": "",
    "maxTimediff": 0,
    "minClientVer": "",
    "mldsa65Seed": "",
    "privateKey": "${REALITY_PRIVATE_KEY}",
    "serverNames": [
      "${REALITY_SNI}"
    ],
    "shortIds": ${REALITY_SHORT_IDS_JSON},
    "show": false,
    "target": "${REALITY_TARGET}",
    "xver": 0,
    "settings": {
      "publicKey": "${REALITY_PUBLIC_KEY}",
      "fingerprint": "chrome",
      "serverName": "",
      "spiderX": "/",
      "mldsa65Verify": ""
    }
  },
  "security": "reality",
  "tcpSettings": {
    "acceptProxyProtocol": false,
    "header": {
      "type": "none"
    }
  }
}
EOF
)

    INBOUND_SNIFFING=$(cat <<'EOF'
{
  "enabled": true,
  "destOverride": [
    "http",
    "tls",
    "quic",
    "fakedns"
  ],
  "metadataOnly": false,
  "routeOnly": false
}
EOF
)
}

stop_panel() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop x-ui >/dev/null 2>&1 || true
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service x-ui stop >/dev/null 2>&1 || true
    fi
}

start_panel() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable x-ui >/dev/null
        systemctl restart x-ui
    elif command -v rc-service >/dev/null 2>&1; then
        rc-update add x-ui default >/dev/null 2>&1 || true
        rc-service x-ui restart
    else
        die "could not find systemctl or rc-service"
    fi
}

ensure_openrc_logger() {
    # Alpine/OpenRC fail2ban depends on the logger service.
    if [[ -x /etc/init.d/logger ]]; then
        rc-update add logger default >/dev/null 2>&1 || true
        rc-service logger start >/dev/null 2>&1 || true
        return
    fi

    # Minimal systems may not ship the logger service; try common providers.
    if command -v apk >/dev/null 2>&1; then
        apk add --no-cache busybox-openrc >/dev/null 2>&1 || true
    fi

    if [[ -x /etc/init.d/logger ]]; then
        rc-update add logger default >/dev/null 2>&1 || true
        rc-service logger start >/dev/null 2>&1 || true
    fi
}

verify_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "Fail2ban was not installed successfully; retrying setup..."
        XUI_ENABLE_FAIL2BAN=true /usr/bin/x-ui setup-fail2ban || true
    fi

    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "Warning: fail2ban is not available; continuing without it."
        return
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now fail2ban >/dev/null 2>&1 || true
    elif command -v rc-service >/dev/null 2>&1; then
        ensure_openrc_logger
        rc-update add fail2ban default >/dev/null 2>&1 || true
        rc-service fail2ban restart >/dev/null 2>&1 || rc-service fail2ban start >/dev/null 2>&1 || true
    fi

    if ! fail2ban-client ping >/dev/null 2>&1; then
        echo "Warning: fail2ban is installed but not responding; continuing without it."
        return
    fi

    if ! fail2ban-client status 3x-ipl >/dev/null 2>&1; then
        echo "Warning: fail2ban jail 3x-ipl is not active; continuing."
        return
    fi

    echo "Fail2ban is active (jail: 3x-ipl)."
}

wait_for_panel() {
    local attempt
    local panel_url="https://127.0.0.1:${PANEL_PORT}/"

    for attempt in {1..60}; do
        if curl -kfsS --connect-timeout 2 --max-time 5 "$panel_url" >/dev/null 2>&1; then
            return
        fi
        sleep 1
    done

    die "panel did not become ready at ${panel_url}"
}

response_succeeded() {
    grep -Eq '"success"[[:space:]]*:[[:space:]]*true' <<< "$1"
}

inbound_matches_requested_config() {
    local response="$1"

    grep -Fq "\"port\":${DEFAULT_INBOUND_PORT}" <<< "$response" &&
        grep -Fq "$INBOUND_CLIENT_EMAIL" <<< "$response" &&
        grep -Fq "$INBOUND_CLIENT_ID" <<< "$response" &&
        grep -Fq "$REALITY_PRIVATE_KEY" <<< "$response" &&
        grep -Fq "$REALITY_PUBLIC_KEY" <<< "$response" &&
        grep -Fq "$REALITY_TARGET" <<< "$response"
}

create_default_inbound() {
    local base_url="https://127.0.0.1:${PANEL_PORT}"
    local login_response
    local list_response
    local add_response
    local restart_response
    local inbound_id=""
    local created=0

    SESSION_COOKIE_FILE=$(mktemp)

    login_response=$(curl -kfsS \
        -c "$SESSION_COOKIE_FILE" \
        -X POST \
        --data-urlencode "username=${PANEL_USERNAME}" \
        --data-urlencode "password=${PANEL_PASSWORD}" \
        "${base_url}/login")
    response_succeeded "$login_response" || die "local panel API login failed: ${login_response}"

    list_response=$(curl -kfsS \
        -b "$SESSION_COOKIE_FILE" \
        "${base_url}/panel/api/inbounds/list")
    response_succeeded "$list_response" || die "could not list panel inbounds: ${list_response}"

    if grep -Fq "\"port\":${DEFAULT_INBOUND_PORT}" <<< "$list_response"; then
        inbound_matches_requested_config "$list_response" \
            || die "inbound port ${DEFAULT_INBOUND_PORT} already exists with different settings"
        echo "Default inbound on port ${DEFAULT_INBOUND_PORT} already exists; keeping it."
    else
        if grep -Fq "$INBOUND_CLIENT_EMAIL" <<< "$list_response" || grep -Fq "$INBOUND_CLIENT_ID" <<< "$list_response"; then
            die "the requested client email or UUID already exists in a different inbound"
        fi

        echo "Creating the default VLESS Reality inbound on port ${DEFAULT_INBOUND_PORT}..."
        add_response=$(curl -kfsS \
            -b "$SESSION_COOKIE_FILE" \
            -X POST \
            --data-urlencode "up=0" \
            --data-urlencode "down=0" \
            --data-urlencode "total=0" \
            --data-urlencode "remark=" \
            --data-urlencode "enable=true" \
            --data-urlencode "expiryTime=0" \
            --data-urlencode "trafficReset=never" \
            --data-urlencode "lastTrafficResetTime=0" \
            --data-urlencode "listen=" \
            --data-urlencode "port=${DEFAULT_INBOUND_PORT}" \
            --data-urlencode "protocol=vless" \
            --data-urlencode "settings=${INBOUND_SETTINGS}" \
            --data-urlencode "streamSettings=${INBOUND_STREAM_SETTINGS}" \
            --data-urlencode "sniffing=${INBOUND_SNIFFING}" \
            "${base_url}/panel/api/inbounds/add")
        response_succeeded "$add_response" || die "default inbound creation failed: ${add_response}"
        inbound_id=$(grep -oE '"id"[[:space:]]*:[[:space:]]*[0-9]+' <<< "$add_response" | head -n 1 | grep -oE '[0-9]+$' || true)
        created=1
    fi

    restart_response=$(curl -kfsS \
        -b "$SESSION_COOKIE_FILE" \
        -X POST \
        "${base_url}/panel/api/server/restartXrayService")
    if ! response_succeeded "$restart_response"; then
        if [[ "$created" == "1" && -n "$inbound_id" ]]; then
            curl -kfsS -b "$SESSION_COOKIE_FILE" -X POST \
                "${base_url}/panel/api/inbounds/del/${inbound_id}" >/dev/null 2>&1 || true
        fi
        die "Xray rejected the default inbound configuration: ${restart_response}"
    fi

    list_response=$(curl -kfsS \
        -b "$SESSION_COOKIE_FILE" \
        "${base_url}/panel/api/inbounds/list")
    response_succeeded "$list_response" || die "could not verify the default inbound"
    inbound_matches_requested_config "$list_response" || die "default inbound database verification failed"

    rm -f "$SESSION_COOKIE_FILE"
    SESSION_COOKIE_FILE=""
}

cleanup() {
    rm -f "${installer_file:-}" "${SESSION_COOKIE_FILE:-}"
}

[[ ${EUID} -eq 0 ]] || die "run this script as root"
command -v curl >/dev/null 2>&1 || die "curl is required"

prompt_credentials
choose_panel_port

installer_file=$(mktemp)
trap cleanup EXIT

installer_url="https://raw.githubusercontent.com/MHSanaei/3x-ui/${INSTALLER_COMMIT}/install.sh"
echo "Downloading the pinned official installer..."
curl -fL --retry 5 --connect-timeout 15 --max-time 120 "$installer_url" -o "$installer_file"

actual_sha256=$(sha256sum "$installer_file" | awk '{print $1}')
[[ "$actual_sha256" == "$INSTALLER_SHA256" ]] || die "official installer checksum mismatch"

echo "Installing 3x-ui ${XUI_VERSION} with SQLite..."
XUI_NONINTERACTIVE=1 \
XUI_DB_TYPE=sqlite \
XUI_USERNAME="$PANEL_USERNAME" \
XUI_PASSWORD="$PANEL_PASSWORD" \
XUI_PANEL_PORT="$PANEL_PORT" \
XUI_WEB_BASE_PATH="/" \
XUI_SSL_MODE=none \
XUI_ENABLE_FAIL2BAN=true \
    bash "$installer_file" "$XUI_VERSION"

[[ -x /usr/local/x-ui/x-ui ]] || die "3x-ui binary was not installed"
command -v openssl >/dev/null 2>&1 || die "openssl was not installed"

# Keep the panel stopped while replacing its temporary HTTP configuration.
stop_panel
detect_public_ipv4

echo "Generating a 10-year self-signed certificate for ${PUBLIC_IPV4}..."
install -d -m 700 "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
    -keyout "$KEY_FILE" \
    -out "$CERT_FILE" \
    -days 3650 \
    -subj "/CN=${PUBLIC_IPV4}" \
    -addext "subjectAltName=IP:${PUBLIC_IPV4}"
chmod 600 "$KEY_FILE"
chmod 644 "$CERT_FILE"

echo "Applying the customized panel settings..."
/usr/local/x-ui/x-ui setting \
    -username "$PANEL_USERNAME" \
    -password "$PANEL_PASSWORD" \
    -port "$PANEL_PORT" \
    -webBasePath "/"
/usr/local/x-ui/x-ui cert -webCert "$CERT_FILE" -webCertKey "$KEY_FILE"

echo "Generating UUID / Reality keys / shortIds via xray..."
generate_inbound_material

verify_fail2ban
start_panel
wait_for_panel
create_default_inbound

settings=$(/usr/local/x-ui/x-ui setting -show true)
grep -Fq "port: ${PANEL_PORT}" <<< "$settings" || die "panel port verification failed"
grep -Fq "webBasePath: /" <<< "$settings" || die "panel root path verification failed"

cert_settings=$(/usr/local/x-ui/x-ui setting -getCert true)
grep -Fq "$CERT_FILE" <<< "$cert_settings" || die "panel certificate verification failed"
grep -Fq "$KEY_FILE" <<< "$cert_settings" || die "panel private key verification failed"

vless_link="vless://${INBOUND_CLIENT_ID}@${PUBLIC_IPV4}:${DEFAULT_INBOUND_PORT}?type=tcp&encryption=none&security=reality&pbk=${REALITY_PUBLIC_KEY}&fp=chrome&sni=${REALITY_SNI}&sid=${REALITY_SHORT_ID_PRIMARY}&flow=xtls-rprx-vision#3xui-reality"

echo
echo "3x-ui ${XUI_VERSION} installation complete."
echo "URL:           https://${PUBLIC_IPV4}:${PANEL_PORT}"
echo "Username:      ${PANEL_USERNAME}"
echo "Cert:          ${CERT_FILE}"
echo "Key:           ${KEY_FILE}"
echo "Inbound:       VLESS Reality on port ${DEFAULT_INBOUND_PORT} (${INBOUND_CLIENT_EMAIL})"
echo "UUID:          ${INBOUND_CLIENT_ID}"
echo "Reality PBK:   ${REALITY_PUBLIC_KEY}"
echo "Reality SID:   ${REALITY_SHORT_ID_PRIMARY}"
echo "SNI / Target:  ${REALITY_SNI} / ${REALITY_TARGET}"
echo "VLESS link:    ${vless_link}"
echo "Note: browsers will warn until this self-signed certificate is trusted on the client."
