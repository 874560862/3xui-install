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
readonly LIGHT_XRAY_VERSION="25.8.3"
readonly LIGHT_DEFAULT_SNI="pypi.org"
readonly MEMORY_THRESHOLD_BYTES=134217728

PANEL_USERNAME=""
PANEL_PASSWORD=""
PANEL_PORT=""
PUBLIC_IPV4=""
PUBLIC_IPV6=""
PUBLIC_ADDRESS=""
PUBLIC_ADDRESS_KIND=""
PUBLIC_URL_HOST=""
INSTALL_MODE="panel"
MEMORY_BYTES=0
MEMORY_SOURCE=""
CGROUP_LIMIT_BYTES=0
CGROUP_LIMIT_SOURCE=""
LIGHT_PORT=""
LIGHT_PUBLIC_PORT=""
LIGHT_SNI=""
PANEL_PUBLIC_PORT=""
PANEL_API_BASE=""
WORK_DIR=""
LIGHT_INSTALL_PENDING=0
LIGHT_SERVICE_PATH=""
INIT_KIND=""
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
    [[ "$1" =~ ^[0-9]{1,10}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535))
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

is_public_ipv4() {
    is_valid_ipv4 "$1" || return 1
    local a b c d
    IFS='.' read -r a b c d <<< "$1"
    a=$((10#$a)); b=$((10#$b)); c=$((10#$c))
    ((a > 0 && a < 224 && a != 10 && a != 127)) || return 1
    ((!(a == 100 && b >= 64 && b <= 127))) || return 1
    ((!(a == 169 && b == 254))) || return 1
    ((!(a == 172 && b >= 16 && b <= 31))) || return 1
    ((!(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))))) || return 1
    ((!(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))))) || return 1
    ((!(a == 203 && b == 0 && c == 113))) || return 1
}

is_valid_ipv6() {
    local address="$1" tail group count=0 compressed=0
    local groups=()
    [[ "$address" == *:* && "$address" != *%* ]] || return 1
    if [[ "$address" == *.* ]]; then
        tail="${address##*:}"
        is_valid_ipv4 "$tail" || return 1
        address="${address%:*}:ffff:ffff"
    fi
    [[ "$address" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    if [[ "$address" == *::* ]]; then
        compressed=1
        tail="${address#*::}"
        [[ "$tail" != *::* ]] || return 1
    else
        [[ "$address" != :* && "$address" != *: ]] || return 1
    fi
    [[ "$address" != *:::* ]] || return 1
    [[ "$address" != :* || "$address" == ::* ]] || return 1
    [[ "$address" != *: || "$address" == *:: ]] || return 1
    IFS=':' read -r -a groups <<< "$address"
    for group in "${groups[@]}"; do
        [[ -n "$group" ]] || continue
        [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
        count=$((count + 1))
    done
    if ((compressed)); then
        ((count < 8))
    else
        ((count == 8))
    fi
}

is_public_ipv6() {
    is_valid_ipv6 "$1" && [[ "${1,,}" =~ ^[23][0-9a-f]{3}: && "${1,,}" != 2001:db8:* ]]
}

is_valid_sni() {
    local name="$1" label
    local labels=()
    [[ ${#name} -le 253 && "$name" == *.* && "$name" != *..* && "$name" != .* && "$name" != *. ]] || return 1
    IFS='.' read -r -a labels <<< "$name"
    for label in "${labels[@]}"; do
        [[ "$label" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] || return 1
    done
}

consider_memory_limit() {
    local value="$1" source="$2"
    [[ "$value" =~ ^[0-9]+$ && ${#value} -le 18 ]] || return 0
    value=$((10#$value))
    ((value > 0)) || return 0
    if ((CGROUP_LIMIT_BYTES == 0 || value < CGROUP_LIMIT_BYTES)); then
        CGROUP_LIMIT_BYTES="$value"
        CGROUP_LIMIT_SOURCE="$source"
    fi
}

detect_effective_memory() {
    local cgroup_file="${1:-/proc/self/cgroup}" mountinfo_file="${2:-/proc/self/mountinfo}"
    local meminfo_file="${3:-/proc/meminfo}" root mount version cpath base limit_file value total
    CGROUP_LIMIT_BYTES=0; CGROUP_LIMIT_SOURCE=""; MEMORY_BYTES=0; MEMORY_SOURCE=""
    while IFS=$'\t' read -r root mount version; do
        [[ -n "$mount" ]] || continue
        printf -v root '%b' "$root"
        printf -v mount '%b' "$mount"
        if [[ "$version" == 2 ]]; then
            cpath=$(awk -F: '$1 == "0" && $2 == "" { print $3; exit }' "$cgroup_file")
            limit_file="memory.max"
        else
            cpath=$(awk -F: '$2 ~ /(^|,)memory(,|$)/ { print $3; exit }' "$cgroup_file")
            limit_file="memory.limit_in_bytes"
        fi
        [[ -n "$cpath" ]] || continue
        if [[ "$cpath" == "$root" || "$cpath" == / ]]; then
            base="$mount"
        elif [[ "$root" == / ]]; then
            base="${mount}${cpath}"
        elif [[ "$cpath" == "$root/"* ]]; then
            base="${mount}${cpath#"$root"}"
        else
            continue
        fi
        while [[ "$base" == "$mount" || "$base" == "$mount/"* ]]; do
            if [[ -r "$base/$limit_file" ]]; then
                IFS= read -r value < "$base/$limit_file" || true
                consider_memory_limit "${value:-}" "$base/$limit_file"
            fi
            [[ "$base" != "$mount" ]] || break
            base="${base%/*}"
        done
    done < <(awk '
        { for (i=7; i<=NF; i++) if ($i=="-") {
            if ($(i+1)=="cgroup2") print $4 "\t" $5 "\t2";
            else if ($(i+1)=="cgroup" && $(i+3) ~ /(^|,)memory(,|$)/) print $4 "\t" $5 "\t1";
            break;
        }}' "$mountinfo_file")
    total=$(awk '$1=="MemTotal:" { printf "%.0f\n", $2*1024; exit }' "$meminfo_file")
    if ((CGROUP_LIMIT_BYTES > 0)); then
        MEMORY_BYTES="$CGROUP_LIMIT_BYTES"
        MEMORY_SOURCE="$CGROUP_LIMIT_SOURCE"
        if [[ "$total" =~ ^[0-9]+$ ]] && ((total > 0 && total < MEMORY_BYTES)); then
            MEMORY_BYTES="$total"
        fi
    elif is_container_environment "$cgroup_file"; then
        MEMORY_SOURCE="container memory limit unavailable"
    elif [[ "$total" =~ ^[0-9]+$ ]] && ((total > 0)); then
        MEMORY_BYTES="$total"
        MEMORY_SOURCE="$meminfo_file (no container quota)"
    fi
}

is_container_environment() {
    [[ -f /.dockerenv || -f /run/.containerenv || -f /run/systemd/container || -n "${container:-}" ]] && return 0
    grep -Eq 'lxc|docker|kubepods|libpod|containerd' "${1:-/proc/self/cgroup}" && return 0
    if [[ -r /proc/1/environ ]] && tr '\0' '\n' < /proc/1/environ | grep -E '^container=(lxc|docker|podman|systemd-nspawn|openvz)$' >/dev/null; then
        return 0
    fi
    command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet
}

choose_install_mode() {
    local choice=""
    if ((MEMORY_BYTES > MEMORY_THRESHOLD_BYTES)); then
        INSTALL_MODE="panel"
        return
    fi
    echo "1) 安装轻量 Xray ${LIGHT_XRAY_VERSION}"
    echo "2) 继续安装 3x-ui 面板"
    while true; do
        tty_read "选择安装方式 [1]: " choice
        case "${choice:-1}" in
            1) INSTALL_MODE="light"; return ;;
            2) INSTALL_MODE="panel"; return ;;
            *) echo "请输入 1 或 2。" > /dev/tty ;;
        esac
    done
}

detect_network_addresses() {
    local endpoint detected address
    PUBLIC_IPV4=""; PUBLIC_IPV6=""; PUBLIC_ADDRESS=""; PUBLIC_ADDRESS_KIND=""
    for endpoint in https://api4.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip; do
        detected=$(curl -4fsS --connect-timeout 3 --max-time 6 "$endpoint" 2>/dev/null | tr -d '[:space:]"') || true
        if is_public_ipv4 "$detected"; then PUBLIC_IPV4="$detected"; break; fi
    done
    if command -v ip >/dev/null 2>&1; then
        while IFS= read -r address; do
            if is_public_ipv4 "$address" && [[ -z "$PUBLIC_IPV4" || "$PUBLIC_IPV4" == "$address" ]]; then
                PUBLIC_IPV4="$address"; PUBLIC_ADDRESS_KIND="dedicated-v4"; break
            fi
        done < <(ip -o -4 addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')
        while IFS= read -r address; do
            if is_public_ipv6 "$address"; then PUBLIC_IPV6="$address"; break; fi
        done < <(ip -o -6 addr show scope global 2>/dev/null | awk '!/tentative|deprecated|dadfailed/ {split($4,a,"/"); print a[1]}')
    fi
    if [[ -z "$PUBLIC_IPV6" ]]; then
        for endpoint in https://api6.ipify.org https://ipv6.icanhazip.com; do
            detected=$(curl -6fsS --connect-timeout 3 --max-time 6 "$endpoint" 2>/dev/null | tr -d '[:space:]"') || true
            if is_public_ipv6 "$detected"; then PUBLIC_IPV6="$detected"; break; fi
        done
    fi
    return 0
}

choose_public_address() {
    local choice="" selected="" default=1
    if [[ "$PUBLIC_ADDRESS_KIND" == dedicated-v4 ]]; then
        PUBLIC_ADDRESS="$PUBLIC_IPV4"
        echo "检测到独立 IPv4：${PUBLIC_ADDRESS}，使用 IPv4。"
    else
        [[ -z "$PUBLIC_IPV6" ]] || default=2
        echo "1) NAT IPv4：${PUBLIC_IPV4:-未检测到，选后手动输入}"
        echo "2) IPv6：${PUBLIC_IPV6:-未检测到，选后手动输入}"
        while true; do
            tty_read "选择连接 / HTTPS 地址 [${default}]: " choice
            case "${choice:-$default}" in
                1)
                    selected="$PUBLIC_IPV4"
                    while ! is_valid_ipv4 "$selected"; do tty_read "请输入 NAT 公网 IPv4: " selected; done
                    PUBLIC_ADDRESS="$selected"; PUBLIC_ADDRESS_KIND="nat-v4"; break ;;
                2)
                    selected="$PUBLIC_IPV6"
                    while ! is_valid_ipv6 "$selected"; do tty_read "请输入 IPv6: " selected; done
                    PUBLIC_ADDRESS="$selected"; PUBLIC_ADDRESS_KIND="ipv6"; break ;;
                *) echo "请输入 1 或 2。" > /dev/tty ;;
            esac
        done
    fi
    PUBLIC_URL_HOST="$PUBLIC_ADDRESS"
    [[ "$PUBLIC_ADDRESS_KIND" != ipv6 ]] || PUBLIC_URL_HOST="[${PUBLIC_ADDRESS}]"
}

choose_service_public_port() {
    local actual="$1" destination="$2" selected=""
    printf -v "$destination" '%s' "$actual"
    [[ "$PUBLIC_ADDRESS_KIND" == nat-v4 ]] || return 0
    while true; do
        tty_read "NAT IPv4 公网映射端口 [${actual}]: " selected
        selected="${selected:-$actual}"
        if is_valid_port "$selected"; then printf -v "$destination" '%s' "$((10#$selected))"; return; fi
        echo "请输入 1 至 65535 的端口。" > /dev/tty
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
            if is_valid_port "$selected" && ((10#$selected != 10#$DEFAULT_INBOUND_PORT)); then
                PANEL_PORT="$((10#$selected))"
                return
            fi
            echo "请输入 1 至 65535 的端口；面板端口不能与入站 ${DEFAULT_INBOUND_PORT} 相同。" > /dev/tty
        done
    fi

    PANEL_PORT="$DEFAULT_PANEL_PORT"
    echo "No interactive terminal detected; using panel port ${PANEL_PORT}."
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
    local material_sni="${1:-$REALITY_SNI}"
    local material_target="${2:-$REALITY_TARGET}"

    [[ -n "$XRAY_BIN" ]] || find_xray_bin

    INBOUND_CLIENT_ID=$("$XRAY_BIN" uuid | tr -d '[:space:]')
    [[ "$INBOUND_CLIENT_ID" =~ ^[0-9a-fA-F-]{36}$ ]] || die "failed to generate client UUID via xray"

    INBOUND_CLIENT_EMAIL=$(openssl rand -hex 4)
    [[ -n "$INBOUND_CLIENT_EMAIL" ]] || die "failed to generate client email"

    key_out=$("$XRAY_BIN" x25519)
    REALITY_PRIVATE_KEY=$(printf '%s\n' "$key_out" | awk -F': *' 'tolower($1) ~ /private/ {print $2; exit}' | tr -d '[:space:]')
    REALITY_PUBLIC_KEY=$(printf '%s\n' "$key_out" | awk -F': *' 'tolower($1) ~ /public|password/ {print $2; exit}' | tr -d '[:space:]')

    [[ -n "$REALITY_PRIVATE_KEY" ]] || die "failed to parse Reality private key"
    [[ -n "$REALITY_PUBLIC_KEY" ]] || die "failed to parse Reality public key"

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
      "${material_sni}"
    ],
    "shortIds": ${REALITY_SHORT_IDS_JSON},
    "show": false,
    "target": "${material_target}",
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

choose_light_options() {
    local selected=""
    while true; do
        tty_read "Xray 入站端口 [${DEFAULT_INBOUND_PORT}]: " selected
        selected="${selected:-$DEFAULT_INBOUND_PORT}"
        if is_valid_port "$selected"; then
            LIGHT_PORT="$((10#$selected))"
            if ! tcp_port_in_use "$LIGHT_PORT"; then break; fi
            echo "TCP ${LIGHT_PORT} 已被占用，请选择其他端口。" > /dev/tty
        else
            echo "请输入 1 至 65535 的端口。" > /dev/tty
        fi
    done
    while true; do
        tty_read "REALITY SNI [${LIGHT_DEFAULT_SNI}]: " selected
        selected="${selected:-$LIGHT_DEFAULT_SNI}"
        selected="${selected%.}"
        if is_valid_sni "$selected"; then LIGHT_SNI="${selected,,}"; break; fi
        echo "请输入有效的 ASCII 域名，例如 pypi.org。" > /dev/tty
    done
    choose_service_public_port "$LIGHT_PORT" LIGHT_PUBLIC_PORT
}

tcp_port_in_use() {
    local port="$1" listeners=""
    if command -v ss >/dev/null 2>&1; then
        listeners=$(ss -H -lnt 2>/dev/null) || true
    elif command -v netstat >/dev/null 2>&1; then
        listeners=$(netstat -lnt 2>/dev/null) || true
    else
        return 1
    fi
    awk -v port="$port" '$4 ~ (":" port "$") {found=1} END {exit !found}' <<< "$listeners"
}

ensure_light_dependencies() {
    if command -v openssl >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1 &&
        [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]]; then
        return
    fi
    if command -v apk >/dev/null 2>&1; then
        apk add --no-cache ca-certificates openssl unzip
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates openssl unzip
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y ca-certificates openssl unzip
    elif command -v yum >/dev/null 2>&1; then
        yum install -y ca-certificates openssl unzip
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install ca-certificates openssl unzip
    else
        die "install ca-certificates, openssl and unzip before running this script"
    fi
}

select_init_system() {
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        INIT_KIND="systemd"
        LIGHT_SERVICE_PATH="/etc/systemd/system/xray.service"
    elif command -v rc-service >/dev/null 2>&1; then
        INIT_KIND="openrc"
        LIGHT_SERVICE_PATH="/etc/init.d/xray"
    else
        die "light Xray requires a running systemd or OpenRC system"
    fi
}

light_release_asset() {
    case "${1:-$(uname -m)}" in
        x86_64|amd64) echo "Xray-linux-64.zip" ;;
        aarch64|arm64) echo "Xray-linux-arm64-v8a.zip" ;;
        armv7l|armv7) echo "Xray-linux-arm32-v7a.zip" ;;
        armv6l) echo "Xray-linux-arm32-v6.zip" ;;
        i386|i686) echo "Xray-linux-32.zip" ;;
        ppc64le) echo "Xray-linux-ppc64le.zip" ;;
        s390x) echo "Xray-linux-s390x.zip" ;;
        riscv64) echo "Xray-linux-riscv64.zip" ;;
        *) die "unsupported architecture: ${1:-$(uname -m)}" ;;
    esac
}

download_light_core() {
    local asset expected actual version_output
    asset=$(light_release_asset)
    echo "下载官方 Xray ${LIGHT_XRAY_VERSION} (${asset})..."
    curl -fL --retry 3 --connect-timeout 10 --max-time 180 \
        "https://github.com/XTLS/Xray-core/releases/download/v${LIGHT_XRAY_VERSION}/${asset}" -o "$WORK_DIR/xray.zip"
    curl -fL --retry 3 --connect-timeout 10 --max-time 60 \
        "https://github.com/XTLS/Xray-core/releases/download/v${LIGHT_XRAY_VERSION}/${asset}.dgst" -o "$WORK_DIR/xray.zip.dgst"
    expected=$(awk -F'= *' 'toupper($1) ~ /SHA2?-256/ {print tolower($2); exit}' "$WORK_DIR/xray.zip.dgst" | tr -d '[:space:]')
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "official Xray SHA-256 checksum could not be parsed"
    actual=$(sha256sum "$WORK_DIR/xray.zip" | awk '{print $1}')
    [[ "$actual" == "$expected" ]] || die "official Xray archive checksum mismatch"
    unzip -p "$WORK_DIR/xray.zip" xray > "$WORK_DIR/xray"
    chmod 755 "$WORK_DIR/xray"
    version_output=$("$WORK_DIR/xray" version)
    [[ "$version_output" == "Xray ${LIGHT_XRAY_VERSION} "* ]] || die "unexpected Xray version"
    XRAY_BIN="$WORK_DIR/xray"
}

write_light_config() {
    local destination="$1" listen="0.0.0.0"
    if [[ "$PUBLIC_ADDRESS_KIND" == ipv6 || -n "$PUBLIC_IPV6" ]]; then listen="::"; fi
    cat > "$destination" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "${listen}",
    "port": ${LIGHT_PORT},
    "protocol": "vless",
    "settings": {
      "clients": [{"id": "${INBOUND_CLIENT_ID}", "flow": "xtls-rprx-vision"}],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "show": false,
        "target": "${LIGHT_SNI}:443",
        "serverNames": ["${LIGHT_SNI}"],
        "privateKey": "${REALITY_PRIVATE_KEY}",
        "shortIds": ${REALITY_SHORT_IDS_JSON}
      }
    }
  }],
  "outbounds": [{"tag": "direct", "protocol": "freedom"}]
}
EOF
}

light_share_link() {
    printf 'vless://%s@%s:%s?type=tcp&encryption=none&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&flow=xtls-rprx-vision#light-xray\n' \
        "$INBOUND_CLIENT_ID" "$PUBLIC_URL_HOST" "$LIGHT_PUBLIC_PORT" "$REALITY_PUBLIC_KEY" "$LIGHT_SNI" "$REALITY_SHORT_ID_PRIMARY"
}

create_light_user() {
    id xray >/dev/null 2>&1 && return 0
    if command -v useradd >/dev/null 2>&1; then
        grep -q '^xray:' /etc/group || groupadd --system xray
        useradd --system --gid xray --no-create-home --home-dir /var/lib/xray --shell /usr/sbin/nologin xray
    elif command -v adduser >/dev/null 2>&1; then
        grep -q '^xray:' /etc/group || addgroup -S xray
        adduser -S -D -H -h /var/lib/xray -s /sbin/nologin -G xray xray
    else
        die "useradd/adduser is required to create the Xray service account"
    fi
}

write_light_service() {
    local service_user=xray service_group=xray unprivileged_start="${1:-1024}"
    if (($# == 0)) && [[ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]]; then
        IFS= read -r unprivileged_start < /proc/sys/net/ipv4/ip_unprivileged_port_start || true
    fi
    [[ "$unprivileged_start" =~ ^[0-9]{1,10}$ ]] || unprivileged_start=1024
    if ((LIGHT_PORT < 10#$unprivileged_start)); then service_user=root; service_group=root; fi
    if [[ "$INIT_KIND" == systemd ]]; then
        cat > "$LIGHT_SERVICE_PATH" <<EOF
[Unit]
Description=Light Xray REALITY
Wants=network-online.target
After=network-online.target

[Service]
User=${service_user}
Group=${service_group}
WorkingDirectory=/var/lib/xray
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Environment=GOMEMLIMIT=24MiB
Environment=GOGC=50
Environment=GOMAXPROCS=1
NoNewPrivileges=true
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    else
        cat > "$LIGHT_SERVICE_PATH" <<EOF
#!/sbin/openrc-run
name="Xray"
description="Light Xray REALITY"
supervisor="supervise-daemon"
command="/usr/local/bin/xray"
command_args="run -config /etc/xray/config.json"
command_user="${service_user}:${service_group}"
directory="/var/lib/xray"
pidfile="/run/xray.pid"
respawn_delay=5
respawn_max=5
respawn_period=60
export GOMEMLIMIT=24MiB
export GOGC=50
export GOMAXPROCS=1
depend() {
    need net
    after firewall
}
EOF
        chmod 755 "$LIGHT_SERVICE_PATH"
    fi
}

install_light() {
    local attempt existing ready=0
    for existing in /etc/xray/config.json /usr/local/bin/xray /etc/systemd/system/xray.service /etc/init.d/xray; do
        [[ ! -e "$existing" ]] || die "existing standalone Xray found at ${existing}; back it up before reinstalling"
    done
    select_init_system
    choose_light_options
    ensure_light_dependencies
    download_light_core
    generate_inbound_material "$LIGHT_SNI" "${LIGHT_SNI}:443"
    write_light_config "$WORK_DIR/config.json"
    GOMEMLIMIT=24MiB GOGC=50 GOMAXPROCS=1 "$XRAY_BIN" run -test -config "$WORK_DIR/config.json"
    create_light_user
    install -d -m 750 -o root -g xray /etc/xray
    install -d -m 750 -o xray -g xray /var/lib/xray
    LIGHT_INSTALL_PENDING=1
    install -m 755 "$XRAY_BIN" /usr/local/bin/xray
    install -m 640 -o root -g xray "$WORK_DIR/config.json" /etc/xray/config.json
    write_light_service
    if [[ "$INIT_KIND" == systemd ]]; then
        systemctl daemon-reload
        systemctl enable --now xray
    else
        rc-update add xray default
        rc-service xray start
    fi
    for attempt in {1..20}; do
        if { [[ "$INIT_KIND" == systemd ]] && systemctl is-active --quiet xray; } ||
            { [[ "$INIT_KIND" == openrc ]] && rc-service xray status >/dev/null 2>&1; }; then
            ready=1; break
        fi
        sleep 1
    done
    ((ready)) || die "Xray service did not remain running"
    light_share_link > /etc/xray/vless-link.txt
    chmod 600 /etc/xray/vless-link.txt
    LIGHT_INSTALL_PENDING=0
    echo
    echo "轻量 Xray ${LIGHT_XRAY_VERSION} 安装完成；TCP ${LIGHT_PORT}，SNI ${LIGHT_SNI}。"
    echo "VLESS 分享链接："
    light_share_link
    echo "链接已保存到 /etc/xray/vless-link.txt。"
    [[ "$PUBLIC_ADDRESS_KIND" != nat-v4 ]] || echo "请确认公网 TCP ${LIGHT_PUBLIC_PORT} 已映射到本机 TCP ${LIGHT_PORT}。"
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
    local attempt host panel_url

    for attempt in {1..60}; do
        for host in 127.0.0.1 '[::1]'; do
            panel_url="https://${host}:${PANEL_PORT}"
            if curl -kfsS --connect-timeout 2 --max-time 5 "${panel_url}/" >/dev/null 2>&1; then
                PANEL_API_BASE="$panel_url"
                return
            fi
        done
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
    local base_url="${PANEL_API_BASE:-https://127.0.0.1:${PANEL_PORT}}"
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
    if ((LIGHT_INSTALL_PENDING)); then
        if [[ "$INIT_KIND" == systemd ]]; then
            systemctl disable --now xray >/dev/null 2>&1 || true
        elif [[ "$INIT_KIND" == openrc ]]; then
            rc-service xray stop >/dev/null 2>&1 || true
            rc-update del xray default >/dev/null 2>&1 || true
        fi
        rm -f /usr/local/bin/xray /etc/xray/config.json
        [[ -z "$LIGHT_SERVICE_PATH" ]] || rm -f "$LIGHT_SERVICE_PATH"
        [[ "$INIT_KIND" != systemd ]] || systemctl daemon-reload >/dev/null 2>&1 || true
        echo "轻量 Xray 安装失败，已移除本次创建的配置、程序和服务。" >&2
    fi
    case "$WORK_DIR" in /tmp/3xui-install.*) rm -rf -- "$WORK_DIR" ;; esac
}

install_panel() {
    local installer_url actual_sha256 settings cert_settings
    prompt_credentials
    choose_panel_port
    choose_service_public_port "$PANEL_PORT" PANEL_PUBLIC_PORT
    installer_file="$WORK_DIR/3x-ui-installer.sh"
    installer_url="https://raw.githubusercontent.com/MHSanaei/3x-ui/${INSTALLER_COMMIT}/install.sh"
    echo "Downloading the pinned official installer..."
    curl -fL --retry 5 --connect-timeout 15 --max-time 120 "$installer_url" -o "$installer_file"
    actual_sha256=$(sha256sum "$installer_file" | awk '{print $1}')
    [[ "$actual_sha256" == "$INSTALLER_SHA256" ]] || die "official installer checksum mismatch"
    echo "Installing 3x-ui ${XUI_VERSION} with SQLite..."
    XUI_NONINTERACTIVE=1 XUI_DB_TYPE=sqlite XUI_USERNAME="$PANEL_USERNAME" XUI_PASSWORD="$PANEL_PASSWORD" \
        XUI_PANEL_PORT="$PANEL_PORT" XUI_WEB_BASE_PATH="/" XUI_SSL_MODE=none XUI_ENABLE_FAIL2BAN=true \
        bash "$installer_file" "$XUI_VERSION"
    [[ -x /usr/local/x-ui/x-ui ]] || die "3x-ui binary was not installed"
    command -v openssl >/dev/null 2>&1 || die "openssl was not installed"
    stop_panel
    echo "Generating a 10-year self-signed certificate for ${PUBLIC_ADDRESS}..."
    install -d -m 700 "$CERT_DIR"
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout "$KEY_FILE" -out "$CERT_FILE" -days 3650 \
        -subj "/CN=${PUBLIC_ADDRESS}" -addext "subjectAltName=IP:${PUBLIC_ADDRESS}"
    chmod 600 "$KEY_FILE"
    chmod 644 "$CERT_FILE"
    /usr/local/x-ui/x-ui setting -username "$PANEL_USERNAME" -password "$PANEL_PASSWORD" -port "$PANEL_PORT" -webBasePath "/"
    /usr/local/x-ui/x-ui cert -webCert "$CERT_FILE" -webCertKey "$KEY_FILE"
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
    echo
    echo "3x-ui ${XUI_VERSION} installation complete."
    echo "URL:           https://${PUBLIC_URL_HOST}:${PANEL_PUBLIC_PORT}"
    echo "Username:      ${PANEL_USERNAME}"
    echo "Cert:          ${CERT_FILE}"
    echo "Key:           ${KEY_FILE}"
    echo "Inbound:       VLESS Reality on port ${DEFAULT_INBOUND_PORT} (${INBOUND_CLIENT_EMAIL})"
    echo "SNI / Target:  ${REALITY_SNI} / ${REALITY_TARGET}"
    [[ "$PUBLIC_ADDRESS_KIND" != nat-v4 ]] || echo "NAT 映射：公网 TCP ${PANEL_PUBLIC_PORT} → 本机 TCP ${PANEL_PORT}；入站 ${DEFAULT_INBOUND_PORT} 也需相应映射。"
    echo "Note: browsers will warn until this self-signed certificate is trusted on the client."
}

main() {
    [[ ${EUID} -eq 0 ]] || die "run this script as root"
    command -v curl >/dev/null 2>&1 || die "curl is required"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
    WORK_DIR=$(mktemp -d /tmp/3xui-install.XXXXXX)
    trap cleanup EXIT
    detect_effective_memory
    if ((MEMORY_BYTES > 0)); then
        echo "可用内存上限：$(awk -v n="$MEMORY_BYTES" 'BEGIN {printf "%.1f", n/1048576}') MiB（${MEMORY_SOURCE}）。"
    else
        echo "无法读取容器实际内存上限，请选择安装方式。"
    fi
    choose_install_mode
    detect_network_addresses
    choose_public_address
    if [[ "$INSTALL_MODE" == light ]]; then
        install_light
    else
        install_panel
    fi
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
