#!/bin/bash

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"

# 配置、元数据、私钥和临时文件默认仅 root 可读写。
umask 077

# 基础路径定义
export SCRIPT_VERSION="46"
# 默认 SNI 候选池：新建节点回车默认时随机取一个，避免所有节点共用同一 SNI。
DEFAULT_SNI_POOL=("www.analog.com" "dl-cdn.alpinelinux.org" "deb.debian.org" "crates.io" "pypi.org" "rubygems.org" "addons.mozilla.org" "formulae.brew.sh" "static.rust-lang.org" "cpan.org")
_pick_random_default_sni() { local _r; _r=$(od -An -tu2 -N2 /dev/urandom 2>/dev/null | tr -d ' '); [[ "$_r" =~ ^[0-9]+$ ]] || _r=$RANDOM; printf '%s\n' "${DEFAULT_SNI_POOL[$((_r % ${#DEFAULT_SNI_POOL[@]}))]}"; }
# DEFAULT_SNI 只做老节点查看/重建链接的固定兼容兜底，新建节点一律显式调 _pick_random_default_sni。
export DEFAULT_SNI="www.amd.com"
export CDN_ECH="cloudflare-ech.com%2Bhttps%3A%2F%2Fdoh.pub%2Fdns-query"

export WS_EARLY_DATA_SIZE="2560"
export WS_EARLY_DATA_HEADER="Sec-WebSocket-Protocol"
SELF_SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "$SELF_SCRIPT_PATH")"
GITHUB_RAW_BASE="https://raw.githubusercontent.com/2777nn/singbox-lite/lean"
SCRIPT_UPDATE_URL="${GITHUB_RAW_BASE}/singbox.sh"

# --- 核心工具函数 ---

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'
ORANGE='\033[0;33m'

# 打印消息函数
_info() { echo -e "${CYAN}[信息] $1${NC}" >&2; }
_success() { echo -e "${GREEN}[成功] $1${NC}" >&2; }
_warn() { echo -e "${YELLOW}[注意] $1${NC}" >&2; }
_warning() { _warn "$1"; } # 别名兼容
_error() { echo -e "${RED}[错误] $1${NC}" >&2; }

# 精简 Podman 容器跳过部分非必要安装，避免低内存环境解包时触发 OOM。
_is_podman_environment() {
    [ -f /run/.containerenv ] && return 0
    grep -qaE 'libpod|podman' /proc/1/cgroup /proc/1/environ 2>/dev/null
}

# BusyBox flock 不支持 -w, 用短间隔轮询实现有界等待, 两系统共用同一套锁语义。
_flock_wait() {
    local fd="$1" timeout="${2:-30}" attempts i
    [[ "$fd" =~ ^[0-9]+$ && "$timeout" =~ ^[0-9]+$ ]] || return 1
    attempts=$((timeout * 10))
    for ((i = 0; i <= attempts; i++)); do
        flock -n "$fd" 2>/dev/null && return 0
        ((i < attempts)) && sleep 0.1
    done
    return 1
}

# 外层事务持锁时导出 SINGBOXLITE_LOCK_HELD=1, 防原子写函数重复加锁父子死锁。
_with_state_lock() {
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" = "1" ]; then
        "$@"
        return $?
    fi
    if ! command -v flock &>/dev/null; then
        _error "缺少 flock，拒绝在无共享锁保护下修改配置；请先安装 util-linux。"
        return 1
    fi

    (
        mkdir -p "$SINGBOX_DIR" 2>/dev/null || exit 1
        exec 9>"${SINGBOX_DIR}/.singboxlite.lock" || exit 1
        if ! _flock_wait 9 30; then
            _error "等待 singbox-lite 状态锁超时，请稍后重试。"
            exit 1
        fi
        export SINGBOXLITE_LOCK_HELD=1
        "$@"
    )
}

_secure_state_permissions() {
    [ -d "$SINGBOX_DIR" ] && chmod 700 "$SINGBOX_DIR" 2>/dev/null || true
    local path
    for path in \
        "$CONFIG_FILE" "$CLASH_YAML_FILE" "$METADATA_FILE" "$ARGO_METADATA_FILE" \
        "$WARP_STATE_FILE" "$WARP_ACCOUNT_FILE" "$WARP_PROFILE_FILE" \
        "${SINGBOX_DIR}/relay.json" "${SINGBOX_DIR}/relay_links.json" \
        "${SINGBOX_DIR}/relay_pf.json" "$SINGBOX_CORE_LOCK_FILE" "/usr/local/etc/xray/config.json" \
        "/usr/local/etc/xray/metadata.json"; do
        [ -f "$path" ] && chmod 600 "$path" 2>/dev/null || true
    done
    for path in "$SINGBOX_DIR"/*.key /usr/local/etc/xray/*.key; do
        [ -f "$path" ] && chmod 600 "$path" 2>/dev/null || true
    done
}

# 检查 root 权限
_check_root() {
    if [[ $EUID -ne 0 ]]; then
        _error "此脚本必须以 root 权限运行。"
        exit 1
    fi
}

# 编解码器 (纯 Bash 稳健实现)
_url_encode() {
    printf '%s' "$1" | jq -sRr @uri
}

_ws_path_with_early_data() {
    local ws_path="${1:-/}"
    if [[ "$ws_path" == *"ed="* ]]; then
        printf '%s' "$ws_path"
        return
    fi
    if [[ "$ws_path" == *"?"* ]]; then
        printf '%s&ed=%s' "$ws_path" "$WS_EARLY_DATA_SIZE"
    else
        printf '%s?ed=%s' "$ws_path" "$WS_EARLY_DATA_SIZE"
    fi
}

_cert_sha256_hex() {
    local cert_path="$1"
    [ -f "$cert_path" ] || return 1
    openssl x509 -in "$cert_path" -noout -fingerprint -sha256 2>/dev/null | \
        awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }'
}

_tls_insecure_params() {
    local skip_verify="$1"
    local cert_path="$2"
    local insecure_param=""
    if [[ "$skip_verify" == "true" ]]; then
        local cert_pcs=$(_cert_sha256_hex "$cert_path")
        # 新核心同时带 insecure=1 与 pcs 会拒绝配置, 能算叶证书指纹时只用 pcs, 否则保留 insecure=1 兜底。
        if [ -n "$cert_pcs" ]; then
            insecure_param="&pcs=${cert_pcs}"
        else
            insecure_param="&insecure=1"
        fi
    fi
    printf '%s' "$insecure_param"
}


_ss_base64_encode() {
    # Shadowsocks SIP002 规范要求 Base64 编码不带填充 (No Padding)
    printf '%s' "$1" | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '='
}

# 公网 IP 获取 (带全局缓存)
_get_public_ip() {
    [ -n "$server_ip" ] && [ "$server_ip" != "null" ] && { echo "$server_ip"; return; }
    local ip=$(timeout 5 curl -fsS4 --max-time 2 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS4 --max-time 2 https://ipinfo.io/ip 2>/dev/null)
    [ -z "$ip" ] && ip=$(timeout 5 curl -fsS6 --max-time 2 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS6 --max-time 2 https://ipinfo.io/ip 2>/dev/null)
    server_ip="$ip"
    echo "$ip"
}
_get_ip() { _get_public_ip; } # 别名兼容

# 系统环境检测
_detect_init_system() {
    if [ -f /sbin/openrc-run ] || command -v rc-service &>/dev/null; then
        export INIT_SYSTEM="openrc"
        export SERVICE_FILE="/etc/init.d/sing-box"
    elif command -v systemctl &>/dev/null && [ -d /run/systemd/system ]; then
        export INIT_SYSTEM="systemd"
        export SERVICE_FILE="/etc/systemd/system/sing-box.service"
    else
        export INIT_SYSTEM="direct"
        export SERVICE_FILE=""
    fi
}

# 端口占用检查
_check_port_occupied() {
    local port=$1
    local proto=${2:-tcp}
    local ss_opt="-lnpt" net_opt="-lnpt"
    [ "$proto" != "tcp" ] && ss_opt="-lnpu" && net_opt="-lnpu"
    if command -v ss &>/dev/null; then
        ss $ss_opt 2>/dev/null | awk -v p="$port" 'NR>1 {n=split($4,a,":"); if ((a[n]+0)==(p+0)) found=1} END {exit !found}' && return 0
    elif command -v netstat &>/dev/null; then
        netstat $net_opt 2>/dev/null | awk -v p="$port" 'NR>2 {n=split($4,a,":"); if ((a[n]+0)==(p+0)) found=1} END {exit !found}' && return 0
    fi
    return 1
}

_is_pid_running_cmd() {
    local pid="$1"
    local pattern="$2"
    [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if [ -r "/proc/${pid}/cmdline" ]; then
        tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -Fq "$pattern"
    else
        ps -p "$pid" -o args= 2>/dev/null | grep -Fq "$pattern"
    fi
}

_is_pid_file_running_cmd() {
    local pid_file="$1"
    local pattern="$2"
    local pid
    [ -s "$pid_file" ] || return 1
    pid=$(cat "$pid_file" 2>/dev/null)
    _is_pid_running_cmd "$pid" "$pattern"
}

_prepare_singbox_runtime_pid() {
    mkdir -p "$RUNTIME_DIR" || return 1
    chmod 700 "$RUNTIME_DIR" 2>/dev/null || return 1
    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
        return 0
    fi
    rm -f -- "$PID_FILE"
}

# 按 inbound 类型判实际监听传输层, 改端口时排除自身及 HY2 hop 子节点。
_check_port_in_singbox_file() {
    local file="$1" port="$2" proto="${3:-tcp}" exclude_tag="${4:-}"
    [ -s "$file" ] || return 1
    jq -e --arg port "$port" --arg proto "$proto" --arg exclude "$exclude_tag" '
        def transports:
            if (.type == "hysteria2" or .type == "tuic") then ["udp"]
            elif (.type == "shadowsocks" or .type == "mixed") then ["tcp", "udp"]
            elif .type == "direct" then
                ((.network // "tcp") | if . == "tcp+udp" then ["tcp", "udp"] else [.] end)
            else ["tcp"] end;
        .inbounds[]?
        | select((.listen_port | tonumber?) == ($port | tonumber))
        | select($exclude == "" or (.tag != $exclude and ((.tag // "") | startswith($exclude + "-hop-") | not)))
        | select(transports | index($proto) != null)
    ' "$file" >/dev/null 2>&1
}


_check_port_in_pf_metadata() {
    local port="$1" proto="${2:-tcp}"
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ -s "$pf_meta" ] || return 1
    jq -e --arg port "$port" --arg proto "$proto" '
        to_entries[]?
        | select(.key == $port)
        | (.value.network // "tcp") as $network
        | select($network == $proto or $network == "tcp+udp")
    ' "$pf_meta" >/dev/null 2>&1
}

# HY2 跳跃批量判重：一次性把已占用 UDP 端口读进关联数组（配置侧与系统监听分开装，
# 旧跳跃范围内的端口只跳过系统检查，与 _check_port_conflict 的 skip_system 语义一致）。
# $1=配置侧关联数组名（nameref），$2=系统监听关联数组名（nameref），$3=排除的节点 tag。
_hy2_load_used_udp_ports() {
    local -n _used="$1" _sys="$2"
    local exclude_tag="${3:-}"
    local p
    local _udp_ports_jq='
        def transports:
            if (.type == "hysteria2" or .type == "tuic") then ["udp"]
            elif (.type == "shadowsocks" or .type == "mixed") then ["tcp", "udp"]
            elif .type == "direct" then
                ((.network // "tcp") | if . == "tcp+udp" then ["tcp", "udp"] else [.] end)
            else ["tcp"] end;
        .inbounds[]?
        | select($exclude == "" or (.tag != $exclude and ((.tag // "") | startswith($exclude + "-hop-") | not)))
        | select(transports | index("udp") != null)
        | .listen_port'
    if [ -s "$CONFIG_FILE" ]; then
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _used["$p"]=1
        done < <(jq -r --arg exclude "$exclude_tag" "$_udp_ports_jq" "$CONFIG_FILE" 2>/dev/null)
    fi
    if [ -s "${SINGBOX_DIR}/relay.json" ]; then
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _used["$p"]=1
        done < <(jq -r --arg exclude "" "$_udp_ports_jq" "${SINGBOX_DIR}/relay.json" 2>/dev/null)
    fi
    local _pf_meta="${SINGBOX_DIR}/relay_pf.json"
    if [ -s "$_pf_meta" ]; then
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _used["$p"]=1
        done < <(jq -r 'to_entries[]? | select((.value.network // "tcp") == "udp" or (.value.network // "tcp") == "tcp+udp") | .key' "$_pf_meta" 2>/dev/null)
    fi
    local _mf
    for _mf in "$METADATA_FILE" "${SINGBOX_DIR}/relay_links.json"; do
        [ -s "$_mf" ] || continue
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _used["$p"]=1
        done < <(jq -r --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.portHopping // .value.port_hopping)
            | ((.value.portHopping // .value.port_hopping) | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | select(($range.end | tonumber) - ($range.start | tonumber) <= 10000)
            | range(($range.start | tonumber); ($range.end | tonumber) + 1)
        ' "$_mf" 2>/dev/null)
    done
    if command -v ss &>/dev/null; then
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _sys["$p"]=1
        done < <(ss -lnpu 2>/dev/null | awk 'NR>1 {n=split($4,a,":"); if (a[n] ~ /^[0-9]+$/) print a[n]}')
    elif command -v netstat &>/dev/null; then
        while IFS= read -r p; do
            [[ "$p" =~ ^[0-9]+$ ]] && _sys["$p"]=1
        done < <(netstat -lnpu 2>/dev/null | awk 'NR>2 {n=split($4,a,":"); if (a[n] ~ /^[0-9]+$/) print a[n]}')
    fi
}

# 端口碰撞统一查系统监听、主/中转配置、Xray、端口转发与 HY2 跳跃范围, TCP/UDP 分开判。
_check_port_conflict() {
    local port="$1" requested_proto="${2:-tcp}" silent="${3:-false}" exclude_tag="${4:-}" skip_system="${5:-false}"
    if [[ ! "$port" =~ ^[1-9][0-9]*$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        [ "$silent" != "true" ] && _error "端口 ${port} 无效，应为 1-65535。"
        return 0
    fi

    local protocols=""
    case "$requested_proto" in
        tcp) protocols="tcp" ;;
        udp) protocols="udp" ;;
        tcp+udp|udp+tcp|both) protocols="tcp udp" ;;
        *) protocols="$requested_proto" ;;
    esac

    local proto source
    for proto in $protocols; do
        source=""
        if _check_port_in_singbox_file "$CONFIG_FILE" "$port" "$proto" "$exclude_tag"; then
            source="主 sing-box 配置"
        elif _check_port_in_singbox_file "${SINGBOX_DIR}/relay.json" "$port" "$proto" ""; then
            source="中转 relay.json"
        elif _check_port_in_pf_metadata "$port" "$proto"; then
            source="端口转发规则"
        elif [ "$skip_system" != "true" ] && _check_port_occupied "$port" "$proto"; then
            source="系统监听"
        fi
        if [ -n "$source" ]; then
            [ "$silent" != "true" ] && _error "${proto^^} 端口 ${port} 已被${source}占用。"
            return 0
        fi

        if [ "$proto" = "udp" ]; then
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$port" "$port" "$exclude_tag")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                [ "$silent" != "true" ] && _error "UDP 端口 ${port} 落在已有 HY2 端口跳跃范围 ${c_range} 内（${c_name}, ${c_tag}, ${c_mode}）。"
                return 0
            fi
        fi
    done
    return 1
}

_find_pf_udp_conflict_in_range() {
    local start="$1" end="$2"
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ -f "$pf_meta" ] || return 1
    jq -r --arg start "$start" --arg end "$end" '
        to_entries[]
        | (.key | tonumber?) as $port
        | select($port != null and $port >= ($start | tonumber) and $port <= ($end | tonumber))
        | select(.value.network == "udp" or .value.network == "tcp+udp")
        | [
            .key,
            (.value.name // "端口转发"),
            (.value.network_display // .value.network // "UDP"),
            ((.value.target_addr // "") + ":" + ((.value.target_port // "") | tostring))
          ]
        | @tsv
    ' "$pf_meta" 2>/dev/null | head -n 1
}

_find_udp_hop_conflict_in_range() {
    local start="$1" end="$2" exclude_tag="${3:-}"
    local conflict=""
    if [ -f "$METADATA_FILE" ]; then
        conflict=$(jq -r --arg start "$start" --arg end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.portHopping)
            | (.value.portHopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select(($start | tonumber) <= $other_end and ($end | tonumber) >= $other_start)
            | [
                .key,
                (.value.name // .key),
                .value.portHopping,
                ("主HY2/" + (.value.portHoppingMode // "unknown"))
              ]
            | @tsv
        ' "$METADATA_FILE" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    local relay_links="${SINGBOX_DIR}/relay_links.json"
    if [ -f "$relay_links" ]; then
        conflict=$(jq -r --arg start "$start" --arg end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.port_hopping)
            | (.value.port_hopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select(($start | tonumber) <= $other_end and ($end | tonumber) >= $other_start)
            | [
                .key,
                (.value.node_name // .key),
                .value.port_hopping,
                "中转HY2/nftables"
              ]
            | @tsv
        ' "$relay_links" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    return 1
}

# nftables 规则管理 (独立表，避免污染系统其他防火墙规则)
export NFT_TABLE="singboxlite"
export NFT_PERSIST_FILE="/etc/nftables.d/singboxlite.nft"

_nft_ensure_base() {
    command -v nft &>/dev/null || return 1
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1 || nft add table inet "$NFT_TABLE" >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" prerouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" prerouting '{ type nat hook prerouting priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" output >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" output '{ type nat hook output priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" postrouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" postrouting '{ type nat hook postrouting priority 100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" forward >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" forward '{ type filter hook forward priority 0; policy accept; }' >/dev/null 2>&1 || return 1
}

_nft_delete_rules_by_comment() {
    local comment="$1"
    local table_dump tables entries chain handle delete_failed=0
    command -v nft &>/dev/null || return 0
    if ! table_dump=$(nft -a list table inet "$NFT_TABLE" 2>/dev/null); then
        tables=$(nft list tables 2>/dev/null) || return 1
        if ! printf '%s\n' "$tables" | grep -Eq "^[[:space:]]*table[[:space:]]+inet[[:space:]]+${NFT_TABLE}[[:space:]]*$"; then
            return 0
        fi
        return 1
    fi
    entries=$(printf '%s\n' "$table_dump" | awk -v c="comment \"$comment\"" '
        /^[[:space:]]*chain / { chain=$2 }
        index($0, c) && /# handle / { print chain, $NF }
    ') || return 1
    [ -z "$entries" ] && return 0
    while read -r chain handle; do
        [ -n "$chain" ] && [ -n "$handle" ] || continue
        nft delete rule inet "$NFT_TABLE" "$chain" handle "$handle" >/dev/null 2>&1 || delete_failed=1
    done <<< "$entries"
    [ "$delete_failed" -eq 0 ]
}

_nft_port_expr() {
    local start="$1" end="$2"
    if [ "$start" = "$end" ]; then
        echo "$start"
    else
        echo "${start}-${end}"
    fi
}

_nft_apply_redirect_rule() {
    local action="$1" start_port="$2" end_port="$3" target_port="$4" comment="$5"
    if [ "${MAIN_CREATE_TX_ACTIVE:-0}" = "1" ] && [ "${MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE:-0}" != "1" ]; then
        return 1
    fi
    if [ "$action" = "delete" ]; then
        command -v nft >/dev/null 2>&1 || return 1
        _nft_delete_rules_by_comment "$comment"
        return $?
    fi
    _nft_ensure_base || return 1
    _nft_delete_rules_by_comment "$comment" || return 1
    nft add rule inet "$NFT_TABLE" prerouting udp dport "$(_nft_port_expr "$start_port" "$end_port")" redirect to ":${target_port}" comment "$comment" >/dev/null 2>&1
}

_nft_can_redirect() {
    local test_port="${1:-65530}" target_port="${2:-65531}" comment="singboxlite-test-redirect-$$"
    _nft_apply_redirect_rule add "$test_port" "$test_port" "$target_port" "$comment" || return 1
    _nft_apply_redirect_rule delete "$test_port" "$test_port" "$target_port" "$comment" || return 1
    return 0
}

_save_nftables_rules() {
    command -v nft &>/dev/null || return 0
    mkdir -p /etc/nftables.d || return 1
    local persist_tmp
    persist_tmp=$(mktemp "${NFT_PERSIST_FILE}.tmp.XXXXXX") || return 1
    if ! nft list table inet "$NFT_TABLE" > "$persist_tmp" 2>/dev/null; then
        rm -f -- "$persist_tmp"
        return 1
    fi
    chmod 600 "$persist_tmp" 2>/dev/null || true
    mv -f "$persist_tmp" "$NFT_PERSIST_FILE" || { rm -f -- "$persist_tmp"; return 1; }

    if [ ! -f /etc/nftables.conf ]; then
        {
            echo '#!/usr/sbin/nft -f'
            echo 'include "/etc/nftables.d/*.nft"'
        } > /etc/nftables.conf || return 1
        chmod 644 /etc/nftables.conf 2>/dev/null || true
    elif ! grep -q 'singboxlite\.nft\|/etc/nftables\.d/\*\.nft' /etc/nftables.conf 2>/dev/null; then
        echo 'include "/etc/nftables.d/singboxlite.nft"' >> /etc/nftables.conf || return 1
    fi
    if command -v systemctl &>/dev/null; then
        systemctl enable nftables >/dev/null 2>&1 || true
    fi
    if command -v rc-update &>/dev/null; then
        rc-update add nftables default >/dev/null 2>&1 || true
    fi
    return 0
}

_remove_nftables_rules() {
    if command -v nft &>/dev/null; then
        nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
    fi
    rm -f "$NFT_PERSIST_FILE"
    if [ -f /etc/nftables.conf ]; then
        sed -i '\|/etc/nftables.d/singboxlite.nft|d' /etc/nftables.conf 2>/dev/null || true
    fi
}

# 公网 IP 初始化
_init_server_ip() {
    _info "正在获取服务器公网 IP..."
    server_ip=$(_get_public_ip)
    if [ -z "$server_ip" ] || [ "$server_ip" == "null" ]; then
        _warn "自动获取 IP 失败，将回退到 127.0.0.1"
        server_ip="127.0.0.1"
    else
        _success "当前服务器公网 IP: ${server_ip}"
    fi
}

# 统一服务管理
_manage_service() {
    local action="$1"

    # NTP 查询失败不等于核心退出, 先有界探测再迁移默认配置, 容器可用进程内时间补偿。
    # direct 的 restart 是 stop + 递归 start，递归那次跳过预检，否则 check 跑两遍。
    if [[ "$action" == "restart" || "$action" == "start" ]] && [ "${2:-}" != "--no-preflight" ]; then
        _time_prepare_ntp_config || return 1
        _ensure_relay_config || return 1
        # 低内存档先 sync 刷脏页再起 Go check, 否则 check 撞上脏页高峰被杀会误报配置无效。
        if [ "$(_get_mem_limit)" -le 40 ]; then sync; fi
        local preflight_result
        if ! preflight_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
            _error "拒绝启动：config.json + relay.json 组合配置无效。"
            echo "$preflight_result"
            return 1
        fi
        _secure_state_permissions
    fi

    [ -z "$INIT_SYSTEM" ] && _detect_init_system
    [ "$action" == "status" ] || _info "正在使用 ${INIT_SYSTEM} 执行: $action..."
    case "$INIT_SYSTEM" in
        systemd)
            if [ "$action" == "status" ]; then systemctl status sing-box --no-pager -l; return; fi
            # 容器里连续启停会耗尽 systemd 启动频率计数, 显式操作前先清零。
            if [ "$action" == "start" ] || [ "$action" == "restart" ]; then
                systemctl reset-failed sing-box >/dev/null 2>&1 || true
            fi
            systemctl "$action" sing-box 8>&- 9>&- 219>&- ;;
        openrc)
            if [ "$action" == "status" ]; then rc-service sing-box status; return; fi
            rc-service sing-box "$action" 8>&- 9>&- 219>&- ;;
        direct)
            if ! _prepare_singbox_runtime_pid; then
                _error "无法准备受保护的运行目录: ${RUNTIME_DIR}"
                return 1
            fi
            case "$action" in
                start)
                    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _success "sing-box 已在 direct 模式运行。"
                        return 0
                    fi
                    rm -f "$PID_FILE"
                    [ -s "${SINGBOX_DIR}/relay.json" ] || echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "${SINGBOX_DIR}/relay.json"
                    local _gogc; _gogc=$(_get_gogc)
                    nohup env GOMEMLIMIT="$(_get_mem_limit)MiB" ${_gogc:+GOGC=$_gogc} \
                        "$SINGBOX_BIN" run -c "$CONFIG_FILE" -c "${SINGBOX_DIR}/relay.json" \
                        >> "$LOG_FILE" 2>&1 8>&- 9>&- 219>&- &
                    echo $! > "$PID_FILE"
                    chmod 600 "$PID_FILE" 2>/dev/null || true
                    sleep 1
                    if ! _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _error "sing-box 启动后立即退出，请检查日志。"
                        rm -f "$PID_FILE"
                        return 1
                    fi
                    _success "sing-box 已以 direct 后台模式启动。"
                    ;;
                stop)
                    if [ -s "$PID_FILE" ]; then
                        local pid
                        pid=$(cat "$PID_FILE" 2>/dev/null)
                        if _is_pid_running_cmd "$pid" "$SINGBOX_BIN"; then
                            kill "$pid" 2>/dev/null
                            local _wait=0
                            while _is_pid_running_cmd "$pid" "$SINGBOX_BIN" && [ "$_wait" -lt 25 ]; do
                                sleep 0.2
                                _wait=$((_wait + 1))
                            done
                            if _is_pid_running_cmd "$pid" "$SINGBOX_BIN"; then
                                kill -9 "$pid" 2>/dev/null
                                sleep 0.2
                            fi
                        fi
                    fi
                    rm -f "$PID_FILE"
                    _success "sing-box direct 后台进程已停止。"
                    ;;
                restart)
                    _manage_service stop
                    _manage_service start --no-preflight
                    ;;
                status)
                    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _success "sing-box direct 后台模式运行中 (PID: $(cat "$PID_FILE"))"
                    else
                        rm -f "$PID_FILE"
                        _warn "sing-box direct 后台模式未运行。"
                        return 1
                    fi
                    ;;
                *) _error "direct 模式不支持的服务操作: $action"; return 1 ;;
            esac
            ;;
        *) _error "不支持的服务管理系统" ;;
    esac
}

# 智能包管理
_pkg_install() {
    local pkgs="$*"
    [ -z "$pkgs" ] && return 0
    if command -v apk &>/dev/null; then
        # 堆上限 <=40MiB 的档才逐包安装压低解包峰值, 大内存机器保持整批安装。
        if [ "$(_get_mem_limit)" -le 40 ]; then
            local pkg
            for pkg in $pkgs; do
                apk info -e "$pkg" >/dev/null 2>&1 && continue
                apk add --no-cache "$pkg" >/dev/null 2>&1 || return 1
            done
        else
            apk add --no-cache $pkgs >/dev/null 2>&1 || return 1
        fi
    elif command -v apt-get &>/dev/null; then
        # 全新 LXC/容器上 apt 缓存可能为空，必须先 update
        if [ ! -d "/var/lib/apt/lists" ] || [ "$(ls -A /var/lib/apt/lists/ 2>/dev/null | wc -l)" -le 1 ]; then
            apt-get update -qq >/dev/null 2>&1
        fi
        # 128M Podman 里批量装依赖会被 OOM kill, 容器内逐包安装压低峰值内存。
        if _is_podman_environment; then
            local pkg
            for pkg in $pkgs; do
                if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
                    continue
                fi
                if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                    -o Dpkg::Use-Pty=0 -o Acquire::Languages=none "$pkg" >/dev/null 2>&1; then
                    apt-get update -qq -o Acquire::Languages=none >/dev/null 2>&1 || return 1
                    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                        -o Dpkg::Use-Pty=0 -o Acquire::Languages=none "$pkg" >/dev/null 2>&1 || return 1
                fi
            done
        else
            DEBIAN_FRONTEND=noninteractive apt-get install -y $pkgs >/dev/null 2>&1 || {
                # 兜底：如果安装失败，强制刷新索引后重试
                apt-get update -qq >/dev/null 2>&1
                DEBIAN_FRONTEND=noninteractive apt-get install -y $pkgs >/dev/null 2>&1
            }
        fi
    elif command -v yum &>/dev/null; then yum install -y $pkgs >/dev/null 2>&1
    elif command -v dnf &>/dev/null; then dnf install -y $pkgs >/dev/null 2>&1
    else
        return 1
    fi
}

# 原子修改 JSON/YAML 文件
_atomic_modify_json() {
    local file="$1" filter="$2"
    shift 2
    [ ! -f "$file" ] && return 1
    _with_state_lock _atomic_modify_json_locked "$file" "$filter" "$@"
}
_atomic_modify_json_locked() {
    local file="$1" filter="$2"
    shift 2
    local tmp
    tmp=$(mktemp "${file}.tmp.XXXXXX") || return 1
    if jq "$@" "$filter" "$file" > "$tmp" && jq empty "$tmp" >/dev/null 2>&1; then
        chmod 600 "$tmp" 2>/dev/null || true
        if ! mv -f "$tmp" "$file"; then
            _error "替换 JSON 失败: $file"
            rm -f "$tmp"
            return 1
        fi
    else
        _error "修改 JSON 失败: $file"
        rm -f "$tmp"
        return 1
    fi
}
_atomic_modify_yaml() {
    local file="$1" filter="$2"
    [ ! -f "$file" ] && return 1
    _with_state_lock _atomic_modify_yaml_locked "$file" "$filter"
}
_atomic_modify_yaml_locked() {
    local file="$1" filter="$2"
    local tmp
    tmp=$(mktemp "${file}.tmp.XXXXXX") || return 1
    cp "$file" "$tmp" || { rm -f "$tmp"; return 1; }
    if ${YQ_BINARY} eval "$filter" -i "$tmp" 2>/dev/null; then
        chmod 600 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
    else
        _error "修改 YAML 失败: $file"
        rm -f "$tmp"
        return 1
    fi
}

_ensure_relay_config_locked() {
    if [ ! -s "$RELAY_CONFIG_FILE" ]; then
        local tmp
        tmp=$(mktemp "${RELAY_CONFIG_FILE}.tmp.XXXXXX") || return 1
        printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$tmp"
        chmod 600 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$RELAY_CONFIG_FILE" || { rm -f "$tmp"; return 1; }
    fi
    jq empty "$RELAY_CONFIG_FILE" >/dev/null 2>&1
}

_ensure_relay_config() {
    mkdir -p "$SINGBOX_DIR" || return 1
    _with_state_lock _ensure_relay_config_locked
}

# 服务始终同时加载 config.json 和 relay.json；所有校验必须复现真实启动参数。
_check_combined_config_files() {
    local binary="${1:-$SINGBOX_BIN}" main_config="${2:-$CONFIG_FILE}" relay_config="${3:-$RELAY_CONFIG_FILE}"
    [ -x "$binary" ] || { _error "sing-box 核心不可执行: $binary"; return 1; }
    [ -s "$main_config" ] || { _error "主配置不存在或为空: $main_config"; return 1; }
    [ -s "$relay_config" ] || { _error "中转配置不存在或为空: $relay_config"; return 1; }
    local _check_gogc; _check_gogc=$(_get_gogc)
    env GOMEMLIMIT="$(_get_mem_limit)MiB" ${_check_gogc:+GOGC=$_check_gogc} "$binary" check -c "$main_config" -c "$relay_config"
}

# 1.14 已移除 legacy address 字段, 域名上游用本地 bootstrap 避免自解析循环。
_build_dns_config_json() {
    local address="$1" strategy="$2" type server port path resolver="" server_json
    case "$strategy" in
        prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only) ;;
        *) return 1 ;;
    esac

    if [ "$address" = "local" ]; then
        jq -cn --arg strategy "$strategy" '{servers:[{type:"local",tag:"dns-local",prefer_go:true}],final:"dns-local",strategy:$strategy}'
        return $?
    elif [[ "$address" =~ ^https://(\[[^]]+\]|[^/:]+)(:([0-9]+))?(/.*)?$ ]]; then
        type="https"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-443}"; path="${BASH_REMATCH[4]:-/dns-query}"
    elif [[ "$address" =~ ^tls://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="tls"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-853}"; path=""
    elif [[ "$address" =~ ^tcp://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="tcp"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-53}"; path=""
    elif [[ "$address" =~ ^udp://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="udp"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-53}"; path=""
    elif [[ "$address" != *"://"* && "$address" != *[[:space:]]* ]]; then
        type="udp"; server="$address"; port="53"; path=""
    else
        return 1
    fi

    server="${server#[}"; server="${server%]}"
    [ -n "$server" ] && [[ "$port" =~ ^[1-9][0-9]*$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || return 1
    [[ "$server" =~ ^[0-9.]+$ || "$server" == *:* ]] || resolver="dns-bootstrap"

    server_json=$(jq -cn \
        --arg type "$type" --arg server "$server" --argjson port "$((10#$port))" \
        --arg path "$path" --arg resolver "$resolver" '
        {type:$type,tag:"dns-local",server:$server,server_port:$port}
        + (if $type == "https" then {path:$path} else {} end)
        + (if $resolver != "" then {domain_resolver:$resolver} else {} end)
    ') || return 1

    if [ -n "$resolver" ]; then
        jq -cn --argjson server "$server_json" --arg strategy "$strategy" \
            '{servers:[{type:"local",tag:"dns-bootstrap",prefer_go:true},$server],final:"dns-local",strategy:$strategy}'
    else
        jq -cn --argjson server "$server_json" --arg strategy "$strategy" \
            '{servers:[$server],final:"dns-local",strategy:$strategy}'
    fi
}

# --- 资源与环境管理 ---

# 时间管理：不放宽 SS2022 的 30 秒防重放校验，不要求容器修改系统时间。
_time_is_container() {
    # Incus 虚拟机也可能提供 /dev/lxd；不能仅凭该接口判定为容器。
    [ -e /run/.containerenv ] || [ -e /.dockerenv ] || [ -s /run/systemd/container ] && return 0
    if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet 2>/dev/null; then
        return 0
    fi
    grep -qaE 'container=|lxc|libpod|podman|docker' /proc/1/environ /proc/1/cgroup 2>/dev/null
}

# 只发 SNTP 查询, 用 Bash UDP + dd/od 免为低内存容器装 Python, nonce 须原样回显。
_time_probe_ntp() {
    local server="$1" port="${2:-123}" nonce escaped="" raw started finished i octet
    local -a bytes
    TIME_PROBE_EPOCH="" TIME_PROBE_OFFSET="" TIME_PROBE_SOURCE=""
    [[ "$port" =~ ^[1-9][0-9]*$ ]] && ((port > 0 && port <= 65535)) || return 1
    for i in timeout bash openssl dd od date; do command -v "$i" >/dev/null 2>&1 || return 1; done
    nonce=$(openssl rand -hex 8) || return 1
    [[ "$nonce" =~ ^[0-9a-f]{16}$ ]] || return 1
    for ((i=0; i<16; i+=2)); do escaped+="\\x${nonce:i:2}"; done
    started=$(date +%s) || return 1
    raw=$(timeout -s KILL 3 bash -c '
        exec 3<>"/dev/udp/$1/$2" || exit 1
        # UDP 必须一次写出完整的 48 字节；分次 printf/dd 会产生多个报文。
        packet="\\043"
        for ((i=0; i<39; i++)); do packet+="\\000"; done
        printf "%b" "$packet$3" >&3 || exit 1
        # BusyBox timeout 不保证杀掉整棵进程树；直接约束阻塞读取者。
        timeout -s KILL 2 dd bs=512 count=1 <&3 2>/dev/null | od -An -v -tu1
    ' bash "$server" "$port" "$escaped" 2>/dev/null) || return 1
    finished=$(date +%s) || return 1
    raw=${raw//$'\n'/ }
    read -r -a bytes <<< "$raw"
    [ "${#bytes[@]}" -ge 48 ] || return 1
    for octet in "${bytes[@]}"; do [[ "$octet" =~ ^[0-9]+$ ]] && ((octet <= 255)) || return 1; done
    (( (bytes[0] & 7) == 4 && (bytes[0] >> 6) != 3 && bytes[1] > 0 && bytes[1] < 16 )) || return 1
    for ((i=0; i<8; i++)); do
        (( bytes[24+i] == 16#${nonce:i*2:2} )) || return 1
    done
    TIME_PROBE_EPOCH=$((bytes[40]*16777216 + bytes[41]*65536 + bytes[42]*256 + bytes[43] - 2208988800))
    ((TIME_PROBE_EPOCH >= 1577836800 && finished >= started && finished-started <= 5)) || return 1
    TIME_PROBE_OFFSET=$((TIME_PROBE_EPOCH - (started+finished)/2))
    TIME_PROBE_SOURCE="$server:$port"
}

_time_has_ss2022() {
    local config
    for config in "$CONFIG_FILE" "${RELAY_CONFIG_FILE:-${SINGBOX_DIR}/relay.json}"; do
        [ -s "$config" ] || continue
        jq -e '[.inbounds[]?, .outbounds[]?] | any(.type == "shadowsocks" and ((.method // "") | startswith("2022-")))' "$config" >/dev/null 2>&1 && return 0
    done
    return 1
}

_time_prepare_ntp_config() {
    _with_state_lock _time_prepare_ntp_config_locked "$@"
}

_time_prepare_ntp_config_locked() {
    [ -s "$CONFIG_FILE" ] || return 0
    local current managed="" wanted server state_file="${SINGBOX_DIR}/time-sync.json"
    local status="unreachable" previous_status="" tmp old_present
    current=$(jq -cS '.ntp // null' "$CONFIG_FILE") || return 1
    [ ! -s "$state_file" ] || managed=$(jq -cS '.managed_ntp // null' "$state_file" 2>/dev/null)
    [ ! -s "$state_file" ] || previous_status=$(jq -r '.last_probe_status // empty' "$state_file" 2>/dev/null)
    # 首次结果可为已选源或全部不可达。普通操作复用两种结果，修复菜单可强制重选。
    if [[ "${1:-}" != --force && "$current" != null && "$current" == "$managed" ]] \
        && [[ "$previous_status" == reachable || "$previous_status" == unreachable ]]; then
        return 0
    fi
    # 只迁移无配置、历史默认或与 sidecar 一致的脚本管理项, 用户自定义不被覆盖。
    if [ "$current" != null ] && [ "$current" != "$managed" ] && ! jq -e '
        .ntp == {enabled:true,server:"time.apple.com",server_port:123,interval:"30m"}
        or .ntp == {enabled:true,server:"time.apple.com",server_port:123,interval:"1m",write_to_system:false,connect_timeout:"3s"}
    ' "$CONFIG_FILE" >/dev/null; then
        if _time_has_ss2022; then
            _info "保留用户自定义 NTP 配置；SS2022 需确认校时成功，主菜单 [10] 可诊断。"
            if ! jq -e '.ntp.enabled == true' "$CONFIG_FILE" >/dev/null; then
                _warn "内置 NTP 已由用户关闭：SS2022 仍依赖系统时间，不能自动补偿宿主机偏差。"
            fi
        fi
        return 0
    fi

    old_present=$(jq -r 'has("ntp")' "$CONFIG_FILE") || return 1
    wanted='{"enabled":false}'
    for server in time.apple.com time.cloudflare.com time.google.com; do
        if _time_probe_ntp "$server" 123; then
            wanted=$(jq -cn --arg s "$server" '{enabled:true,server:$s,server_port:123,interval:"1m",write_to_system:false,connect_timeout:"3s"}') || return 1
            status="reachable"
            break
        fi
    done
    tmp=$(mktemp "${state_file}.tmp.XXXXXX") || return 1
    if ! jq -n --argjson ntp "$wanted" --arg status "$status" --arg offset "${TIME_PROBE_OFFSET:-}" --arg source "${TIME_PROBE_SOURCE:-}" --arg checked "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
        '{managed_ntp:$ntp,last_probe_status:$status,system_offset_seconds:$offset,source:$source,checked_at_system_utc:$checked}' > "$tmp" || ! chmod 600 "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    if [ "$current" != "$(printf '%s' "$wanted" | jq -cS .)" ]; then
        if ! _atomic_modify_json "$CONFIG_FILE" '.ntp = $ntp' --argjson ntp "$wanted"; then
            rm -f -- "$tmp"
            return 1
        fi
    fi
    if ! mv -f "$tmp" "$state_file"; then
        _atomic_modify_json "$CONFIG_FILE" 'if $present then .ntp=$ntp else del(.ntp) end' --argjson ntp "$current" --argjson present "$old_present" || _error "恢复原 NTP 配置失败"
        rm -f -- "$tmp"
        return 1
    fi
    if [ "$status" = reachable ]; then
        _info "NTP 探测 ${TIME_PROBE_SOURCE} 可达；已配置 sing-box 每 1 分钟补偿协议时钟；系统偏差约 ${TIME_PROBE_OFFSET} 秒，未修改系统时钟。"
    else
        _warn "三个 NTP 时间源均未通过有界探测，暂不启用脚本管理的内置 NTP，避免拖延其他节点启动。"
        _warn "时间源可达后，请通过主菜单 [10] → [2] 重新探测并修复；SS2022 仍依赖系统时间。"
        _time_has_ss2022 && _warn "检测到 SS2022：系统偏差超过 30 秒时将被拒绝；请使用可达时间源或联系宿主机管理员。"
    fi
    return 0
}

_time_diagnostics() {
    local server port offset logs="" found=false
    _info "系统 UTC: $(date -u '+%Y-%m-%d %H:%M:%S')"
    if _time_is_container; then
        _info "容器模式：不修改系统/宿主机时间；sing-box 内置 NTP 仅补偿其协议时钟。"
    fi
    if [ -s "$CONFIG_FILE" ]; then
        jq -r '"核心 NTP: enabled=\(.ntp.enabled // false), server=\(.ntp.server // "未配置"), interval=\(.ntp.interval // "默认"), write_to_system=\(.ntp.write_to_system // false)"' "$CONFIG_FILE"
        server=$(jq -r '.ntp.server // "time.apple.com"' "$CONFIG_FILE")
        port=$(jq -r '.ntp.server_port // 123' "$CONFIG_FILE")
    else
        server=time.apple.com port=123
    fi
    if _time_probe_ntp "$server" "$port"; then
        found=true
    else
        _warn "配置时间源的直连探测失败（自定义 detour 需结合核心日志判断）。"
        for server in time.cloudflare.com time.google.com; do
            if _time_probe_ntp "$server" 123; then found=true; break; fi
        done
    fi
    if [ "$found" = true ]; then
        offset=$TIME_PROBE_OFFSET
        _info "NTP 参考: $TIME_PROBE_SOURCE；参考时间减系统时间约 ${offset} 秒（正值表示系统落后）。"
        if ((offset > 20 || offset < -20)); then
            _warn "系统时间偏差较大：Xray/未启用核心校时的 SS2022 有失败风险。"
        fi
    else
        _warn "无可用 NTP 应答，不能确认时间准确或 SS2022 可用。HTTPS Date 只能辅助诊断，不能直接补偿核心。"
    fi
    if [ "${INIT_SYSTEM:-}" = systemd ]; then
        logs=$(journalctl -u sing-box --since '2 hours ago' -n 1000 --no-pager 2>/dev/null | grep -E 'ntp:|bad timestamp' | tail -n 8)
    elif [ -r "${LOG_FILE:-/var/log/sing-box.log}" ]; then
        logs=$(tail -n 1000 "${LOG_FILE:-/var/log/sing-box.log}" | grep -E 'ntp:|bad timestamp' | tail -n 8)
    fi
    if [ -n "$logs" ]; then
        _info "近期核心日志（历史成功不代表当前仍准确）："
        printf '%s\n' "$logs"
    else
        _warn "未取得近期核心校时日志，不能仅凭服务运行判断校时成功。"
    fi
    _info "客户端也必须时间准确；sing-box 的补偿不会同步到独立 Xray 或客户端。"
    [ "$found" = true ]
}

# 自动调用（如 Argo）在容器内只提示，不安装校时软件、更不修改宿主机时间。
_sync_system_time() {
    if _time_is_container; then
        _warn "容器不执行系统校时；SS2022 使用 sing-box 内置 NTP，其他进程仍依赖宿主机时间。"
        return 0
    fi
    local caps sync_ok=false
    caps=$(awk '/^CapEff:/ {print $2}' /proc/self/status)
    if ! [[ "$caps" =~ ^[0-9a-fA-F]+$ ]] || (( (16#$caps & (1 << 25)) == 0 )); then
        _warn "缺少 CAP_SYS_TIME，不尝试修改系统时间。"
        return 1
    fi
    # 先复用运行中的持续校时服务；仅在需要时使用已有依赖安装路径。
    if command -v chronyc >/dev/null 2>&1 && timeout 5 chronyc tracking >/dev/null 2>&1; then
        timeout 8 chronyc makestep >/dev/null 2>&1 && sync_ok=true
    elif _pkg_install ntpdate >/dev/null 2>&1 && command -v ntpdate >/dev/null 2>&1; then
        timeout 10 ntpdate -u time.cloudflare.com >/dev/null 2>&1 && sync_ok=true
    elif [ "${INIT_SYSTEM:-}" = openrc ] && _pkg_install chrony >/dev/null 2>&1; then
        timeout 10 chronyd -q 'server time.cloudflare.com iburst' >/dev/null 2>&1 && sync_ok=true
    fi
    if [ "$sync_ok" != true ]; then
        _error "系统校时失败，不能宣称已同步；请检查权限、时间源及网络。"
        return 1
    fi
    if _time_probe_ntp time.cloudflare.com 123 && ((TIME_PROBE_OFFSET <= 5 && TIME_PROBE_OFFSET >= -5)); then
        _success "系统校时后复核通过：偏差约 ${TIME_PROBE_OFFSET} 秒。"
    else
        _warn "校时命令已执行，但复核未通过；建议配置持续校时服务并排查底层时钟。"
        return 1
    fi
}

_time_menu() {
    local choice confirm
    echo "1) 时间诊断（只读）"
    echo "2) 修复核心时间补偿并重启 sing-box"
    echo "3) 同步系统时间（非容器且有权限时）"
    echo "0) 返回"
    read -r -p "请选择 [0-3]: " choice
    case "$choice" in
        1) _time_diagnostics ;;
        2)
            [ -x "$SINGBOX_BIN" ] && [ -s "$CONFIG_FILE" ] || { _error "请先安装 sing-box 核心及配置"; return 1; }
            read -r -p "会短暂重启 sing-box；保留自定义/显式关闭的 NTP 配置，继续？(y/N): " confirm
            [[ "$confirm" = y || "$confirm" = Y ]] || return 0
            _time_prepare_ntp_config --force || return 1
            _manage_service restart || return 1
            _time_diagnostics
            ;;
        3) _sync_system_time ;;
        0) return 0 ;;
        *) _error "无效选项"; return 1 ;;
    esac
}

# Clash YAML 节点管理
_get_proxy_field() {
    local proxy_name="$1" field="$2"
    export PROXY_NAME="$proxy_name"
    ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | '"$field" "${CLASH_YAML_FILE}" 2>/dev/null | head -n 1
}
_add_node_to_yaml() {
    local proxy_json="$1"
    _with_state_lock _add_node_to_yaml_locked "$proxy_json"
}
_add_node_to_yaml_locked() {
    local proxy_json="$1"
    local proxy_name
    proxy_name=$(echo "$proxy_json" | jq -r .name)
    [ -n "$proxy_name" ] && [ "$proxy_name" != "null" ] || { _error "节点名称为空，拒绝写入共享 YAML。"; return 1; }
    export PROXY_NAME="$proxy_name"
    if ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$proxy_name"; then
        _error "共享 Clash YAML 已存在同名节点 [$proxy_name]；为避免跨模块覆盖，请更换名称。"
        return 1
    fi
    if ! ${YQ_BINARY} eval '.proxy-groups[] | select(.name == "节点选择") | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq '节点选择'; then
        _error "共享 Clash YAML 缺少 [节点选择] 分组，拒绝写入孤立代理。"
        return 1
    fi
    local yaml_backup
    yaml_backup=$(mktemp "${CLASH_YAML_FILE}.add.backup.XXXXXX") || return 1
    cp -p "$CLASH_YAML_FILE" "$yaml_backup" || { rm -f "$yaml_backup"; return 1; }
    export PROXY_JSON="$proxy_json"
    _atomic_modify_yaml "$CLASH_YAML_FILE" '.proxies |= . + [env(PROXY_JSON)]' || { mv -f "$yaml_backup" "$CLASH_YAML_FILE"; return 1; }
    export PROXY_NAME="$proxy_name"
    if ! _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[] | select(.name == "节点选择") | .proxies) = ((((.proxy-groups[] | select(.name == "节点选择") | .proxies) // []) + [strenv(PROXY_NAME)]) | unique)'; then
        mv -f "$yaml_backup" "$CLASH_YAML_FILE"
        return 1
    fi
    rm -f "$yaml_backup"
}
_remove_node_from_yaml() {
    local proxy_name="$1"
    _with_state_lock _remove_node_from_yaml_locked "$proxy_name"
}
_remove_node_from_yaml_locked() {
    local proxy_name="$1"
    export PROXY_NAME="$proxy_name"
    local yaml_backup
    yaml_backup=$(mktemp "${CLASH_YAML_FILE}.remove.backup.XXXXXX") || return 1
    cp -p "$CLASH_YAML_FILE" "$yaml_backup" || { rm -f "$yaml_backup"; return 1; }
    _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == strenv(PROXY_NAME)))' || { mv -f "$yaml_backup" "$CLASH_YAML_FILE"; return 1; }
    if ! _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[] | .proxies) |= (((. // []) | map(select(. != strenv(PROXY_NAME)))))'; then
        mv -f "$yaml_backup" "$CLASH_YAML_FILE"
        return 1
    fi
    rm -f "$yaml_backup"
}
_find_proxy_name() {
    local port="$1" type="$2" tag="$3" proxy_name=""
    if [ -n "$tag" ] && [ -f "$ARGO_METADATA_FILE" ]; then
        proxy_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
        [ -n "$proxy_name" ] && [ "$proxy_name" != "null" ] && { echo "$proxy_name"; return 0; }
    fi
    if [ -n "$tag" ] && [ -f "$METADATA_FILE" ]; then
        local yaml_enabled
        yaml_enabled=$(jq -r --arg t "$tag" '.[$t].yaml // empty' "$METADATA_FILE" 2>/dev/null)
        [ "$yaml_enabled" = "false" ] && return 0
        proxy_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        [ -n "$proxy_name" ] && { echo "$proxy_name"; return 0; }
    fi
    local yaml_type="$type"
    case "$type" in
        shadowtls|shadowsocks) yaml_type="ss" ;;
        socks) yaml_type="socks5" ;;
    esac
    if [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ]; then
        export LOOKUP_PORT="$port" LOOKUP_TYPE="$yaml_type"
        proxy_name=$(${YQ_BINARY} eval '.proxies[] | select(.port == (env(LOOKUP_PORT) | tonumber) and .type == strenv(LOOKUP_TYPE)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
        if [ -z "$proxy_name" ] || [ "$proxy_name" = "null" ]; then
            proxy_name=$(${YQ_BINARY} eval '.proxies[] | select(.port == (env(LOOKUP_PORT) | tonumber)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
        fi
    fi
    echo "$proxy_name"
}

_is_argo_inbound_tag() {
    local tag="$1"
    [[ "$tag" == argo-* ]] && return 0
    [ -s "$ARGO_METADATA_FILE" ] && jq -e --arg tag "$tag" 'has($tag)' "$ARGO_METADATA_FILE" >/dev/null 2>&1
}

_is_shadowtls_inner_tag() {
    local tag="$1"
    [ -s "$CONFIG_FILE" ] || return 1
    jq -e --arg tag "$tag" '.inbounds[]? | select(.type == "shadowtls" and .detour == $tag)' "$CONFIG_FILE" >/dev/null 2>&1
}

# 仅列出主脚本可管理的外层节点：排除 HY2 hop 以及 ShadowTLS 内层。
_list_main_primary_inbounds() {
    [ -s "$CONFIG_FILE" ] || return 0
    local node tag port
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        tag=$(printf '%s' "$node" | jq -r '.tag // empty')
        port=$(printf '%s' "$node" | jq -r '.listen_port // empty')
        [ -n "$tag" ] && [ -n "$port" ] || continue
        [[ "$tag" == *"-hop-"* ]] && continue
        _is_shadowtls_inner_tag "$tag" && continue
        printf '%s\n' "$node"
    done < <(jq -c '.inbounds[]?' "$CONFIG_FILE" 2>/dev/null)
}

_is_protected_yaml_name() {
    local name="$1"
    [ -n "$name" ] || return 1
    if [ -s "$ARGO_METADATA_FILE" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.name == $name)' "$ARGO_METADATA_FILE" >/dev/null 2>&1; then
        return 0
    fi
    if [ -s "/usr/local/etc/xray/metadata.json" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.name == $name)' /usr/local/etc/xray/metadata.json >/dev/null 2>&1; then
        return 0
    fi
    if [ -s "${SINGBOX_DIR}/relay_links.json" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.node_name == $name)' "${SINGBOX_DIR}/relay_links.json" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

_validate_protected_yaml_metadata() {
    local metadata_path
    for metadata_path in \
        "$ARGO_METADATA_FILE" \
        "/usr/local/etc/xray/metadata.json" \
        "${SINGBOX_DIR}/relay_links.json"; do
        [ -e "$metadata_path" ] || continue
        if [ ! -f "$metadata_path" ] || [ ! -s "$metadata_path" ] \
            || ! jq -e 'type == "object"' "$metadata_path" >/dev/null 2>&1; then
            _error "共享 YAML 所有权元数据无效，拒绝执行破坏性操作: $metadata_path"
            return 1
        fi
    done
}

_safe_remove_main_credential() {
    local path="$1" resolved resolved_dir trusted_dir
    [ -f "$path" ] || return 0
    resolved=$(readlink -f "$path" 2>/dev/null) || return 1
    trusted_dir=$(readlink -f "$SINGBOX_DIR" 2>/dev/null) || return 1
    resolved_dir=$(dirname "$resolved")
    if [ "$resolved_dir" != "$trusted_dir" ]; then
        _warn "拒绝删除 sing-box 配置目录顶层以外的证书或私钥: $resolved"
        return 1
    fi
    case "${resolved##*/}" in
        *.pem|*.key) ;;
        *) _warn "拒绝删除非证书/私钥文件: $resolved"; return 1 ;;
    esac
    if grep -Fq -- "$resolved" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>/dev/null; then
        _warn "证书仍被保留节点引用，跳过删除: $resolved"
        return 0
    fi
    rm -f -- "$resolved"
}

_rollback_main_node_creation() {
    local tag="$1"
    [ -n "$tag" ] || return 1
    local node detour cert key hop hop_mode port
    node=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1)
    detour=$(printf '%s' "$node" | jq -r '.detour // empty' 2>/dev/null)
    cert=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty' 2>/dev/null)
    key=$(printf '%s' "$node" | jq -r '.tls.key_path // empty' 2>/dev/null)
    port=$(printf '%s' "$node" | jq -r '.listen_port // empty' 2>/dev/null)
    hop=$(jq -r --arg tag "$tag" '.[$tag].portHopping // empty' "$METADATA_FILE" 2>/dev/null)
    hop_mode=$(jq -r --arg tag "$tag" '.[$tag].portHoppingMode // empty' "$METADATA_FILE" 2>/dev/null)
    _atomic_modify_json "$CONFIG_FILE" '
        .inbounds |= map(select(.tag != $tag and .tag != $detour and (((.tag // "") | startswith($tag + "-hop-")) | not)))
    ' --arg tag "$tag" --arg detour "$detour" >/dev/null 2>&1 || true
    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag], .[$detour])' --arg tag "$tag" --arg detour "$detour" >/dev/null 2>&1 || true
    if [ -n "$hop" ] && [ "$hop_mode" != "native" ]; then
        _nft_apply_redirect_rule delete "${hop%-*}" "${hop#*-}" "$port" "singboxlite-hy2-hop-${tag}" \
            || _warn "局部回滚未能删除端口跳跃规则，将由外层完整事务恢复。"
        _save_nftables_rules \
            || _warn "局部回滚未能持久化 nftables，将由外层完整事务恢复。"
    fi
    # 外层创建事务会按完整凭据快照统一恢复；局部回滚不得提前删除用户文件。
    if [ "${MAIN_CREATE_TX_ACTIVE:-0}" != "1" ]; then
        _safe_remove_main_credential "$cert"
        _safe_remove_main_credential "$key"
    fi
    _error "共享 YAML 写入失败，已回滚刚创建的运行配置。"
}

# 内存限额计算
_get_mem_limit() {
    local total_mem_mb
    local limit
    total_mem_mb=$(_memwatch_total_mb)

    if [ "$total_mem_mb" -le 64 ]; then
        # 64MB 机器取 3/8 约 24MiB, 留足探针与内核开销, 不越 memwatch 90% 线。
        limit=$((total_mem_mb * 3 / 8))
    elif [ "$total_mem_mb" -le 128 ]; then
        # 128MB 机器保留更多空间给内核、TLS、socket 缓冲和测速客户端。
        limit=$((total_mem_mb * 5 / 16))
    elif [ "$total_mem_mb" -le 256 ]; then
        limit=$((total_mem_mb * 50 / 100))
    elif [ "$total_mem_mb" -le 512 ]; then
        limit=$((total_mem_mb * 65 / 100))
    else
        limit=$((total_mem_mb * 80 / 100))
    fi

    if [ "$total_mem_mb" -le 64 ]; then
        [ "$limit" -lt 16 ] && limit=16
    else
        [ "$limit" -lt 32 ] && limit=32
    fi
    echo "$limit"
}

# 64M 与 128M 档 GOGC 用默认, 只有堆上限 <=16MiB 的更小机器才用 GOGC=50 保命。
_get_gogc() {
    local lim
    lim=$(_get_mem_limit)
    if [ "$lim" -le 16 ]; then echo "50"; else echo ""; fi
}

# 容器里写 /proc/sys/vm/drop_caches 可能映射到宿主机全局开关, 绝不主动写。
_release_install_cache() {
    sync 2>/dev/null || true
    return 0
}

# 安装 yq
_install_yq() {
    if [ ! -x "$YQ_BINARY" ] || ! "$YQ_BINARY" --version >/dev/null 2>&1; then
        _info "安装 yq..."
        local arch
        arch=$(uname -m)
        case $arch in
            x86_64|amd64) arch='amd64' ;;
            aarch64|arm64) arch='arm64' ;;
            armv7l|armv7|armhf) arch='arm' ;;
            *) _error "yq 不支持当前架构: $(uname -m)"; return 1 ;;
        esac
        local asset="yq_linux_${arch}"
        local release_json release_tag release_base gh_auth=()
        [ -n "${GITHUB_TOKEN:-}" ] && gh_auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
        release_json=$(curl -fsSL --max-time 15 "${gh_auth[@]}" https://api.github.com/repos/mikefarah/yq/releases/latest 2>/dev/null) || true
        release_tag=$(printf '%s' "$release_json" | jq -r '.tag_name // empty' 2>/dev/null)
        if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            # API 限流/失败时走 releases/latest 跳转拿 tag，不经过 API。
            local _final_url
            _final_url=$(curl -fsSL --max-time 15 -o /dev/null -w '%{url_effective}' https://github.com/mikefarah/yq/releases/latest 2>/dev/null) || true
            release_tag="${_final_url##*/tag/}"
        fi
        if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            _error "无法解析 yq 官方 release tag。"
            return 1
        fi
        release_base="https://github.com/mikefarah/yq/releases/download/${release_tag}"

        local tmp_yq checksums_tmp order_tmp
        tmp_yq=$(mktemp "$(dirname "$YQ_BINARY")/.yq.new.XXXXXX") || return 1
        checksums_tmp=$(mktemp /tmp/singboxlite-yq-checksums.XXXXXX) || { rm -f -- "$tmp_yq"; return 1; }
        order_tmp=$(mktemp /tmp/singboxlite-yq-order.XXXXXX) || { rm -f -- "$tmp_yq" "$checksums_tmp"; return 1; }
        if ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 -o "$tmp_yq" "${release_base}/${asset}" \
            || ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 -o "$checksums_tmp" "${release_base}/checksums" \
            || ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 -o "$order_tmp" "${release_base}/checksums_hashes_order"; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq 或官方校验文件下载失败。"
            return 1
        fi

        local sha_line sha_field expected_sha actual_sha
        sha_line=$(grep -n -x -m 1 'SHA-256' "$order_tmp" | cut -d: -f1)
        if ! [[ "$sha_line" =~ ^[0-9]+$ ]]; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq 官方校验文件缺少 SHA-256 定义。"
            return 1
        fi
        sha_field=$((sha_line + 1))
        expected_sha=$(awk -v name="$asset" -v field="$sha_field" '
            $1 == name { count++; value=$field }
            END { if (count == 1) print tolower(value) }
        ' "$checksums_tmp")
        actual_sha=$(openssl dgst -sha256 "$tmp_yq" 2>/dev/null | awk '{print tolower($NF)}')
        if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]] || [ "$actual_sha" != "$expected_sha" ]; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq SHA-256 校验失败，拒绝安装。"
            return 1
        fi
        rm -f -- "$checksums_tmp" "$order_tmp"

        if ! chmod 755 "$tmp_yq" || ! "$tmp_yq" --version >/dev/null 2>&1 \
            || ! mv -f "$tmp_yq" "$YQ_BINARY"; then
            rm -f -- "$tmp_yq"
            _error "yq 下载或完整性自检失败。"
            return 1
        fi
    fi
}

# --- 核心变量定义 ---
export SINGBOX_DIR="/usr/local/etc/sing-box"
export SINGBOX_BIN="/usr/local/bin/sing-box"
export SINGBOX_LEAN_REPO="2777nn/sing-box-extended"
export SINGBOX_LEAN_RELEASE_TAG="release"
export SINGBOX_LEAN_API_BASE="https://api.github.com/repos/2777nn/sing-box-extended"
# 核心版本号统一格式: shtorm 旧版与 MiChongs 新版都认, 资产名 / 锁文件 / 用户输入共用。
# 二进制内部版本须与资产名一致, 否则 _install_sing_box 拒绝安装。
export SINGBOX_VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+(-extended-[0-9.]+|-alpha\.[0-9]+-xiaobaf14g\.[0-9]+)$'
# 锁定文件内容即锁定的已装版本号 (如 1.14.3-extended-2.7.3), 不再硬编码固定版。
export SINGBOX_CORE_LOCK_FILE="${SINGBOX_DIR}/core-version.lock"
export YQ_BINARY="/usr/local/bin/yq"
export CONFIG_FILE="${SINGBOX_DIR}/config.json"
export RELAY_CONFIG_FILE="${SINGBOX_DIR}/relay.json"
export CLASH_YAML_FILE="${SINGBOX_DIR}/clash.yaml"
export METADATA_FILE="${SINGBOX_DIR}/metadata.json"
export ARGO_METADATA_FILE="${SINGBOX_DIR}/argo_metadata.json"
export WARP_STATE_FILE="${SINGBOX_DIR}/warp.json"
export WARP_ACCOUNT_FILE="${SINGBOX_DIR}/wgcf-account.toml"
export WARP_PROFILE_FILE="${SINGBOX_DIR}/wgcf-profile.conf"
export WGCF_BIN="/usr/local/bin/wgcf"
export WGCF_VERSION="2.3.1"
export WARP_PUBLIC_KEY="bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
export WARP_ENDPOINT_HOST="engage.cloudflareclient.com"
export WARP_ENDPOINT_IP_FALLBACK="162.159.192.1"
export WARP_ENDPOINT_IP_FALLBACK_V6="2606:4700:d0::a29f:c001"
export WARP_GOOGLE_SRS_TAG="geosite-google-gemini"
export WARP_GOOGLE_SRS_URL="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google-gemini.srs"
export WARP_GOOGLE_SRS_FILE="${SINGBOX_DIR}/geosite-google-gemini.srs"
export WARP_GOOGLE_INLINE_TAG="warp-google-inline"

export WARP_META_SRS_TAG="geosite-meta"
export WARP_META_SRS_URL="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-meta.srs"
export WARP_META_SRS_FILE="${SINGBOX_DIR}/geosite-meta.srs"
export WARP_META_INLINE_TAG="warp-meta-inline"

export WARP_YOUTUBE_SRS_TAG="geosite-youtube"
export WARP_YOUTUBE_SRS_URL="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs"
export WARP_YOUTUBE_SRS_FILE="${SINGBOX_DIR}/geosite-youtube.srs"
export WARP_YOUTUBE_INLINE_TAG="warp-youtube-inline"

export WARP_CUSTOM_TAG="warp-custom"
export LOG_FILE="/var/log/sing-box.log"
export RUNTIME_DIR="/run/singboxlite"
export PID_FILE="${RUNTIME_DIR}/sing-box.pid"
export XRAY_RUNTIME_DIR="${RUNTIME_DIR}"
export XRAY_PID_FILE="${XRAY_RUNTIME_DIR}/xray.pid"
export DEP_STATE_FILE="${SINGBOX_DIR}/dependencies.ok"
export DEP_STATE_VERSION="20260831-lowmem-1"
_detect_init_system
case "$INIT_SYSTEM" in
    openrc) export SERVICE_FILE="/etc/init.d/sing-box" ;;
    systemd) export SERVICE_FILE="/etc/systemd/system/sing-box.service" ;;
    *) export SERVICE_FILE="" ;;
esac


server_ip=""
BATCH_MODE=false
VIEW_LINKS_TMP=""
_cleanup_main_temp_files() {
    [ -z "${VIEW_LINKS_TMP:-}" ] || rm -f -- "$VIEW_LINKS_TMP"
}
trap _cleanup_main_temp_files EXIT
# 依赖安装
_install_dependencies() {
    local force="${1:-false}"
    if [ "$force" != "true" ] && [ -s "$DEP_STATE_FILE" ] && grep -qx "$DEP_STATE_VERSION" "$DEP_STATE_FILE" 2>/dev/null; then
        local missing_cached=""
        for cmd in bash jq curl openssl tar unzip flock; do
            if ! command -v "$cmd" &>/dev/null; then
                missing_cached="$missing_cached $cmd"
            fi
        done
        if ! _is_podman_environment && ! command -v nft &>/dev/null; then
            missing_cached="$missing_cached nftables"
        fi
        if [ -z "$missing_cached" ] && [ -x "$YQ_BINARY" ]; then
            return 0
        fi
        [ ! -x "$YQ_BINARY" ] && missing_cached="$missing_cached yq"
        _warn "依赖缓存存在，但关键工具缺失:${missing_cached}，将执行一次修复安装。"
    fi

    # 核心依赖：脚本运行的绝对前提，必须全部装上
    local lock_pkg="util-linux"
    command -v apk &>/dev/null && lock_pkg="util-linux-misc"
    local core_pkgs="bash curl jq openssl tar unzip ca-certificates ${lock_pkg}"
    # 可选依赖：部分功能需要，即使装失败也不致命
    local optional_pkgs="procps nftables socat iproute2 cron lsof"

    # Podman 里装 nftables 也写不了主机 netfilter, 容器中跳过整组可选包。
    if _is_podman_environment; then
        optional_pkgs=""
        _info "检测到 Podman 容器：跳过 nftables 等可选依赖，使用 sing-box 用户态转发"
    fi

    # 针对不同发行版的 cron 包名适配
    if command -v apk &>/dev/null; then
        optional_pkgs="${optional_pkgs/cron/dcron}"
    elif ! command -v apt-get &>/dev/null && ! command -v yum &>/dev/null && ! command -v dnf &>/dev/null; then
        optional_pkgs="${optional_pkgs/cron/cronie}"
    fi

    _info "正在安装核心依赖..."
    _pkg_install $core_pkgs
    if ! command -v flock &>/dev/null; then
        # Alpine 版本间拆包名称有差异；其余发行版均由 util-linux 提供。
        _pkg_install util-linux 2>/dev/null || true
    fi

    if [ -n "$optional_pkgs" ]; then
        _info "正在安装可选依赖..."
        _pkg_install $optional_pkgs 2>/dev/null || {
            # 可选依赖批量安装失败时逐个尝试
            _warn "部分可选依赖批量安装遇到冲突，正在逐个重试..."
            for pkg in $optional_pkgs; do
                _pkg_install "$pkg" 2>/dev/null || true
            done
        }
    fi

    _install_yq

    # Alpine 上优先启用 OpenRC 服务；无 OpenRC PID 1 的容器回退直接启动 crond。
    if command -v apk &>/dev/null; then
        if command -v rc-service &>/dev/null && rc-service dcron start >/dev/null 2>&1; then
            rc-update add dcron default >/dev/null 2>&1 || true
        fi
        if ! { pgrep -x crond >/dev/null 2>&1 || pidof crond >/dev/null 2>&1; }; then
            if command -v crond &>/dev/null; then
                crond >/dev/null 2>&1 || true
            elif command -v busybox &>/dev/null; then
                busybox crond >/dev/null 2>&1 || true
            fi
        fi
    fi

    # 关键依赖验证：如果核心工具缺失则无法继续
    local missing=""
    for cmd in bash jq curl openssl tar unzip flock; do
        if ! command -v "$cmd" &>/dev/null; then
            missing="$missing $cmd"
        fi
    done
    if [ ! -x "$YQ_BINARY" ]; then
        missing="$missing yq"
    fi
    if [ -n "$missing" ]; then
        _error "以下关键依赖安装失败:${missing}"
        _error "请使用系统包管理器手动安装这些工具（如 apk add / apt-get install / yum install）"
        exit 1
    fi

    mkdir -p "$SINGBOX_DIR"
    printf '%s\n' "$DEP_STATE_VERSION" > "$DEP_STATE_FILE"
}

_singbox_core_is_locked() {
    [ -s "$SINGBOX_CORE_LOCK_FILE" ]
}

_write_singbox_core_lock() {
    # 锁定当前已装版本: $1 为版本号 (如 1.14.3-extended-2.7.3 / 1.15.0-alpha.13-xiaobaf14g.11)。
    local version="${1:-}"
    [[ "$version" =~ $SINGBOX_VERSION_RE ]] || return 1
    local tmp
    mkdir -p "$SINGBOX_DIR" || return 1
    tmp=$(mktemp "${SINGBOX_CORE_LOCK_FILE}.tmp.XXXXXX") || return 1
    if ! printf '%s\n' "$version" > "$tmp" \
        || ! chmod 600 "$tmp" \
        || ! mv -f "$tmp" "$SINGBOX_CORE_LOCK_FILE"; then
        rm -f -- "$tmp"
        return 1
    fi
}

_read_singbox_core_lock() {
    local version=""
    [ -s "$SINGBOX_CORE_LOCK_FILE" ] || return 1
    version=$(head -n 1 "$SINGBOX_CORE_LOCK_FILE" 2>/dev/null | tr -d '[:space:]')
    [[ "$version" =~ $SINGBOX_VERSION_RE ]] || return 1
    printf '%s\n' "$version"
}

_unlock_singbox_core() {
    rm -f -- "$SINGBOX_CORE_LOCK_FILE"
}

# 精简版 sing-box-extended, 按本机架构 (amd64/arm64) 选资产。
_lean_list_versions() {
    # 输出 TSV: 版本 \t 资产名 \t 下载链接 \t API摘要 \t tag \t 发布时间
    local gh_auth=()
    [ -n "${GITHUB_TOKEN:-}" ] && gh_auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
    curl -fsSL --retry 3 --connect-timeout 10 "${gh_auth[@]}" "${SINGBOX_LEAN_API_BASE}/releases?per_page=30" 2>/dev/null | jq -r '
        [ .[] | select(.draft == false and .prerelease == false)
          | {tag: (.tag_name // ""), published: (.published_at // ""),
             asset: (.assets[]? | select(.name | test("^sing-box-[0-9]+\\.[0-9]+\\.[0-9]+(-extended-[0-9.]+|-alpha\\.[0-9]+-xiaobaf14g\\.[0-9]+)-lean-(amd64|arm64)$")))}
          | {version: (.asset.name | sub("^sing-box-"; "") | sub("-lean-(amd64|arm64)$"; "")),
             name: .asset.name, url: (.asset.browser_download_url // ""),
             digest: (.asset.digest // ""), tag: .tag, published: .published}
        ] | sort_by([.published, .tag, (.version | [scan("[0-9]+") | tonumber] | .[0:3]), (if (.version | test("-alpha")) then 0 else 1 end), (.version | [scan("[0-9]+") | tonumber])]) | reverse
          | .[] | [.version, .name, .url, .digest, .tag, .published] | @tsv
    ' 2>/dev/null
}

_install_sing_box() {
    local requested_version="${1:-latest}"
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) _error "精简版不支持架构: $arch (仅 amd64 / arm64)"; return 1 ;;
    esac

    local versions_tsv asset_line release_version asset_name download_url asset_digest release_tag
    versions_tsv=$(_lean_list_versions) || versions_tsv=""
    if [ -z "$versions_tsv" ]; then
        _error "无法读取 ${SINGBOX_LEAN_REPO} 的发布信息 (releases API 为空或网络失败)。"
        return 1
    fi
    versions_tsv=$(printf '%s\n' "$versions_tsv" | awk -F'\t' -v suffix="-lean-${arch}" 'length($2) >= length(suffix) && substr($2, length($2) - length(suffix) + 1) == suffix')
    if [ -z "$versions_tsv" ]; then
        _error "仓库里没有 ${arch} 架构的精简版资产。"
        return 1
    fi
    if [ "$requested_version" = "latest" ]; then
        asset_line=$(printf '%s\n' "$versions_tsv" | awk -F'\t' '!seen[$1]++' | head -n 1)
    else
        [[ "$requested_version" =~ $SINGBOX_VERSION_RE ]] \
            || { _error "版本号格式无效: ${requested_version} (应为如 1.14.3-extended-2.7.3 或 1.15.0-alpha.13-xiaobaf14g.11)"; return 1; }
        asset_line=$(printf '%s\n' "$versions_tsv" | awk -F'\t' -v v="$requested_version" '$1 == v && !seen[$1]++' | head -n 1)
        if [ -z "$asset_line" ]; then
            _error "历史版本里没有 v${requested_version}。"
            _error "请先确认已在 https://github.com/${SINGBOX_LEAN_REPO}/releases 发布该版本资产 (资产名 sing-box-${requested_version}-lean-${arch})。"
            return 1
        fi
    fi
    IFS=$'\t' read -r release_version asset_name download_url asset_digest release_tag _published <<< "$asset_line"
    [ -n "$release_version" ] && [ -n "$asset_name" ] && [ -n "$download_url" ] || {
        _error "精简版发布元数据解析失败。"; return 1; }
    if [[ "$download_url" != "https://github.com/${SINGBOX_LEAN_REPO}/releases/download/${release_tag}/${asset_name}" ]]; then
        _error "精简版下载链接不在可信前缀内, 已拒绝安装: ${download_url}"
        return 1
    fi
    if [[ ! "$asset_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        _error "精简版资产缺少有效的 API SHA-256 摘要, 已拒绝安装。"
        return 1
    fi
    _info "正在安装精简版 sing-box v${release_version} (${SINGBOX_LEAN_REPO} tag ${release_tag})..."

    local temp_dir staged_bin expected actual
    mkdir -p /var/tmp || { _error "创建安装临时目录失败。"; return 1; }
    local stale_dir stale_pid
    for stale_dir in /var/tmp/.singbox-install.*; do
        [ -d "$stale_dir" ] || continue
        stale_pid=""
        [ -s "${stale_dir}/.active" ] && stale_pid=$(cat "${stale_dir}/.active" 2>/dev/null)
        if [ -n "$stale_pid" ] && kill -0 "$stale_pid" 2>/dev/null; then
            continue
        fi
        rm -rf -- "$stale_dir"
    done
    temp_dir=$(mktemp -d /var/tmp/.singbox-install.XXXXXX) || { _error "创建临时目录失败。"; return 1; }
    printf '%s\n' "$$" > "${temp_dir}/.active"

    _info "正在下载并校验精简版核心..."
    sync
    local bin_file="${temp_dir}/sing-box-lean" _dl_try _dl_ok=0
    for _dl_try in 1 2 3; do
        if curl -fsSL --connect-timeout 10 --max-time 120 -o "$bin_file" "$download_url"; then _dl_ok=1; break; fi
        sleep 2
    done
    if [ "$_dl_ok" != "1" ]; then
        _error "精简版核心下载失败 (3 次重试后)。"
        rm -rf "$temp_dir"
        return 1
    fi
    sync
    expected="${asset_digest#sha256:}"
    if command -v sha256sum &>/dev/null; then
        actual=$(sha256sum "$bin_file" | awk '{print $1}')
    else
        actual=$(openssl dgst -sha256 "$bin_file" 2>/dev/null | awk '{print $NF}')
    fi
    if [ -z "$expected" ] || [ -z "$actual" ] || [ "${expected,,}" != "${actual,,}" ]; then
        _error "精简版核心 SHA-256 校验失败, 已拒绝替换核心。"
        rm -rf "$temp_dir"
        return 1
    fi
    chmod 755 "$bin_file" || { rm -rf "$temp_dir"; return 1; }
    local _sb_version_out _sb_version_status _sb_gogc extracted_version
    _sb_gogc=$(_get_gogc)
    _sb_version_out=$(env GOMEMLIMIT="$(_get_mem_limit)MiB" ${_sb_gogc:+GOGC=$_sb_gogc} "$bin_file" version 2>&1)
    _sb_version_status=$?
    if [ "$_sb_version_status" -ne 0 ]; then
        if [ "$_sb_version_status" -eq 137 ]; then
            _error "精简版核心在 version 检查时被 OOM 杀掉 (exit 137), 不是二进制损坏: 请先停掉其他服务、sync 后重试。"
        else
            _error "下载的精简版核心无法执行, 已拒绝安装。"
        fi
        rm -rf "$temp_dir"
        return 1
    fi
    extracted_version=$(printf '%s\n' "$_sb_version_out" | sed -n 's/^sing-box version \([^[:space:]]*\).*/\1/p' | head -n 1)
    if [ "$extracted_version" != "$release_version" ]; then
        _error "下载核心版本与发布不匹配: 期望 v${release_version}, 实际 v${extracted_version:-未知}。"
        rm -rf "$temp_dir"
        return 1
    fi

    if [ -s "$CONFIG_FILE" ]; then
        local validation_relay="$RELAY_CONFIG_FILE"
        if [ ! -s "$validation_relay" ]; then
            validation_relay="${temp_dir}/relay.json"
            printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$validation_relay"
        fi
        local validation_result
        if ! validation_result=$(_check_combined_config_files "$bin_file" "$CONFIG_FILE" "$validation_relay" 2>&1); then
            _error "新核心无法加载当前 config.json + relay.json, 已取消更新:"
            echo "$validation_result"
            rm -rf "$temp_dir"
            return 1
        fi
    fi

    mkdir -p "$(dirname "$SINGBOX_BIN")" || { rm -rf "$temp_dir"; return 1; }
    staged_bin=$(mktemp "$(dirname "$SINGBOX_BIN")/.sing-box.new.XXXXXX") || { rm -rf "$temp_dir"; return 1; }
    rm -f -- "$staged_bin"
    if ! mv -f -- "$bin_file" "$staged_bin"; then
        if ! cp -- "$bin_file" "$staged_bin"; then
            rm -f -- "$staged_bin"; rm -rf -- "$temp_dir"; return 1
        fi
    fi
    chmod 755 "$staged_bin" || { rm -f -- "$staged_bin"; rm -rf -- "$temp_dir"; return 1; }

    SINGBOX_UPDATE_BACKUP=""
    SINGBOX_UPDATE_HAD_OLD="false"
    if [ -f "$SINGBOX_BIN" ]; then
        SINGBOX_UPDATE_HAD_OLD="true"
        SINGBOX_UPDATE_BACKUP="$(dirname "$SINGBOX_BIN")/.sing-box.rollback.$$"
        cp -p "$SINGBOX_BIN" "$SINGBOX_UPDATE_BACKUP" || {
            rm -f "$staged_bin"; rm -rf "$temp_dir"; return 1;
        }
    fi
    if ! mv -f "$staged_bin" "$SINGBOX_BIN"; then
        rm -f "$staged_bin" "$SINGBOX_UPDATE_BACKUP"
        rm -rf "$temp_dir"
        return 1
    fi

    rm -rf "$temp_dir"
    _release_install_cache
    SINGBOX_STAGED_VERSION="$release_version"
    _success "精简版 sing-box v${release_version} 已安全暂存: ${SINGBOX_BIN}"
}

_rollback_singbox_binary() {
    if [ "${SINGBOX_UPDATE_HAD_OLD:-false}" = "true" ] && [ -s "${SINGBOX_UPDATE_BACKUP:-}" ]; then
        mv -f "$SINGBOX_UPDATE_BACKUP" "$SINGBOX_BIN" && chmod 755 "$SINGBOX_BIN"
    elif [ "${SINGBOX_UPDATE_HAD_OLD:-false}" != "true" ]; then
        rm -f "$SINGBOX_BIN"
    fi
    SINGBOX_UPDATE_BACKUP=""
}

_commit_singbox_binary() {
    [ -n "${SINGBOX_UPDATE_BACKUP:-}" ] && rm -f "$SINGBOX_UPDATE_BACKUP"
    SINGBOX_UPDATE_BACKUP=""
}

_argo_cf_tag() {
    local port="$1"
    [[ "$port" =~ ^[1-9][0-9]*$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
    printf 'argo-cf-%s\n' "$port"
}

_singbox_is_running() {
    case "${INIT_SYSTEM:-}" in
        systemd) systemctl is-active --quiet sing-box 2>/dev/null ;;
        openrc) rc-service sing-box status 2>/dev/null | grep -q "started" ;;
        *) _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN" ;;
    esac
}

_argo_token_is_valid() {
    local token="$1" decoded=""
    [[ "$token" =~ ^eyJ[A-Za-z0-9+/_-]+={0,2}$ ]] || return 1
    decoded=$(printf '%s' "$token" | tr -- '-_' '+/' | base64 -d 2>/dev/null || true)
    [ -n "$decoded" ] || return 1
    printf '%s' "$decoded" | jq -e '.t // .id // empty' >/dev/null 2>&1 || return 1
    return 0
}

_argo_extract_token() {
    local input="$1" token=""
    token=$(printf '%s' "$input" | grep -oE 'eyJ[A-Za-z0-9+/_-]+={0,2}' | head -n 1)
    [ -n "$token" ] && { printf '%s\n' "$token"; return 0; }
    printf '%s' "$input" | tr -d '[:space:]'
}


_add_cloudflared_inbound() {
    local port="$1" token="$2" cf_tag cf_json
    cf_tag=$(_argo_cf_tag "$port") || return 1
    _argo_token_is_valid "$token" || { _error "Argo token 格式无效: 应为 Zero Trust 后台的 Base64 token (eyJ 开头)。"; return 1; }
    cf_json=$(jq -n --arg t "$cf_tag" --arg token "$token" \
        '{type:"cloudflared",tag:$t,token:$token,protocol:"auto",ha_connections:4}') || return 1
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$cf]' --argjson cf "$cf_json" || return 1
}


# ENC 认证密钥共用生成，别每个协议各写一份。选 X25519（默认）或 ML-KEM-768；失败报错，不静默回落。
# 设置 server_decryption / client_encryption，调用方须先 local 声明。
_gen_vless_enc_keys() {
    local _reuse_priv="${1:-}" _reuse_pub="${2:-}"
    local _choice=""
    if [ -n "${ENC_AUTH:-}" ]; then
        case "${ENC_AUTH}" in
            x25519|X25519) _choice="x25519" ;;
            mlkem768|MLKEM768|ml-kem-768) _choice="mlkem768" ;;
            *) _error "ENC_AUTH 无效: ${ENC_AUTH}（只能是 x25519 或 mlkem768）。"; return 1 ;;
        esac
    elif [ "${BATCH_MODE:-false}" = "true" ]; then
        _choice="x25519"
    else
        echo "" >&2
        _info "VLESS ENC 认证密钥："
        echo "  [1] X25519" >&2
        echo "  [2] ML-KEM-768" >&2
        local _ans=""
        read -r -p "请选择 [1/2]（默认 1）: " _ans
        case "${_ans}" in
            2|mlkem768) _choice="mlkem768" ;;
            *) _choice="x25519" ;;
        esac
    fi
    if [ "${_choice}" = "mlkem768" ]; then
        _gen_vless_enc_keys_mlkem768 || return 1
        return 0
    fi
    # X25519：有现成密钥对就复用，否则新生成。
    if [ -n "${_reuse_priv}" ] && [ -n "${_reuse_pub}" ]; then
        [ "${#_reuse_priv}" -eq 43 ] && [ "${#_reuse_pub}" -eq 43 ] || { _error "复用的 X25519 密钥长度不对（应为 43 字符）。"; return 1; }
        server_decryption="mlkem768x25519plus.native.600s.${_reuse_priv}"
        client_encryption="mlkem768x25519plus.native.0rtt.${_reuse_pub}"
        return 0
    fi
    local _keypair _priv="" _pub=""
    if [ -x "${SINGBOX_BIN}" ]; then
        _keypair=$(${SINGBOX_BIN} generate reality-keypair 2>/dev/null)
        _priv=$(echo "$_keypair" | grep -iE 'private[[:space:]]*key' | awk '{print $NF}')
        _pub=$(echo "$_keypair" | grep -iE 'public[[:space:]]*key' | awk '{print $NF}')
    fi
    if { [ -z "$_priv" ] || [ -z "$_pub" ]; } && command -v openssl &>/dev/null; then
        local _raw_priv
        _raw_priv=$(openssl genpkey -algorithm X25519 2>/dev/null)
        if [ -n "$_raw_priv" ]; then
            _priv=$(echo "$_raw_priv" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
            _pub=$(echo "$_raw_priv" | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
        fi
    fi
    [ -n "$_priv" ] && [ -n "$_pub" ] || { _error "VLESS ENC X25519 密钥生成失败！"; return 1; }
    server_decryption="mlkem768x25519plus.native.600s.${_priv}"
    client_encryption="mlkem768x25519plus.native.0rtt.${_pub}"
    return 0
}

# ML-KEM-768：本机 sing-box 生成，失败返回 1。
_gen_vless_enc_keys_mlkem768() {
    local _out=""
    if [ -x "${SINGBOX_BIN}" ]; then
        _out=$(${SINGBOX_BIN} generate vless-encryption 2>/dev/null) || _out=""
        if [ -n "$_out" ] && _parse_vlessenc_pq "$_out"; then
            return 0
        fi
    fi
    _error "ML-KEM-768 密钥生成失败：当前核心不支持生成，请改选 X25519。"
    return 1
}

# 从生成器输出里取 ML-KEM-768 那对，校验通过才设置两串。
_parse_vlessenc_pq() {
    local _out="$1" _dec="" _enc="" _k=""
    _dec=$(printf '%s\n' "$_out" | grep -i -A2 'ML-KEM-768' | grep -i '"decryption"' | head -n 1 | sed -E 's/.*"decryption"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
    _enc=$(printf '%s\n' "$_out" | grep -i -A2 'ML-KEM-768' | grep -i '"encryption"' | head -n 1 | sed -E 's/.*"encryption"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
    [ -n "$_dec" ] && [ -n "$_enc" ] || return 1
    case "$_dec" in mlkem768x25519plus.native.600s.*) ;; *) return 1 ;; esac
    case "$_enc" in mlkem768x25519plus.native.0rtt.*) ;; *) return 1 ;; esac
    _k="${_dec##*.}"; [ "${#_k}" -eq 86 ] || return 1
    _k="${_enc##*.}"; [ "${#_k}" -eq 1579 ] || return 1
    server_decryption="$_dec"
    client_encryption="$_enc"
    return 0
}


_add_argo_node() {
local protocol="$1"
local protocol_label=""
local proto_name=""
case "$protocol" in
vless-xhttp-enc) protocol_label="VLESS-XHTTP-ENC-Vision"; proto_name="Vless-XHTTP-ENC";;
vless-ws-enc) protocol_label="VLESS-WS-ENC-Vision"; proto_name="Vless-WS-ENC";;
*) _error "不支持的 Argo 协议: $protocol"; return 1;;
esac

_info "--- 创建 ${protocol_label} + Argo 隧道节点 (cloudflared 入站) ---"

read -r -p "请输入 Argo 内部监听端口 (回车随机生成): " input_port
local port="$input_port"
while true; do
if [[ -n "$port" && "$port" =~ ^[1-9][0-9]*$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ]; then
_check_port_conflict "$port" "tcp" && port="" && continue
_info "已使用监听端口: ${port}"
break
else
[ -n "$port" ] && _warning "端口格式无效，将重新生成..."
port=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d ' ') % 50001 + 10000))
_info "正在尝试分配随机内部端口: ${port}..."
fi
done

read -r -p "请输入传输路径 (回车随机生成): " ws_path
if [ -z "$ws_path" ]; then
ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
_info "已生成随机路径: ${ws_path}"
else
[[ ! "$ws_path" == /* ]] && ws_path="/${ws_path}"
fi

local token=""
local tunnel_domain=""
echo ""
_info "请输入 Zero Trust 命名隧道 token（可直接粘贴整条 cloudflared service install 命令，自动取 eyJ 开头的部分）。"
read -r -p "Token: " input_token
token=$(_argo_extract_token "$input_token")
if [ -z "$token" ] || ! _argo_token_is_valid "$token"; then
_error "Token 格式无效: 应为 Zero Trust 后台的 Base64 token (eyJ 开头)。"
return 1
fi
read -r -p "域名 (Zero Trust 里配好的 Public Hostname, 例如 tunnel.example.com): " input_domain
if [ -z "$input_domain" ]; then _error "域名不能为空"; return 1; fi
tunnel_domain="$input_domain"
echo ""
_info "请务必确认 Zero Trust 里该隧道的 Public Hostname 已配好:"
_info " Public Hostname: ${tunnel_domain}"
if [ "$protocol" == "vless-xhttp-enc" ]; then
_info " Service: http://127.0.0.1:${port}"
_info " (XHTTP 源站不加 TLS; 隧道设置里不要开 http2Origin 与 noTLSVerify)"
else
_info " Service: http://127.0.0.1:${port}"
_info " (Service 只能指向这一个端口; 域名固定, 重启也不会变。)"
fi
echo ""
read -n 1 -s -r -p "确认配置无误后，按任意键继续..."
echo ""

local default_name="Argo-${proto_name}-${port}"
read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
local name=${custom_name:-$default_name}

local tag="argo-${protocol}-${port}"
local uuid=""
local inbound_json=""
local client_encryption="" server_decryption=""

if [[ "$protocol" == "vless-xhttp-enc" || "$protocol" == "vless-ws-enc" ]]; then
uuid=$(${SINGBOX_BIN} generate uuid)
_gen_vless_enc_keys || return 1
fi

if [ "$protocol" == "vless-xhttp-enc" ]; then
inbound_json=$(jq -n \
--arg t "$tag" --arg p "$port" --arg u "$uuid" --arg dec "$server_decryption" --arg xp "$ws_path" \
'{type:"vless",tag:$t,listen:"127.0.0.1",listen_port:($p|tonumber),users:[{uuid:$u,flow:"xtls-rprx-vision"}],decryption:$dec,transport:{type:"xhttp",path:$xp,x_padding_bytes:"100-1000"}}')
elif [ "$protocol" == "vless-ws-enc" ]; then
inbound_json=$(jq -n \
--arg t "$tag" --arg p "$port" --arg u "$uuid" --arg dec "$server_decryption" --arg wsp "$ws_path" \
--argjson ed "$WS_EARLY_DATA_SIZE" --arg edh "$WS_EARLY_DATA_HEADER" \
'{type:"vless",tag:$t,listen:"127.0.0.1",listen_port:($p|tonumber),users:[{uuid:$u,flow:"xtls-rprx-vision"}],decryption:$dec,transport:{type:"ws",path:$wsp,max_early_data:$ed,early_data_header_name:$edh}}')
fi

_atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb]' --argjson inb "$inbound_json" || return 1
if ! _add_cloudflared_inbound "$port" "$token"; then
return 1
fi
local argo_meta=$(jq -n \
--arg tag "$tag" --arg name "$name" --arg domain "$tunnel_domain" --arg port "$port" \
--arg uuid "$uuid" --arg pw "" --arg enc "$client_encryption" --arg dec "$server_decryption" \
--arg path "$ws_path" --arg protocol "$protocol" --arg type "named" --arg token "$token" \
--arg created "$(date '+%Y-%m-%d %H:%M:%S')" \
'{($tag): {name:$name, domain:$domain, local_port:($port|tonumber), uuid:$uuid, password:$pw, encryption:$enc, decryption:$dec, path:$path, protocol:$protocol, type:$type, token:$token, created_at:$created}}')
[ ! -f "$ARGO_METADATA_FILE" ] && echo '{}' > "$ARGO_METADATA_FILE"
_atomic_modify_json "$ARGO_METADATA_FILE" '. + $meta' --argjson meta "$argo_meta" || return 1

local proxy_json=""
if [ "$protocol" == "vless-xhttp-enc" ]; then
proxy_json=$(jq -n --arg n "$name" --arg s "$tunnel_domain" --arg u "$uuid" --arg enc "$client_encryption" --arg xp "$ws_path" \
'{name:$n, type:"vless", server:$s, port:443, uuid:$u, flow:"xtls-rprx-vision", encryption:$enc, tls:true, udp:true, "skip-cert-verify":false, network:"xhttp", servername:$s, alpn:["h2"], "ech":true, "xhttp-opts":{path:$xp, headers:{Host:$s}}}')
elif [ "$protocol" == "vless-ws-enc" ]; then
proxy_json=$(jq -n --arg n "$name" --arg s "$tunnel_domain" --arg u "$uuid" --arg enc "$client_encryption" --arg wsp "$ws_path" \
--argjson ed "$WS_EARLY_DATA_SIZE" --arg edh "$WS_EARLY_DATA_HEADER" \
'{name:$n, type:"vless", server:$s, port:443, uuid:$u, flow:"xtls-rprx-vision", encryption:$enc, tls:true, udp:true, "skip-cert-verify":false, network:"ws", servername:$s, "ech":true, "ws-opts":{path:$wsp, "max-early-data":$ed, "early-data-header-name":$edh, headers:{Host:$s}}}')
fi

if ! _add_node_to_yaml "$proxy_json"; then
return 1
fi

echo ""
_info "${protocol_label} + Argo 节点配置已生成，正在校验并重启生效... (cloudflared 入站)"
echo "-------------------------------------------"
echo -e "节点名称: ${GREEN}${name}${NC}"
echo -e "隧道类型: ${CYAN}named (命名隧道)${NC}"
echo -e "隧道域名: ${CYAN}${tunnel_domain}${NC}"
echo -e "本地端口: ${port}"
echo "-------------------------------------------"

if [ "$protocol" == "vless-xhttp-enc" ]; then
_show_node_link "vless-xhttp-argo" "$name" "$tunnel_domain" "443" "$tag" "$uuid" "$ws_path" "$client_encryption" || return 1
elif [ "$protocol" == "vless-ws-enc" ]; then
_show_node_link "vless-ws-enc-argo" "$name" "$tunnel_domain" "443" "$tag" "$uuid" "$ws_path" "$client_encryption" || return 1
fi
echo "-------------------------------------------"
}

_add_argo_vless_xhttp_enc() { _add_argo_node "vless-xhttp-enc"; }
_add_argo_vless_ws_enc() { _add_argo_node "vless-ws-enc"; }

_sync_argo_domain_to_yaml() {
    local proxy_name="$1" new_domain="$2"
    [ -n "$proxy_name" ] && [ -n "$new_domain" ] && [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ] || return 0
    export PROXY_NAME="$proxy_name" NEW_DOMAIN="$new_domain"
    _atomic_modify_yaml "$CLASH_YAML_FILE" '
        (.proxies[] | select(.name == strenv(PROXY_NAME))) |= (
            .server = strenv(NEW_DOMAIN)
            | .servername = strenv(NEW_DOMAIN)
            | if .["ws-opts"] then .["ws-opts"].headers.Host = strenv(NEW_DOMAIN) else . end
            | if .["xhttp-opts"] then .["xhttp-opts"].headers.Host = strenv(NEW_DOMAIN) else . end
        )
    ' >/dev/null 2>&1 || true
}


_cron_daemon_running() {
    local name comm
    for name in cron crond; do
        if command -v pgrep >/dev/null 2>&1 && pgrep -x "$name" >/dev/null 2>&1; then return 0; fi
        if command -v pidof >/dev/null 2>&1 && pidof "$name" >/dev/null 2>&1; then return 0; fi
    done
    # 精简容器可能没有 pgrep/pidof，直接读取 Linux 的进程名。
    for comm in /proc/[0-9]*/comm; do
        [ -r "$comm" ] || continue
        IFS= read -r name < "$comm" || continue
        case "$name" in cron|crond) return 0 ;; esac
    done
    return 1
}

_ensure_cron_daemon() {
    local cron_pkg="cron"
    local services=(cron crond cronie)
    local service_name started=false service_available=false

    if command -v apk &>/dev/null; then
        cron_pkg="dcron"
        services=(dcron crond)
    elif ! command -v apt-get &>/dev/null; then
        cron_pkg="cronie"
        services=(crond cronie)
    fi

    # Alpine 有 BusyBox crond 却常无 OpenRC cron 服务, 只看 crontab 命令会误判。
    for service_name in "${services[@]}"; do
        [ ! -x "/etc/init.d/$service_name" ] || service_available=true
    done
    if ! command -v crontab &>/dev/null \
        || { [ "${INIT_SYSTEM:-}" = openrc ] && [ -s /run/openrc/softlevel ] \
             && [ "$service_available" != true ]; }; then
        _info "正在按需安装 cron 依赖: ${cron_pkg}..."
        if ! _pkg_install "$cron_pkg" || ! command -v crontab &>/dev/null; then
            _error "安装 cron 依赖失败，内存守护无法启用。"
            return 1
        fi
    fi

    case "${INIT_SYSTEM:-}" in
        systemd)
            for service_name in "${services[@]}"; do
                if systemctl enable --now "${service_name}.service" >/dev/null 2>&1; then
                    started=true
                    break
                fi
            done
            ;;
        openrc)
            if [ -s /run/openrc/softlevel ]; then
                for service_name in "${services[@]}"; do
                    [ -x "/etc/init.d/$service_name" ] || continue
                    if ! rc-update add "$service_name" default >/dev/null 2>&1 \
                        || [ ! -L "/etc/runlevels/default/$service_name" ]; then
                        _error "无法把 ${service_name} 加入 OpenRC default 运行级别；重启后 cron 无法自启。"
                        return 1
                    fi
                    if ! rc-service "$service_name" start >/dev/null 2>&1 \
                        || ! rc-service "$service_name" status >/dev/null 2>&1; then
                        _error "OpenRC ${service_name} 服务未运行；无法启用内存守护。"
                        return 1
                    fi
                    started=true
                    break
                done
                if [ "$started" != true ]; then
                    _error "没有可用的 OpenRC cron 服务；无法保证重启后 cron 自动恢复。"
                    return 1
                fi
            fi
            ;;
        *)
            if command -v service &>/dev/null; then
                for service_name in "${services[@]}"; do
                    if service "$service_name" start >/dev/null 2>&1; then
                        started=true
                        break
                    fi
                done
            fi
            ;;
    esac

    # 容器里 rc-service 可能存在，但没有真正运行 OpenRC。
    if ! _cron_daemon_running; then
        if command -v crond &>/dev/null; then
            crond >/dev/null 2>&1 || true
        elif command -v busybox &>/dev/null; then
            busybox crond >/dev/null 2>&1 || true
        fi
    fi
    if _cron_daemon_running; then started=true; else started=false; fi

    if [ "$started" != true ]; then
        _error "未检测到运行中的 cron/crond，无法启用内存守护。请检查服务状态和容器进程权限。"
        return 1
    fi
}


# ---------- 内存释放守护 ----------
MEMWATCH_THRESHOLD_PCT="${MEMWATCH_THRESHOLD_PCT:-70}"

# 生效阈值: 64MB 机器 90%, 其余机器用 MEMWATCH_THRESHOLD_PCT (默认 70)。
_memwatch_threshold() {
    local threshold="$MEMWATCH_THRESHOLD_PCT"
    [[ "$threshold" =~ ^[0-9]+$ ]] || threshold=70
    if [ "$threshold" -lt 50 ] || [ "$threshold" -gt 90 ]; then threshold=70; fi
    if [ "$(_memwatch_total_mb)" -le 64 ]; then threshold=90; fi
    echo "$threshold"
}

_memwatch_total_mb() {
    local total_mb=0 cgroup_limit="" candidate_mb=0 limit_file
    total_mb=$(awk '/^MemTotal:/{print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null)
    [[ "$total_mb" =~ ^[0-9]+$ ]] || total_mb=0
    if [ -r /sys/fs/cgroup/memory.max ]; then
        for limit_file in /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.high; do
            [ -r "$limit_file" ] || continue
            cgroup_limit=$(cat "$limit_file" 2>/dev/null)
            if [[ "$cgroup_limit" =~ ^[0-9]+$ ]] && [ "$cgroup_limit" -lt 9223372036854771712 ] 2>/dev/null; then
                candidate_mb=$((cgroup_limit / 1024 / 1024))
                if [ "$candidate_mb" -gt 0 ] && { [ "$total_mb" -eq 0 ] || [ "$candidate_mb" -lt "$total_mb" ]; }; then
                    total_mb=$candidate_mb
                fi
            fi
        done
    elif [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        cgroup_limit=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)
        if [[ "$cgroup_limit" =~ ^[0-9]+$ ]] && [ "$cgroup_limit" -lt 9223372036854771712 ] 2>/dev/null; then
            candidate_mb=$((cgroup_limit / 1024 / 1024))
            if [ "$candidate_mb" -gt 0 ] && { [ "$total_mb" -eq 0 ] || [ "$candidate_mb" -lt "$total_mb" ]; }; then
                total_mb=$candidate_mb
            fi
        fi
    fi
    [ "$total_mb" -gt 0 ] || total_mb=128
    echo "$total_mb"
}

_memwatch_used_mb() {
    local hard_bytes=0 key="" val=""
    # memory.stat 里只加 anon+kernel+sock+shmem, 其余都是子项或页缓存, 不重复加。
    if [ -r /sys/fs/cgroup/memory.stat ]; then
        while read -r key val; do
            case "$key" in
                anon|kernel|sock|shmem)
                    [[ "$val" =~ ^[0-9]+$ ]] || continue
                    hard_bytes=$((hard_bytes + val))
                    ;;
            esac
        done < /sys/fs/cgroup/memory.stat
        if [ "$hard_bytes" -gt 0 ]; then
            echo $((hard_bytes / 1024 / 1024))
            return 0
        fi
        # memory.stat 读不到有效项时回退: memory.current - file (页缓存)。
        local current_bytes=0 file_bytes=0
        current_bytes=$(cat /sys/fs/cgroup/memory.current 2>/dev/null)
        file_bytes=$(awk '/^file /{print $2; exit}' /sys/fs/cgroup/memory.stat 2>/dev/null)
        if [[ "$current_bytes" =~ ^[0-9]+$ ]] && [[ "$file_bytes" =~ ^[0-9]+$ ]] \
            && [ "$current_bytes" -ge "$file_bytes" ]; then
            echo $(((current_bytes - file_bytes) / 1024 / 1024))
            return 0
        fi
    fi
    # cgroup v1 回退: usage_in_bytes - total_cache (页缓存)。
    if [ -r /sys/fs/cgroup/memory/memory.usage_in_bytes ] \
        && [ -r /sys/fs/cgroup/memory/memory.stat ]; then
        local usage_bytes=0 cache_bytes=0
        usage_bytes=$(cat /sys/fs/cgroup/memory/memory.usage_in_bytes 2>/dev/null)
        cache_bytes=$(awk '/^total_cache/{print $2; exit}' /sys/fs/cgroup/memory/memory.stat 2>/dev/null)
        if [[ "$usage_bytes" =~ ^[0-9]+$ ]] && [[ "$cache_bytes" =~ ^[0-9]+$ ]] \
            && [ "$usage_bytes" -ge "$cache_bytes" ]; then
            echo $(((usage_bytes - cache_bytes) / 1024 / 1024))
            return 0
        fi
    fi
    # 最后回退: 旧口径 memory.current / usage_in_bytes / MemTotal-MemAvailable。
    local bytes=""
    if [ -r /sys/fs/cgroup/memory.current ]; then
        bytes=$(cat /sys/fs/cgroup/memory.current 2>/dev/null)
        [[ "$bytes" =~ ^[0-9]+$ ]] && { echo $((bytes / 1024 / 1024)); return 0; }
    fi
    if [ -r /sys/fs/cgroup/memory/memory.usage_in_bytes ]; then
        bytes=$(cat /sys/fs/cgroup/memory/memory.usage_in_bytes 2>/dev/null)
        [[ "$bytes" =~ ^[0-9]+$ ]] && { echo $((bytes / 1024 / 1024)); return 0; }
    fi
    local mem_total=0 mem_avail=0
    mem_total=$(awk '/^MemTotal:/{print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null)
    mem_avail=$(awk '/^MemAvailable:/{print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null)
    if [ "$mem_total" -gt 0 ] && [ "$mem_avail" -ge 0 ]; then
        echo $((mem_total - mem_avail))
    else
        echo 0
    fi
}

_memwatch_singbox_rss_mb() {
    local total_rss=0 proc_dir comm rss=0
    for proc_dir in /proc/[0-9]*; do
        [ -r "$proc_dir/comm" ] || continue
        IFS= read -r comm < "$proc_dir/comm" 2>/dev/null || continue
        [ "$comm" = "sing-box" ] || continue
        [ -r "$proc_dir/cmdline" ] || continue
        tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null | grep -Fq "$SINGBOX_BIN" || continue
        rss=$(awk '/^VmRSS:/{print int($2 / 1024); exit}' "$proc_dir/status" 2>/dev/null)
        [[ "$rss" =~ ^[0-9]+$ ]] && total_rss=$((total_rss + rss))
    done
    echo "$total_rss"
}

_memwatch() {
    local threshold total_mb used_mb pct sb_rss state_file lock_file
    threshold="$(_memwatch_threshold)"
    mkdir -p "$RUNTIME_DIR" 2>/dev/null || return 0
    chmod 700 "$RUNTIME_DIR" 2>/dev/null || true
    lock_file="${RUNTIME_DIR}/memwatch.lock"
    state_file="${RUNTIME_DIR}/memwatch-over-threshold"
    exec 8>"$lock_file" 2>/dev/null || return 0
    if command -v flock >/dev/null 2>&1; then
        flock -n 8 2>/dev/null || { exec 8>&-; return 0; }
    fi
    # 没有 flock 的机器不静默退出, 只失去并发互斥, 状态文件仍能防重复重启。
    total_mb=$(_memwatch_total_mb)
    used_mb=$(_memwatch_used_mb)
    sb_rss=$(_memwatch_singbox_rss_mb)
    [ "$total_mb" -gt 0 ] || { exec 8>&-; return 0; }
    pct=$((used_mb * 100 / total_mb))
    if [ "$pct" -lt "$threshold" ]; then
        rm -f -- "$state_file"
        exec 8>&-
        return 0
    fi
    # 第一次超标只记状态, 下次仍超标才认定持续占用, 不为一次突发断线。
    if [ ! -f "$state_file" ]; then
        printf '%s pct=%s used=%sMB total=%sMB singbox=%sMB\n' "$(date '+%F %T' 2>/dev/null)" "$pct" "$used_mb" "$total_mb" "$sb_rss" > "$state_file" 2>/dev/null || true
        logger "sing-box-memwatch: 内存已用 ${pct}% (${used_mb}MB/${total_mb}MB), sing-box ${sb_rss}MB, 超过 ${threshold}% 一次, 下次仍超标才重启" 2>/dev/null || true
        exec 8>&-
        return 0
    fi
    # 第二次超标但 sing-box 不是主因时跳过并清状态, 避免每分钟空重启。
    if [ "$sb_rss" -lt 20 ] && [ "$used_mb" -gt 0 ] && [ $((sb_rss * 100 / used_mb)) -lt 30 ]; then
        logger "sing-box-memwatch: 内存已用 ${pct}% 但 sing-box 仅 ${sb_rss}MB, 不是主因, 跳过重启" 2>/dev/null || true
        rm -f -- "$state_file"
        exec 8>&-
        return 0
    fi
    # 主脚本正在改配置（持 .singboxlite.lock）时跳过本轮重启，状态文件留着下次再判。
    if command -v flock >/dev/null 2>&1 && exec 9>"${SINGBOX_DIR}/.singboxlite.lock" 2>/dev/null; then
        if flock -n 9 2>/dev/null; then
            exec 9>&-
        else
            logger "sing-box-memwatch: 检测到配置锁被占用，延后重启" 2>/dev/null || true
            exec 9>&- 8>&-
            return 0
        fi
    fi
    logger "sing-box-memwatch: 内存已用 ${pct}% (${used_mb}MB/${total_mb}MB), sing-box ${sb_rss}MB, 连续两次超标, sync 后重启 sing-box 释放" 2>/dev/null || true
    sync 2>/dev/null || true
    rm -f -- "$state_file"
    _manage_service restart >/dev/null 2>&1 || logger "sing-box-memwatch: 重启 sing-box 失败" 2>/dev/null || true
    exec 8>&- 2>/dev/null || true
}

_enable_memwatch() {
    local interval="* * * * *"
    # 64MB 机器 5 分钟一查, 判据是机器总量而非 GOMEMLIMIT (64M 档上它会被调到 40MiB)。
    [ "$(_memwatch_total_mb)" -le 64 ] && interval="*/5 * * * *"
    local job="${interval} bash ${SELF_SCRIPT_PATH} memwatch >/dev/null 2>&1"
    _ensure_cron_daemon || return 1
    if crontab -l 2>/dev/null | grep -Fq "bash ${SELF_SCRIPT_PATH} memwatch"; then
        return 0
    fi
    if (crontab -l 2>/dev/null; echo "$job") | crontab -; then
        _success "内存释放守护已启用 (按 ${interval} 检查, 超过 $(_memwatch_threshold)% 连续两次超标重启 sing-box)"
        return 0
    fi
    _error "添加内存守护 Crontab 失败"
    return 1
}

_disable_memwatch() {
    local job="bash ${SELF_SCRIPT_PATH} memwatch"
    if crontab -l 2>/dev/null | grep -Fq "$job"; then
        crontab -l 2>/dev/null | grep -Fv "$job" | crontab -
    fi
}


_sync_argo_early_data() {
    local config_updated=false
    local links_updated=false
    local yaml_updated=false

    export WS_ED="$WS_EARLY_DATA_SIZE"
    export WS_EDH="$WS_EARLY_DATA_HEADER"

    if [ -s "$CONFIG_FILE" ] && jq -e 'any(.inbounds[]?; ((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws") and (((.transport.max_early_data // 0) != (env.WS_ED | tonumber)) or ((.transport.early_data_header_name // "") != env.WS_EDH))))' "$CONFIG_FILE" >/dev/null 2>&1; then
        _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws")) | .transport.max_early_data) = (env.WS_ED | tonumber) | (.inbounds[] | select((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws")) | .transport.early_data_header_name) = env.WS_EDH' || return 1
        config_updated=true
    fi

    if [ -s "$ARGO_METADATA_FILE" ]; then
        while IFS=$'\t' read -r tag protocol name domain uuid password path share_link; do
            [ -z "$tag" ] && continue
            [[ "$protocol" != "vless-ws" && "$protocol" != "vless-ws-enc" && "$protocol" != "trojan-ws" ]] && continue
            [[ -z "$domain" || "$domain" == "null" ]] && continue

            if [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ] && [ -n "$name" ] && [ "$name" != "null" ]; then
                export PROXY_NAME="$name"
                local yaml_needs_update
                yaml_needs_update=$(${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME) and .network == "ws" and (((.["ws-opts"]["max-early-data"] // "") | tostring) != strenv(WS_ED) or (.["ws-opts"]["early-data-header-name"] // "") != strenv(WS_EDH))) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
                if [ -n "$yaml_needs_update" ] && [ "$yaml_needs_update" != "null" ]; then
                    _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(PROXY_NAME) and .network == "ws") | .["ws-opts"]["max-early-data"]) = (env(WS_ED) | tonumber) | (.proxies[] | select(.name == strenv(PROXY_NAME) and .network == "ws") | .["ws-opts"]["early-data-header-name"]) = strenv(WS_EDH)' >/dev/null 2>&1 && yaml_updated=true
                fi
            fi

            if [[ "$share_link" == *"ed%3D${WS_EARLY_DATA_SIZE}"* || "$share_link" == *"ed=${WS_EARLY_DATA_SIZE}"* ]]; then
                continue
            fi

            if [[ "$protocol" == "vless-ws-enc" && -n "$uuid" && "$uuid" != "null" ]]; then
                local _enc=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$ARGO_METADATA_FILE")
                _show_node_link "vless-ws-enc-argo" "$name" "$domain" "443" "$tag" "$uuid" "$path" "$_enc" >/dev/null
                links_updated=true
            fi
        done < <(jq -r 'to_entries[] | [.key, (.value.protocol // "vless-ws"), (.value.name // ""), (.value.domain // ""), (.value.uuid // ""), (.value.password // ""), (.value.path // "/"), (.value.share_link // "")] | @tsv' "$ARGO_METADATA_FILE" 2>/dev/null)
    fi

    if [ "$config_updated" = true ]; then
        _info "已为既有 Argo WS 节点补齐 Early Data 配置，正在重启 sing-box..."
        _manage_service restart
    elif [ "$links_updated" = true ] || [ "$yaml_updated" = true ]; then
        _info "已同步既有 Argo WS 节点的 Early Data 客户端配置。"
    fi
}


# --- 服务与配置管理 ---

_create_systemd_service() {
    local mem_limit_mb=$(_get_mem_limit)
    local gogc_line=""
    [ -n "$(_get_gogc)" ] && gogc_line="Environment=GOGC=$(_get_gogc)"

    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
Environment="GOMEMLIMIT=${mem_limit_mb}MiB"
${gogc_line}
ExecStart=${SINGBOX_BIN} run -c ${CONFIG_FILE} -c ${SINGBOX_DIR}/relay.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$SERVICE_FILE" 2>/dev/null || true
}

_create_openrc_service() {
    # 确保日志文件存在
    touch "${LOG_FILE}"
    local mem_limit_mb=$(_get_mem_limit)
    local gogc_line=""
    [ -n "$(_get_gogc)" ] && gogc_line="export GOGC=$(_get_gogc)"

    cat > "$SERVICE_FILE" <<EOF
#!/sbin/openrc-run

description="sing-box service"
export GOMEMLIMIT="${mem_limit_mb}MiB"
${gogc_line}
command="${SINGBOX_BIN}"
command_args="run -c ${CONFIG_FILE} -c ${SINGBOX_DIR}/relay.json"
# 使用 supervise-daemon 实现守护和重启
supervisor="supervise-daemon"
respawn_delay=3
respawn_max=0

pidfile="${PID_FILE}"
# supervise-daemon 自动重定向 stdout/stderr 需 openrc 版本支持, 否则日志不落文件但服务正常。
output_log="${LOG_FILE}"
error_log="${LOG_FILE}"

start_pre() {
    checkpath -d -m 0700 ${RUNTIME_DIR}
}

depend() {
    need net
    after firewall
}
EOF
    chmod 755 "$SERVICE_FILE"
}

_create_service_files() {

    _info "正在创建 ${INIT_SYSTEM} 服务文件..."
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        _create_systemd_service
        systemctl daemon-reload
        systemctl enable sing-box
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        touch "$LOG_FILE"
        _create_openrc_service
        rc-update add sing-box default
    elif [ "$INIT_SYSTEM" == "direct" ]; then
        touch "$LOG_FILE"
        _info "当前容器没有 systemd/openrc，将使用 direct 后台模式管理 sing-box。"
        return 0
    fi
    _success "${INIT_SYSTEM} 服务创建并启用成功。"
}

# 每 48 小时清空一次本脚本产生的运行日志，避免小磁盘被持续写满。
_cleanup_runtime_logs() {
    local state_file="${SINGBOX_DIR}/.last_log_cleanup"
    local now last
    now=$(date +%s 2>/dev/null) || return 1
    last=$(cat "$state_file" 2>/dev/null)

    # 首次启用时立即清理一次，先释放可能已经被占满的磁盘空间。
    if ! [[ "$last" =~ ^[0-9]+$ ]]; then
        last=0
    fi
    [ $((now - last)) -lt 172800 ] && return 0

    local log
    for log in "$LOG_FILE" /var/log/xray.log; do
        [ -f "$log" ] && : > "$log"
    done
    printf '%s\n' "$now" > "$state_file"
}

_setup_log_cleanup() {
    command -v crontab >/dev/null 2>&1 || {
        _warning "未找到 crontab，无法启用每 2 天自动清理日志。"
        return 1
    }

    local tag="# sing-box-log-cleanup"
    local job="17 * * * * bash ${SELF_SCRIPT_PATH} cleanup-logs >/dev/null 2>&1 ${tag}"
    local current
    current=$(crontab -l 2>/dev/null || true)
    if ! printf '%s\n' "$current" | grep -Fq "$tag"; then
        { printf '%s\n' "$current"; printf '%s\n' "$job"; } | sed '/^$/d' | crontab - || return 1
    fi
    _cleanup_runtime_logs
}

_remove_log_cleanup() {
    local tag="# sing-box-log-cleanup"
    if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -Fq "$tag"; then
        crontab -l 2>/dev/null | grep -Fv "$tag" | crontab -
    fi
    rm -f "${SINGBOX_DIR}/.last_log_cleanup"
}


# 注意: _manage_service 已在上方定义，此处不再重复定义

_view_log() {
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        _info "按 Ctrl+C 退出日志查看。"
        journalctl -u sing-box -f --no-pager
    else # 适用于 openrc 和 direct 模式
        if [ ! -f "$LOG_FILE" ]; then
            _warning "日志文件 ${LOG_FILE} 不存在。"
            return
        fi
        _info "按 Ctrl+C 退出日志查看 (日志文件: ${LOG_FILE})。"
        tail -f "$LOG_FILE"
    fi
}

_remove_scheduled_restart_components() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now sing-box-restart.timer >/dev/null 2>&1 || true
    fi
    if command -v rc-service >/dev/null 2>&1; then
        rc-service sing-box-timer stop >/dev/null 2>&1 || true
    fi
    if command -v rc-update >/dev/null 2>&1; then
        rc-update del sing-box-timer default >/dev/null 2>&1 || true
    fi

    rm -f /etc/systemd/system/sing-box-restart.timer \
        /etc/systemd/system/sing-box-restart.service \
        /etc/init.d/sing-box-timer /usr/local/bin/sb-timer.sh

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed sing-box-restart.service sing-box-restart.timer >/dev/null 2>&1 || true
    fi
}

_uninstall() {
    _warning "！！！警告！！！"
    _warning "本操作将停止并禁用 [主脚本] 服务 (sing-box)，"
    _warning "删除所有相关文件 (包括二进制、组件脚本、别名及配置文件)。"

    echo ""
    echo "即将删除以下内容："
    echo -e "  ${RED}-${NC} 主配置与脚本目录: ${SINGBOX_DIR}"
    echo -e "  ${RED}-${NC} sing-box 二进制: ${SINGBOX_BIN}"
    echo -e "  ${RED}-${NC} yq 二进制: ${YQ_BINARY}"
    echo -e "  ${RED}-${NC} wgcf 二进制: ${WGCF_BIN}"
    [ -f "/usr/local/bin/xray" ] && echo -e "  ${RED}-${NC} Xray 核心及配置: /usr/local/etc/xray/"
    echo -e "  ${RED}-${NC} 系统别名: /usr/local/bin/sb"
    echo -e "  ${RED}-${NC} 管理脚本: ${SELF_SCRIPT_PATH}"
    echo ""

    read -r -p "$(echo -e ${YELLOW}"确定要执行卸载吗? (y/N): "${NC})" confirm_main
    [[ "$confirm_main" != "y" && "$confirm_main" != "Y" ]] && _info "卸载已取消。" && return

    _disable_memwatch 2>/dev/null || true

    # 2. 停止主服务，并清理服务定义与定时重启组件。
    _manage_service "stop" >/dev/null 2>&1 || true
    _remove_scheduled_restart_components
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        systemctl disable --now sing-box >/dev/null 2>&1 || true
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        rc-service sing-box stop >/dev/null 2>&1 || true
        rc-update del sing-box default >/dev/null 2>&1 || true
    fi
    rm -f /etc/systemd/system/sing-box.service /etc/init.d/sing-box "$PID_FILE"
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed sing-box.service >/dev/null 2>&1 || true
    fi

    # 3. 仍在配置和元数据存在时清理 cron 与 nftables 状态。
    _info "正在清理运行规则与配置文件..."
    _remove_log_cleanup
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ ! -f "$pf_meta" ] && pf_meta="${SINGBOX_DIR}/pf_metadata.json"
    if [ -f "$pf_meta" ] && command -v jq &>/dev/null; then
        if crontab -l 2>/dev/null | grep -qF "# pf-dns-auto-refresh"; then
            crontab -l 2>/dev/null | grep -vF "# pf-dns-auto-refresh" | crontab -
        fi
    fi
    _remove_nftables_rules


    # 4. 即使核心文件已部分丢失，也清理残留的 Xray 服务与状态。
    if [ -f "/usr/local/bin/xray" ] || [ -d "/usr/local/etc/xray" ] \
        || [ -f /etc/systemd/system/xray.service ] || [ -f /etc/init.d/xray ]; then
        _info "正在清理 Xray 核心..."
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now xray >/dev/null 2>&1 || true
    fi
    if command -v rc-service >/dev/null 2>&1; then rc-service xray stop >/dev/null 2>&1 || true; fi
    if command -v rc-update >/dev/null 2>&1; then rc-update del xray default >/dev/null 2>&1 || true; fi
    rm -f /etc/systemd/system/xray.service /etc/init.d/xray /usr/local/bin/xray "$XRAY_PID_FILE"
    rm -rf /usr/local/etc/xray
    rm -f /var/log/xray.log
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed xray.service >/dev/null 2>&1 || true
    fi

    rm -rf "${SINGBOX_DIR}"
    rm -f "${LOG_FILE}"

    # 5. 清理组件脚本与别名 (双重清理，防止目录合并后的物理残留)
    _info "正在清理周边环境..."
    rm -f "${SINGBOX_DIR}/parser.sh" "${SINGBOX_DIR}/advanced_relay.sh" "${SINGBOX_DIR}/xray_manager.sh"
    rm -f "${SCRIPT_DIR}/parser.sh" "${SCRIPT_DIR}/advanced_relay.sh" "${SCRIPT_DIR}/xray_manager.sh"
    rm -f "/usr/local/bin/sb"

    # 6. 处理主程序 (考虑与线路机共用)
    local relay_script="/root/relay-install.sh"
    rm -f "${WGCF_BIN}"
    if [ -f "$relay_script" ]; then
        _warn "检测到 [线路机] 脚本存在，为保持其运行，将 [保留] sing-box 主程序。"
    else
        _info "正在删除 sing-box 主程序..."
        rm -f "${SINGBOX_BIN}" "${YQ_BINARY}"
    fi

    rmdir "$RUNTIME_DIR" >/dev/null 2>&1 || true

    _success "清理完成。脚本已自毁。再见！"
    [ -f "${SELF_SCRIPT_PATH}" ] && rm -f "${SELF_SCRIPT_PATH}"
    exit 0
}

_initialize_config_files() {
    mkdir -p ${SINGBOX_DIR}
    if [ ! -s "$CONFIG_FILE" ]; then
        # 初始化包含完整 dns 配置和路由策略的基础文件，以支持中转第三方域名节点
        cat > "$CONFIG_FILE" << 'EOF'
{
  "ntp": {
    "enabled": true,
    "server": "time.apple.com",
    "server_port": 123,
    "interval": "1m",
    "write_to_system": false,
    "connect_timeout": "3s"
  },
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local",
        "prefer_go": true
      }
    ],
    "final": "dns-local",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [],
    "final": "direct",
    "default_domain_resolver": {
      "server": "dns-local",
      "strategy": "prefer_ipv4"
    }
  }
}
EOF
    fi
    [ -s "$METADATA_FILE" ] || echo "{}" > "$METADATA_FILE"

    # relay.json 须在服务启动前物理存在, 否则 sing-box 会 Fatal 退出。
    local RELAY_JSON="${SINGBOX_DIR}/relay.json"
    if [ ! -s "$RELAY_JSON" ]; then
        echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$RELAY_JSON"
        _info "已初始化中转配置文件: $RELAY_JSON"
    fi
    if [ ! -s "$CLASH_YAML_FILE" ]; then
        _info "正在创建全新的 clash.yaml 配置文件..."
        cat > "$CLASH_YAML_FILE" << 'EOF'
port: 7890
socks-port: 7891
mixed-port: 7892
allow-lan: false
bind-address: '*'
mode: rule
log-level: info
ipv6: true
find-process-mode: strict
external-controller: '127.0.0.1:9090'
profile:
  store-selected: true
  store-fake-ip: true
unified-delay: true
tcp-concurrent: true
ntp:
  enable: true
  write-to-system: false
  server: ntp.aliyun.com
  port: 123
  interval: 30
dns:
  enable: true
  respect-rules: true
  use-system-hosts: true
  prefer-h3: false
  listen: '0.0.0.0:1053'
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: true
  fake-ip-filter:
    - +.lan
    - +.local
    - localhost.ptlogin2.qq.com
    - +.msftconnecttest.com
    - +.msftncsi.com
  nameserver:
    - 1.1.1.1
    - 8.8.8.8
    - 'https://1.1.1.1/dns-query'
    - 'https://dns.quad9.net/dns-query'
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fallback:
    - 'https://1.0.0.1/dns-query'
    - 'https://9.9.9.10/dns-query'
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
tun:
  enable: true
  stack: system
  auto-route: true
  auto-detect-interface: true
  strict-route: false
  dns-hijack:
    - 'any:53'
  device: SakuraiTunnel
  endpoint-independent-nat: true
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies: []
rules:
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
EOF
    fi
}

_init_relay_config() {
    # 确保中转配置文件存在 (隔离配置)
    if [ ! -s "$RELAY_CONFIG_FILE" ]; then
        _ensure_relay_config || return 1
        _info "已初始化中转配置文件"
    fi
}


_check_and_fix_dns() {
    # 清掉会引起出站路由死循环的 auto_detect_interface, local DNS 避开 systemd-resolved D-Bus。
    if [ ! -f "$CONFIG_FILE" ]; then return; fi

    local has_dns legacy_dns has_auto_detect dns_strategy has_default_resolver local_dns_needs_prefer_go
    has_dns=$(jq 'has("dns")' "$CONFIG_FILE" 2>/dev/null)
    legacy_dns=$(jq 'any(.dns.servers[]?; has("address") or ((.type // "") == "")) or any(.dns.rules[]?; has("outbound"))' "$CONFIG_FILE" 2>/dev/null)
    has_auto_detect=$(jq 'try .route.auto_detect_interface catch false' "$CONFIG_FILE" 2>/dev/null)
    dns_strategy=$(jq -r '.dns.strategy // ""' "$CONFIG_FILE" 2>/dev/null)
    has_default_resolver=$(jq '(.route.default_domain_resolver // null) != null' "$CONFIG_FILE" 2>/dev/null)
    local_dns_needs_prefer_go=$(jq 'any(.dns.servers[]?; ((.type // "") == "local") and ((.prefer_go // false) != true))' "$CONFIG_FILE" 2>/dev/null)
    local needs_restart=false

    if [ "$has_dns" == "false" ] || [ "$legacy_dns" == "true" ] || [ "$has_auto_detect" == "true" ] || [ -z "$dns_strategy" ] || [ "$has_default_resolver" != "true" ] || [ "$local_dns_needs_prefer_go" == "true" ]; then
        _warn "检测到 DNS/路由配置需要兼容性修复，正在自动处理..."

        local backup_file
        backup_file=$(mktemp "${CONFIG_FILE}.dnsfix.backup.XXXXXX") || return 1
        cp -p "$CONFIG_FILE" "$backup_file" || { rm -f "$backup_file"; return 1; }
        local legacy_address="local" new_dns replace_dns="false"
        if [ "$legacy_dns" = "true" ]; then
            legacy_address=$(jq -r '.dns.servers[0].address // "local"' "$CONFIG_FILE" 2>/dev/null)
            replace_dns="true"
        elif [ "$has_dns" = "false" ]; then
            replace_dns="true"
        fi
        case "$dns_strategy" in prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only) ;; *) dns_strategy="prefer_ipv4" ;; esac
        new_dns=$(_build_dns_config_json "$legacy_address" "$dns_strategy") || {
            _error "无法迁移旧 DNS 地址：${legacy_address}"
            rm -f "$backup_file"
            return 1
        }
        if _atomic_modify_json "$CONFIG_FILE" '
            if $replace_dns then .dns = $dns else . end
            | .dns.servers |= map(if ((.type // "") == "local") then . + {prefer_go:true} else . end)
            | .route = (.route // {"rules":[]})
            | .route.default_domain_resolver = {"server": (.dns.final // .dns.servers[0].tag // "dns-local"), "strategy": $strategy}
            | del(.route.auto_detect_interface)
        ' --argjson replace_dns "$replace_dns" --argjson dns "$new_dns" --arg strategy "$dns_strategy"; then
            local check_result
            if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
                _error "DNS 热修复未通过组合配置校验，已回滚："
                echo "$check_result"
                mv -f "$backup_file" "$CONFIG_FILE"
                return 1
            fi
            rm -f "$backup_file"
            _success "DNS 与路由参数热修复完成！"
            needs_restart=true
        else
            _error "高级修复应用失败，已恢复原配置。"
            mv -f "$backup_file" "$CONFIG_FILE"
        fi
    fi

    if [ -f "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ]; then
        local clash_ipv6=$(${YQ_BINARY} eval '.ipv6 // false' "$CLASH_YAML_FILE" 2>/dev/null)
        local clash_dns_ipv6=$(${YQ_BINARY} eval '.dns.ipv6 // false' "$CLASH_YAML_FILE" 2>/dev/null)
        if [ "$clash_ipv6" != "true" ] || [ "$clash_dns_ipv6" != "true" ]; then
            if _atomic_modify_yaml "$CLASH_YAML_FILE" '.ipv6 = true | .dns.ipv6 = true' >/dev/null 2>&1; then
                _success "已开启 clash.yaml 的 IPv6 与 DNS IPv6 支持。"
            else
                _warn "clash.yaml IPv6 自动修复失败，请手动检查 YAML 格式。"
            fi
        fi
    fi

    if [ "$needs_restart" == "true" ]; then
        return 0
    fi
    return 1
}

_generate_self_signed_cert() {
    local domain="$1"
    local cert_path="$2"
    local key_path="$3"

    _info "正在为 ${domain} 生成支持 SAN 的高级自签名证书..."

    # 创建临时配置文件用于生成 SAN
    local openssl_config=$(mktemp)
    cat > "$openssl_config" <<EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no
[req_distinguished_name]
CN = ${domain}
[v3_req]
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = ${domain}
DNS.2 = *.${domain}
EOF

    # 使用 RSA 2048 生成证书 (CF 回源兼容性更佳)
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
        -keyout "$key_path" -out "$cert_path" \
        -config "$openssl_config" >/dev/null 2>&1

    local status=$?
    rm -f "$openssl_config"

    if [ $status -ne 0 ]; then
        _error "为 ${domain} 生成证书失败！"
        rm -f "$cert_path" "$key_path"
        return 1
    fi
    _success "证书 ${cert_path} (含 SAN) 已成功生成。"
    return 0
}


# 参数: $1=协议类型, $2=节点名称, $3=服务器IP(用于链接), $4=端口, $5=节点TAG, 其他参数根据协议不同
_show_node_link() {
    local type="$1"
    local name="$2"
    local link_ip="$3"
    local port="$4"
    local tag="$5"
    local metadata_ip="$link_ip"
    metadata_ip="${metadata_ip#[}"
    metadata_ip="${metadata_ip%]}"
    # [关键修复] 处理 IPv6 括号包裹逻辑
    if [[ "$link_ip" == *":"* ]] && [[ "$link_ip" != "["* ]]; then
        link_ip="[${link_ip}]"
    fi

    shift 5

    local url=""

    case "$type" in
        "vless-reality")
            # 参数: uuid, sni, public_key, short_id, flow
            local uuid="$1" pk="$3" sid="$4" flow="${5:-xtls-rprx-vision}"
            # 对 SNI 执行终极保底与净化
            local sni=$(echo "$2" | xargs)
            [[ -z "$sni" ]] && sni="$DEFAULT_SNI"

            url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=none&pbk=$(_url_encode "${pk}")&fp=chrome&type=tcp&flow=${flow}&sni=${sni}&sid=${sid}#$(_url_encode "$name")"
            ;;
        "vless-enc-tcp")
            # 参数: uuid, enc_key, flow
            local uuid="$1" enc_key="$2" flow="${3:-xtls-rprx-vision}"
            url="vless://${uuid}@${link_ip}:${port}?encryption=${enc_key}&flow=${flow}&type=tcp#$(_url_encode "$name")"
            ;;
        "vless-xhttp-reality-enc")
            # 参数: uuid, sni, public_key, short_id, xhttp_path, enc_key
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" pk="$3" sid="$4" xhttp_path="$5" enc_key="$6"
            url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&pbk=$(_url_encode "${pk}")&fp=chrome&sni=${sni}&sid=${sid}&path=$(_url_encode "$xhttp_path")&x_padding_bytes=100-1000#$(_url_encode "$name")"
            ;;
        "vless-xhttp-enc-tls")
            # 参数: uuid, sni, xhttp_path, skip_verify, cert_path, enc_key
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" xhttp_path="$3" skip_verify="$4" cert_path="$5" enc_key="$6"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&alpn=h2&host=${sni}&path=$(_url_encode "$xhttp_path")&x_padding_bytes=100-1000&sni=${sni}&ech=${CDN_ECH}${insecure_param}#$(_url_encode "$name")"
            ;;
        "vless-xhttp-enc")
            # 参数: uuid, host, xhttp_path, enc_key
            local uuid="$1" host="${2:-$DEFAULT_SNI}" xhttp_path="$3" enc_key="$4"
            url="vless://${uuid}@${link_ip}:443?security=tls&alpn=h2&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&host=${host}&sni=${host}&path=$(_url_encode "$xhttp_path")&x_padding_bytes=100-1000#$(_url_encode "$name")"
            ;;
        "vless-xhttp-argo")
            # Argo 专用: uuid, path, enc_key
            local uuid="$1" xhttp_path="$2" enc_key="$3"
            url="vless://${uuid}@${link_ip}:443?encryption=${enc_key}&flow=xtls-rprx-vision&security=tls&alpn=h2&type=xhttp&mode=stream-one&host=${link_ip}&path=$(_url_encode "$xhttp_path")&x_padding_bytes=100-1000&sni=${link_ip}&ech=${CDN_ECH}#$(_url_encode "$name")"
            ;;
        "vless-ws-enc-argo")
            # Argo 专用: uuid, path, enc_key
            local uuid="$1" ws_path="$2" enc_key="$3"
            local ed_path=$(_ws_path_with_early_data "$ws_path")
            url="vless://${uuid}@${link_ip}:443?encryption=${enc_key}&flow=xtls-rprx-vision&security=tls&type=ws&host=${link_ip}&path=$(_url_encode "$ed_path")&sni=${link_ip}&ech=${CDN_ECH}#$(_url_encode "$name")"
            ;;
        "hysteria2")
            # 参数: password, sni, obfs_password(可选), port_hopping(可选)
            local password="$1" sni="${2:-$DEFAULT_SNI}" obfs_password="$3" port_hopping="$4"
            local obfs_param=""; [[ -n "$obfs_password" ]] && obfs_param="&obfs=salamander&obfs-password=$(_url_encode "${obfs_password}")"
            local hop_param=""; [[ -n "$port_hopping" ]] && hop_param="&mport=${port_hopping}&ports=${port_hopping}"
            local cert_path="${SINGBOX_DIR}/${tag}.pem"
            local pin_param=""
            local cert_pcs=$(_cert_sha256_hex "$cert_path")
            [ -n "$cert_pcs" ] && pin_param="&pinSHA256=${cert_pcs}"
            url="hysteria2://$(_url_encode "$password")@${link_ip}:${port}?sni=${sni}&insecure=1${obfs_param}${hop_param}${pin_param}#$(_url_encode "$name")"
            ;;
        "tuic")
            # 参数: uuid, password, sni
            local uuid="$1" password="$2" sni="${3:-$DEFAULT_SNI}"
            url="tuic://${uuid}:$(_url_encode "$password")@${link_ip}:${port}?sni=${sni}&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#$(_url_encode "$name")"
            ;;
        "shadowsocks")
            # 参数: method, password
            local method="$1" password="$2"
            local userinfo=$(_ss_base64_encode "${method}:${password}")
            url="ss://${userinfo}@${link_ip}:${port}#$(_url_encode "$name")"
            ;;
        "shadowsocks-shadowtls")
            # 参数: method, pw, spw, sni
            local method="$1" pw="$2" spw="$3" sni="$4"
            url=""
            echo -e "${YELLOW}====== [客户端配置参考片段 (Clash Meta / Mihomo)] ======${NC}"
            echo -e "  - name: \"${name}\""
            echo -e "    type: ss"
            echo -e "    server: ${link_ip}"
            echo -e "    port: ${port}"
            echo -e "    cipher: ${method}"
            echo -e "    password: ${pw}"
            echo -e "    plugin: shadow-tls"
            echo -e "    plugin-opts:"
            echo -e "      host: ${sni}"
            echo -e "      password: ${spw}"
            echo -e "      version: 3"
            echo -e "${YELLOW}========================================================${NC}"
            echo -e "${CYAN}[提示] ShadowTLS 需要特定的客户端配置。${NC}"
            echo -e "${CYAN}您也可以直接打开本机位于 ${YELLOW}/usr/local/etc/sing-box/clash.yaml${CYAN} 的配置文件，${NC}"
            echo -e "${CYAN}找到对应节点的 YAML 代码块，并复制到您的客户端中使用！${NC}"
            ;;
        "vless-ws-tls")
            # 参数: uuid, sni, path, skip_verify, cert_path
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" ws_path="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="vless://${uuid}@${link_ip}:${port}?encryption=none&security=tls&sni=${sni}&type=ws&host=${sni}&path=$(_url_encode "$ws_path")${insecure_param}#$(_url_encode "$name")"
            ;;
        "vless-grpc-tls")
            # 参数: uuid, sni, service_name, skip_verify, cert_path
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" service_name="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="vless://${uuid}@${link_ip}:${port}?encryption=none&security=tls&sni=${sni}&type=grpc&serviceName=$(_url_encode "$service_name")${insecure_param}#$(_url_encode "$name")"
            ;;
        "vless-tcp")
            # 参数: uuid
            local uuid="$1"
            url="vless://${uuid}@${link_ip}:${port}?encryption=none&type=tcp#$(_url_encode "$name")"
            ;;
        "trojan-ws-tls")
            # 参数: password, sni, path, skip_verify, cert_path
            local password="$1" sni="${2:-$DEFAULT_SNI}" ws_path="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="trojan://$(_url_encode "$password")@${link_ip}:${port}?security=tls&sni=${sni}&type=ws&host=${sni}&path=$(_url_encode "$ws_path")${insecure_param}#$(_url_encode "$name")"
            ;;
        "anytls")
            # 参数: password, sni, skip_verify, cert_path
            local password="$1" sni="${2:-$DEFAULT_SNI}" skip_verify="$3" cert_path="$4"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="anytls://$(_url_encode "$password")@${link_ip}:${port}?sni=${sni}${insecure_param}#$(_url_encode "$name")"
            ;;
        "any-reality")
            # 参数: password, sni, public_key, short_id
            local password="$1" sni="${2:-$DEFAULT_SNI}" pk="$3" sid="$4"
            url="anytls://$(_url_encode "$password")@${link_ip}:${port}?security=reality&pbk=$(_url_encode "${pk}")&sni=${sni}&sid=${sid}#$(_url_encode "$name")"
            ;;
    esac

    if [ -n "$url" ]; then
        echo ""
        local clean_url=$(echo "$url" | sed 's/&insecure=1//g' | sed 's/&pcs=[a-fA-F0-9]*//g')
        if [ "$clean_url" != "$url" ] && [[ "$type" != "hysteria2" ]] && [[ "$type" != "tuic" ]] && [[ "$type" != "vless-reality" ]] && [[ "$type" != "vless-xhttp-reality-enc" ]]; then
            echo -e "${YELLOW}═══════════════ 🔗 直连分享链接 (含防劫持指纹) ═══════════════${NC}"
            echo -e "${CYAN}${url}${NC}"
            echo -e "${YELLOW}══════════════════════════════════════════════════════════════${NC}"
            echo ""
            echo -e "${YELLOW}═════════════ 🔗 CF优选专用链接 (纯净版，无指纹冲突) ═════════════${NC}"
            echo -e "${CYAN}${clean_url}${NC}"
            echo -e "${YELLOW}══════════════════════════════════════════════════════════════${NC}"
            echo -e "${CYAN}[提示] 如果您套用了 Cloudflare，请导入 ${YELLOW}CF优选专用链接${CYAN} 以避免握手失败！${NC}"
        else
            echo -e "${YELLOW}═══════════════════ 分享链接 ═══════════════════${NC}"
            echo -e "${CYAN}${url}${NC}"
            echo -e "${YELLOW}═════════════════════════════════════════════════${NC}"
        fi

        # [持久化] 将生成的链接存入元数据，防止查看时由于动态提取导致的 SNI 丢失
        if [ -n "$tag" ] && [ "$tag" != "null" ]; then
            if [[ "$tag" == argo-* ]]; then
                _atomic_modify_json "$ARGO_METADATA_FILE" '. + {($tag): ((.[$tag] // {}) + {share_link:$url, name:$name})}' \
                    --arg tag "$tag" --arg url "$url" --arg name "$name" || return 1
            else
                _atomic_modify_json "$METADATA_FILE" '
                    . + {($tag): ((.[$tag] // {}) + {
                        share_link:$url,
                        name:$name,
                        owner:"singbox-main",
                        variant:$variant,
                        clientServer:$server
                    } | if has("yaml") then . else .yaml = true end)}
                ' --arg tag "$tag" --arg url "$url" --arg name "$name" --arg variant "$type" --arg server "$metadata_ip" || return 1
            fi
        fi
    fi
    if [[ "$type" == "vless-xhttp-argo" || "$type" == "vless-ws-enc-argo" ]] && [ -n "$url" ]; then
        _sync_argo_domain_to_yaml "$name" "$metadata_ip"
    fi
    # SOCKS5 与 ShadowTLS 无通用单行分享链接, 仍存规范化元数据供修改节点用。
    if [ -n "$tag" ] && [ "$tag" != "null" ] && [[ "$tag" != argo-* ]] && [ -z "$url" ]; then
        _atomic_modify_json "$METADATA_FILE" '
            . + {($tag): ((.[$tag] // {}) + {
                name:$name,
                owner:"singbox-main",
                variant:$variant,
                clientServer:$server
            } | if has("yaml") then . else .yaml = true end)}
        ' --arg tag "$tag" --arg name "$name" --arg variant "$type" --arg server "$metadata_ip" || return 1
    fi
    return 0
}

_show_cdn_guidance() {
    local domain="$1"
    local port="$2"
    echo ""
    echo -e "${YELLOW}══════════════════ 🔧 如何开启 Cloudflare CDN 优选 ══════════════════${NC}"
    _info "如果您希望开启 CDN 并在之后使用优选域名/IP，请按照以下步骤配置："
    _info "1. ${CYAN}【CF 后台】${NC}将该域名的解析记录开启小黄云 (${ORANGE}Proxied${NC})。"
    _info "2. ${CYAN}【CF 后台】${NC}在 [SSL/TLS] 菜单中，将加密模式设为: ${GREEN}Full (完全)${NC}。"
    if [ "$port" != "443" ]; then
        _warn "3. 您的服务器监听的是 ${port} 端口。请在 [Rules] -> [Origin Rules] 中配置："
        _warn "   - 主机名 包含 \"${domain}\" -> 重写到端口: ${port}"
    else
        _info "3. 您的服务器已监听 443 端口，无需设置 Origin Rules。"
    fi
    _info "4. ${CYAN}【客户端】${NC}修改配置：地址改为优选域名/IP，端口改为 ${GREEN}443${NC}。"
    _info "   (注：Host/SNI 必须保持为您的域名 ${domain})"
    echo -e "${YELLOW}══════════════════════════════════════════════════════════════════════${NC}"
}


_add_vless_xhttp_reality_enc() {
    # 服务端 transport 不写 mode; 分享链接默认 stream-one, 客户端导入后仍可自行改。
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local server_name="$(_pick_random_default_sni)"
    local port="" name=""
    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        server_name=$(echo "${BATCH_SNI}" | xargs)
        [[ -z "$server_name" ]] && server_name="$(_pick_random_default_sni)"
        name="Batch-VLESS-XHTTP-REALITY-ENC-${port}"
        [ -z "$node_ip" ] && node_ip="$server_ip"
    else
        _info "--- VLESS (XHTTP + Reality + ENC + Vision) 直连设置向导 ---"
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        read -r -p "请输入伪装域名 (默认: ${server_name}): " camouflage_domain
        server_name=${camouflage_domain:-"$server_name"}
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        local default_name="VLESS-XHTTP-REALITY-ENC-${port}"
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi
    local xhttp_path=""
    if [ "$BATCH_MODE" != "true" ]; then
        read -r -p "请输入 XHTTP 路径 (回车则随机生成): " input_xhttp_path
        if [ -z "$input_xhttp_path" ]; then
            xhttp_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
            _info "已为您生成随机 XHTTP 路径: ${xhttp_path}"
        else
            xhttp_path="$input_xhttp_path"
            [[ ! "$xhttp_path" == /* ]] && xhttp_path="/${xhttp_path}"
        fi
    else
        xhttp_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
    fi
    local uuid=$(${SINGBOX_BIN} generate uuid)
    local keypair=$(${SINGBOX_BIN} generate reality-keypair)
    local private_key=$(echo "$keypair" | awk '/PrivateKey/ {print $2}')
    local public_key=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
    if { [ -z "$private_key" ] || [ -z "$public_key" ]; } && command -v openssl &>/dev/null; then
        local raw_priv
        raw_priv=$(openssl genpkey -algorithm X25519 2>/dev/null)
        if [ -n "$raw_priv" ]; then
            private_key=$(echo "$raw_priv" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
            public_key=$(echo "$raw_priv" | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
        fi
    fi
    [ -n "$private_key" ] && [ -n "$public_key" ] || { _error "Reality 密钥生成失败！"; return 1; }
    local short_id=$(${SINGBOX_BIN} generate rand --hex 8)
    local server_decryption="" client_encryption=""
    _gen_vless_enc_keys "$private_key" "$public_key" || return 1
    local tag="vless-xhttp-reality-in-${port}"
    node_ip=$(_normalize_client_server "$node_ip")
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"
    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg sn "$server_name" --arg pk "$private_key" --arg sid "$short_id" --arg dec "$server_decryption" --arg xp "$xhttp_path" \
        '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":"xtls-rprx-vision"}],"decryption":$dec,"tls":{"enabled":true,"server_name":$sn,"reality":{"enabled":true,"handshake":{"server":$sn,"server_port":443},"private_key":$pk,"short_id":[$sid]}},"transport":{"type":"xhttp","path":$xp,"x_padding_bytes":"100-1000"}}')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1
    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg u "$uuid" --arg sn "$server_name" --arg pbk "$public_key" --arg sid "$short_id" --arg enc "$client_encryption" --arg xp "$xhttp_path" \
        '{"name":$n,"type":"vless","server":$s,"port":($p|tonumber),"uuid":$u,"tls":true,"network":"xhttp","flow":"xtls-rprx-vision","encryption":$enc,"servername":$sn,"client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid},"xhttp-opts":{"path":$xp,"headers":{"Host":$sn}}}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    local meta_json=$(jq -n --arg n "$name" --arg sn "$server_name" --arg enc "$client_encryption" --arg dec "$server_decryption" --arg pk "$public_key" --arg sk "$private_key" --arg sid "$short_id" \
        '{name:$n, server_name:$sn, encryption:$enc, decryption:$dec, publicKey:$pk, privateKey:$sk, shortId:$sid, yaml:true}')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1
    _success "VLESS (XHTTP + Reality + ENC + Vision) 直连节点 [${name}] 添加成功!"
    _info "分享链接默认 mode=stream-one; 服务端未限定 mode, 客户端导入后仍可自行改成 packet-up / stream-up。"
    _show_node_link "vless-xhttp-reality-enc" "$name" "$link_ip" "$port" "$tag" "$uuid" "$server_name" "$public_key" "$short_id" "$xhttp_path" "$client_encryption" || return 1
}

_add_vless_xhttp_enc_tls() {
    # 客户端只认 CF 443 证书, skip-cert-verify 恒为 false; 服务端无 mode, 链接默认 stream-one。
    local camouflage_domain=""
    local port=""
    local client_server_addr=""
    _info "--- VLESS (XHTTP + TLS + ENC + Vision) 过 CDN 设置向导 ---"
    _info "本协议仅用于 Cloudflare CDN: 客户端 -> CF (443/TLS/ECH) -> 源站 (Full/Full Strict)。"
    read -r -p "请输入 CF 绑定域名 (客户端 SNI/Host, 例如: vless.example.com): " camouflage_domain
    [[ -z "$camouflage_domain" ]] && _error "域名不能为空" && return 1
    [[ "$camouflage_domain" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名格式无效。"; return 1; }
    _info "请输入客户端连接地址:"
    _info "  - 直接回车默认使用域名: ${camouflage_domain}"
    _info "  - 也可以输入已有的 Cloudflare 优选 IP / 优选域名 (SNI/Host 仍保持为上述域名)"
    read -r -p "请输入连接地址 (默认: ${camouflage_domain}): " connection_address
    client_server_addr=${connection_address:-$camouflage_domain}
    client_server_addr=$(_normalize_client_server "$client_server_addr")
    local yaml_ip="$client_server_addr"
    local link_ip="$client_server_addr"; [[ "$client_server_addr" == *":"* ]] && link_ip="[$client_server_addr]"
    while true; do
        read -r -p "请输入源站监听端口 (CF Full 回源首推 443; 非 443 需在 CF Origin Rules 重写到该端口): " port
        [[ -z "$port" ]] && _error "端口不能为空" && continue
        _check_port_conflict "$port" "tcp" && continue
        break
    done
    local xhttp_path=""
    read -r -p "请输入 XHTTP 路径 (回车则随机生成): " input_xhttp_path
    if [ -z "$input_xhttp_path" ]; then
        xhttp_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
        _info "已为您生成随机 XHTTP 路径: ${xhttp_path}"
    else
        xhttp_path="$input_xhttp_path"
        [[ ! "$xhttp_path" == /* ]] && xhttp_path="/${xhttp_path}"
    fi
    local tag="vless-xhttp-in-${port}"
    local cert_path=""
    local key_path=""
    echo ""
    echo "请选择源站证书类型 (仅影响 CF -> 源站, 不影响客户端):"
    echo "  1) 自动生成自签名证书 (CF SSL 用 Full 模式即可接受)"
    echo "  2) 手动上传证书文件 (acme.sh 签发 / Cloudflare 源证书等, 可用 Full Strict)"
    read -r -p "请选择 [1-2] (默认: 1): " cert_choice
    cert_choice=${cert_choice:-1}
    if [ "$cert_choice" == "1" ]; then
        cert_path="${SINGBOX_DIR}/${tag}.pem"
        key_path="${SINGBOX_DIR}/${tag}.key"
        _generate_self_signed_cert "$camouflage_domain" "$cert_path" "$key_path" || return 1
        _info "已生成自签名源站证书, CF SSL 请用 Full (不要用 Flexible, 否则 CF 以明文回源会握手失败)。"
    else
        _info "请输入 ${camouflage_domain} 对应的证书文件路径。"
        read -r -p "请输入证书文件 .pem/.crt 的完整路径: " cert_path
        [[ ! -f "$cert_path" ]] && _error "证书文件不存在: ${cert_path}" && return 1
        read -r -p "请输入私钥文件 .key 的完整路径: " key_path
        [[ ! -f "$key_path" ]] && _error "私钥文件不存在: ${key_path}" && return 1
    fi
    local default_name="VLESS-XHTTP-ENC-CDN-${port}"
    read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
    local name=${custom_name:-$default_name}
    local uuid=$(${SINGBOX_BIN} generate uuid)
    # ENC 认证密钥（X25519 或 ML-KEM-768，建节点时选；共用 _gen_vless_enc_keys）
    local server_decryption="" client_encryption=""
    _gen_vless_enc_keys || return 1
    local private_key="${server_decryption##*.}" public_key="${client_encryption##*.}"
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg u "$uuid" \
        --arg dec "$server_decryption" \
        --arg cp "$cert_path" \
        --arg kp "$key_path" \
        --arg sn "$camouflage_domain" \
        --arg xp "$xhttp_path" \
        '{
            "type": "vless",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"uuid": $u, "flow": "xtls-rprx-vision"}],
            "decryption": $dec,
            "tls": {
                "enabled": true,
                "server_name": $sn,
                "alpn": ["h2"],
                "certificate_path": $cp,
                "key_path": $kp
            },
            "transport": {
                "type": "xhttp",
                "path": $xp,
                "x_padding_bytes": "100-1000"
            }
        }')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1
    local proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$yaml_ip" \
            --arg u "$uuid" \
            --arg enc "$client_encryption" \
            --arg sn "$camouflage_domain" \
            --arg xp "$xhttp_path" \
            '{
                "name": $n,
                "type": "vless",
                "server": $s,
                "port": 443,
                "uuid": $u,
                "flow": "xtls-rprx-vision",
                "encryption": $enc,
                "tls": true,
                "udp": true,
                "skip-cert-verify": false,
                "servername": $sn,
                "alpn": ["h2"],
                "ech": true,
                "network": "xhttp",
                "xhttp-opts": {
                    "path": $xp,
                    "headers": {
                        "Host": $sn
                    }
                }
            }')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    local meta_json=$(jq -n \
        --arg n "$name" \
        --arg sn "$camouflage_domain" \
        --arg enc "$client_encryption" \
        --arg dec "$server_decryption" \
        --arg pk "$public_key" \
        --arg sk "$private_key" \
        '{name:$n, server_name:$sn, encryption:$enc, decryption:$dec, publicKey:$pk, privateKey:$sk, yaml:true}')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1
    echo ""
    _success "VLESS (XHTTP + TLS + ENC + Vision) 过 CDN 节点 [${name}] 添加成功!"
    _success "客户端连接: ${link_ip}:443 (TLS, SNI/Host: ${camouflage_domain}, ECH 默认开启)"
    _success "源站监听端口: ${port} (CF Full/Full Strict 回源)"
    _success "XHTTP 路径: ${xhttp_path} (分享链接默认 mode=stream-one; 服务端不限制, 客户端仍可改)"
    _show_cdn_guidance "${camouflage_domain}" "${port}"
    _show_node_link "vless-xhttp-enc-tls" "$name" "$link_ip" "443" "$tag" "$uuid" "$camouflage_domain" "$xhttp_path" "false" "$cert_path" "$client_encryption"
}


_add_vless_reality() {
    [ -z "$server_ip" ] && server_ip=$(_get_ip)
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local server_name="$(_pick_random_default_sni)"
    local port=""
    local name=""

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        # 批量模式变量预加载，增加多层保底，防止变量泄露
        server_name=$(echo "${BATCH_SNI}" | xargs)
        [[ -z "$server_name" ]] && server_name="$(_pick_random_default_sni)"
        name="Batch-VLESS-TCP-Reality-Vision-${port}"
        # 批量模式下如果不显式指定，可能丢失 IP，此处进行双重保险
        [ -z "$node_ip" ] && node_ip="$server_ip"
    else
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        read -r -p "请输入伪装域名 (默认: ${server_name}): " camouflage_domain
        server_name=${camouflage_domain:-"$server_name"}
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        local default_name="VLESS-TCP-REALITY-VISION-${port}"
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi
    node_ip=$(_normalize_client_server "$node_ip")

    local uuid=$(${SINGBOX_BIN} generate uuid)
    local keypair=$(${SINGBOX_BIN} generate reality-keypair)
    local private_key=$(echo "$keypair" | awk '/PrivateKey/ {print $2}')
    local public_key=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
    [ -n "$private_key" ] && [ -n "$public_key" ] || { _error "Reality 密钥对生成失败。"; return 1; }
    local short_id=$(${SINGBOX_BIN} generate rand --hex 8)
    local tag="vless-in-${port}"
    # IPv6处理：YAML用原始IP，链接用带[]的IP
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg sn "$server_name" --arg pk "$private_key" --arg sid "$short_id" \
        '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":$sn,"reality":{"enabled":true,"handshake":{"server":$sn,"server_port":443},"private_key":$pk,"short_id":[$sid]}}}')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): {publicKey: $pk, shortId: $sid}}' --arg tag "$tag" --arg pk "$public_key" --arg sid "$short_id" || return 1

    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg u "$uuid" --arg sn "$server_name" --arg pbk "$public_key" --arg sid "$short_id" \
        '{"name":$n,"type":"vless","server":$s,"port":($p|tonumber),"uuid":$u,"tls":true,"network":"tcp","flow":"xtls-rprx-vision","servername":$sn,"client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid}}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "VLESS + TCP + Reality + Vision 节点 [${name}] 添加成功!"
    _show_node_link "vless-reality" "$name" "$link_ip" "$port" "$tag" "$uuid" "$server_name" "$public_key" "$short_id" || return 1
}

_add_vless_enc_tcp() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local name=""

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        [ -z "$node_ip" ] && node_ip="$server_ip"
    else
        _info "--- VLESS (TCP + ENC + Vision) 设置向导 ---"
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
    fi

    local default_name="VLESS-ENC-TCP-${port}"
    if [ "$BATCH_MODE" = "true" ]; then
        name="Batch-VLESS-ENC-${port}"
    else
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi

    local uuid=$(${SINGBOX_BIN} generate uuid)
    local tag="vless-enc-in-${port}"
    node_ip=$(_normalize_client_server "$node_ip")
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"
    [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    # ENC 认证密钥（X25519 或 ML-KEM-768，建节点时选；共用 _gen_vless_enc_keys）
    local server_decryption="" client_encryption=""
    _gen_vless_enc_keys || return 1
    local private_key="${server_decryption##*.}" public_key="${client_encryption##*.}"

    # Inbound: 纯 TCP + Vision + Decryption (无 TLS)
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg u "$uuid" \
        --arg dec "$server_decryption" \
        '{
            "type": "vless",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"uuid": $u, "flow": "xtls-rprx-vision"}],
            "decryption": $dec
        }')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1

    # Mihomo / Clash Meta 客户端配置
    local proxy_json=$(jq -n \
        --arg n "$name" \
        --arg s "$yaml_ip" \
        --arg p "$port" \
        --arg u "$uuid" \
        --arg enc "$client_encryption" \
        '{
            "name": $n,
            "type": "vless",
            "server": $s,
            "port": ($p|tonumber),
            "uuid": $u,
            "network": "tcp",
            "tls": false,
            "flow": "xtls-rprx-vision",
            "encryption": $enc,
            "udp": true
        }')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }

    # 保存元数据
    local meta_json=$(jq -n \
        --arg n "$name" \
        --arg enc "$client_encryption" \
        --arg dec "$server_decryption" \
        --arg pk "$public_key" \
        --arg sk "$private_key" \
        '{name:$n, encryption:$enc, decryption:$dec, publicKey:$pk, privateKey:$sk, yaml:true}')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1

    _success "VLESS (ENC + XTLS-Vision 纯TCP) 落地节点 [${name}] 添加成功!"
    _show_node_link "vless-enc-tcp" "$name" "$link_ip" "$port" "$tag" "$uuid" "$client_encryption" || return 1
}


_add_hysteria2() {
    [ -z "$server_ip" ] && server_ip=$(_get_ip)
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local server_name="$(_pick_random_default_sni)"
    local obfs_password=""
    local port_hopping=""
    local use_multiport="false"

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        if [ -z "$port" ]; then
            _error "批量创建错误: BATCH_PORT 为空，跳过 Hysteria2 安装。"
            return 1
        fi
        server_name="$BATCH_SNI"
        [ -z "$server_name" ] && server_name="$(_pick_random_default_sni)"
        # 批量模式 double check
        [ -z "$node_ip" ] && node_ip="$server_ip"
        [ "$BATCH_HY2_OBFS" != "none" ] && obfs_password=$(${SINGBOX_BIN} generate rand --hex 16)
        port_hopping="$BATCH_HY2_HOP"
        if [ -n "$port_hopping" ]; then
            [[ "$port_hopping" =~ ^[1-9][0-9]*-[1-9][0-9]*$ ]] || { _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 格式无效，应为 start-end。"; return 1; }
            local port_range_start=$(echo $port_hopping | cut -d'-' -f1)
            local port_range_end=$(echo $port_hopping | cut -d'-' -f2)
            if [ "$port_range_start" -lt 1 ] || [ "$port_range_end" -gt 65535 ] || [ "$port_range_start" -gt "$port_range_end" ]; then
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 无效。"
                return 1
            fi
            local pf_conflict
            pf_conflict=$(_find_pf_udp_conflict_in_range "$port_range_start" "$port_range_end")
            if [ -n "$pf_conflict" ]; then
                local c_port c_name c_net c_target
                IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 覆盖已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                return 1
            fi
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$port_range_start" "$port_range_end" "hy2-in-${port}")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 与已有跳跃范围 ${c_range} 重叠。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。"
                return 1
            fi
            use_multiport="true"
        fi
    else
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "udp" && continue
            break
        done
        read -r -p "请输入伪装域名 (默认: ${server_name}): " camouflage_domain
        server_name=${camouflage_domain:-"$server_name"}
    fi

    local tag="hy2-in-${port}"
    local cert_path="${SINGBOX_DIR}/${tag}.pem"
    local key_path="${SINGBOX_DIR}/${tag}.key"
    _generate_self_signed_cert "$server_name" "$cert_path" "$key_path" || return 1

    local password=""
    if [ "$BATCH_MODE" = "true" ]; then
        password=$(${SINGBOX_BIN} generate rand --hex 16)
    else
        read -r -p "请输入密码 (默认随机): " password; password=${password:-$(${SINGBOX_BIN} generate rand --hex 16)}
        read -r -p "是否开启 QUIC 流量混淆 (salamander)? (y/N): " h_choice
        if [[ "$h_choice" =~ ^[Yy]$ ]]; then
            obfs_password=$(${SINGBOX_BIN} generate rand --hex 16)
        fi
        read -r -p "是否开启端口跳跃? (y/N): " hop_choice
        if [[ "$hop_choice" =~ ^[Yy]$ ]]; then
            read -r -p "请输入端口范围 (如 20000-30000): " port_range
            if [[ "$port_range" =~ ^([1-9][0-9]*)-([1-9][0-9]*)$ ]]; then
                port_range_start="${BASH_REMATCH[1]}"
                port_range_end="${BASH_REMATCH[2]}"
                if [ "$port_range_start" -lt 1 ] || [ "$port_range_end" -gt 65535 ] || [ "$port_range_start" -gt "$port_range_end" ]; then
                    _error "端口跳跃范围无效。"
                    return 1
                fi
                local pf_conflict
                pf_conflict=$(_find_pf_udp_conflict_in_range "$port_range_start" "$port_range_end")
                if [ -n "$pf_conflict" ]; then
                    local c_port c_name c_net c_target
                    IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                    _error "端口跳跃范围 ${port_range} 覆盖了已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                    _error "请调整跳跃范围或先删除/修改该端口转发规则。"
                    return 1
                fi
                local hop_conflict
                hop_conflict=$(_find_udp_hop_conflict_in_range "$port_range_start" "$port_range_end" "$tag")
                if [ -n "$hop_conflict" ]; then
                    local c_tag c_name c_range c_mode
                    IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                    _error "端口跳跃范围 ${port_range} 与已有跳跃范围 ${c_range} 重叠。"
                    _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请调整跳跃范围。"
                    return 1
                fi
                port_hopping="$port_range"
                use_multiport="true"
            fi
        fi
    fi

    # [!] 自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name="Batch-Hysteria2-${port}"
    else
        local default_name="Hysteria2-${port}"
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi

    node_ip=$(_normalize_client_server "$node_ip")
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local up="${up_speed:-100}"
    local down="${down_speed:-100}"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg pw "$password" --arg op "$obfs_password" --arg cert "$cert_path" --arg key "$key_path" \
        '{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={"type":"salamander","password":$op} else . end')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1

    # [!] 多端口监听模式逻辑：优先使用 nftables，失败则降级到 JSON Inbound (带数量保护)
    local port_hopping_mode=""
    if [ "$use_multiport" == "true" ] && [ -n "$port_hopping" ]; then
        if _nft_apply_redirect_rule add "$port_range_start" "$port_range_end" "$port" "singboxlite-hy2-hop-${tag}"; then
            if ! _save_nftables_rules; then
                _error "端口跳跃 nftables 规则持久化失败。"
                return 1
            fi
            port_hopping_mode="nftables"
            _success "已启动底层 nftables 高效 UDP 端口跳跃范围映射: ${port_hopping} -> ${port}"
        fi

        if [ "$port_hopping_mode" != "nftables" ]; then
            _warn "发现防火墙受限 (无 nftables redirect 写权限)，准备降级至 Sing-box 原生多实例监听方案..."
            local hop_count=$((10#$port_range_end - 10#$port_range_start + 1))
            if [ "$hop_count" -le 1000 ]; then
                _info "正在生成原生大量监听配置块 (${port_range_start}-${port_range_end})..."
                local batch_array="[]"
                local skipped=0 hop_ports=""
                local -A _used_udp=() _sys_udp=()
                _hy2_load_used_udp_ports _used_udp _sys_udp ""
                for ((p=10#$port_range_start; p<=10#$port_range_end; p++)); do
                    if [ "$p" -eq "$port" ]; then continue; fi
                    if [[ -n "${_used_udp[$p]:-}" || -n "${_sys_udp[$p]:-}" ]]; then ((skipped++)); continue; fi
                    hop_ports="$hop_ports $p"
                done
                if [ -n "$hop_ports" ]; then
                    batch_array=$(jq -cn --arg t "$tag" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$obfs_password" --arg ports "$hop_ports" '($ports | split(" ") | map(select(. != "") | tonumber)) as $ps | [ $ps[] | {type:"hysteria2",tag:($t + "-hop-" + (. | tostring)),listen:"::",listen_port:.,users:[{password:$pw}],tls:{enabled:true,alpn:["h3"],certificate_path:$cert,key_path:$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end ]') || return 1
                fi
                _atomic_modify_json "$CONFIG_FILE" '.inbounds += $batch | .inbounds |= unique_by(.tag)' --argjson batch "$batch_array" || return 1
                local added_count=$(echo "$batch_array" | jq 'length')
                port_hopping_mode="native"
                _success "安全降级成功：已硬编码 ${added_count} 个原生辅助监听节点 (跳过 ${skipped} 个冲突端口)。"
            else
                _error "降级失败：目标跳跃端口数量 (${hop_count}) 超出低配原生环境的内存承载安全阈值 (1000)！"
                _warn "鉴于当前系统容器不支持内核级 nftables 重定向，且端口数量超配，已自动取消该节点的跳跃设定。"
                port_hopping=""
                port_hopping_mode=""
            fi
        fi
    fi

    # 保存元数据（包含端口跳跃信息）
    local meta_json=$(jq -n --arg up "$up" --arg down "$down" --arg op "$obfs_password" --arg hop "$port_hopping" --arg hop_mode "$port_hopping_mode" \
        '{ "up": $up, "down": $down } | if $op != "" then .obfsPassword = $op else . end | if $hop != "" then .portHopping = $hop else . end | if $hop_mode != "" then .portHoppingMode = $hop_mode else . end')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1

    # Clash 配置中的端口（如果有端口跳跃，使用范围格式）
    local clash_ports="$port"
    if [ -n "$port_hopping" ]; then
        clash_ports="$port_hopping"
    fi

    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg ports "$clash_ports" --arg pw "$password" --arg sn "$server_name" --arg up "$up" --arg down "$down" --arg op "$obfs_password" --arg hop "$port_hopping" \
        '{
            "name": $n,
            "type": "hysteria2",
            "server": $s,
            "port": ($p|tonumber),
            "password": $pw,
            "sni": $sn,
            "skip-cert-verify": true,
            "alpn": ["h3"],
            "up": ($up|tonumber),
            "down": ($down|tonumber)
        } | if $op != "" then .obfs = "salamander" | .["obfs-password"] = $op else . end | if $hop != "" then .ports = $hop else . end')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }

    _success "Hysteria2 节点 [${name}] 添加成功!"

    # 显示端口跳跃信息
    if [ -n "$port_hopping" ]; then
        _info "端口跳跃范围: ${port_hopping}"
    fi

    _show_node_link "hysteria2" "$name" "$link_ip" "$port" "$tag" "$password" "$server_name" "$obfs_password" "$port_hopping" || return 1
}

_add_tuic() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local server_name="$(_pick_random_default_sni)"

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        server_name="$BATCH_SNI"
        [ -z "$server_name" ] && server_name="$(_pick_random_default_sni)"
    else
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "udp" && continue
            break
        done
        read -r -p "请输入伪装域名 (默认: ${server_name}): " camouflage_domain
        server_name=${camouflage_domain:-"$server_name"}
    fi

    local tag="tuic-in-${port}"
    local cert_path="${SINGBOX_DIR}/${tag}.pem"
    local key_path="${SINGBOX_DIR}/${tag}.key"

    _generate_self_signed_cert "$server_name" "$cert_path" "$key_path" || return 1

    local uuid=$(${SINGBOX_BIN} generate uuid); local password=$(${SINGBOX_BIN} generate rand --hex 16)

    # [!] 自主生成与名称分配
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name="Batch-TUICv5-${port}"
    else
        local default_name="TUIC-${port}"
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi

    node_ip=$(_normalize_client_server "$node_ip")
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" \
        '{"type":"tuic","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"password":$pw}],"congestion_control":"bbr","tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}}')
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += [$inb] | .inbounds |= unique_by(.tag)' --argjson inb "$inbound_json" || return 1

    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg sn "$server_name" \
        '{"name":$n,"type":"tuic","server":$s,"port":($p|tonumber),"uuid":$u,"password":$pw,"sni":$sn,"skip-cert-verify":true,"alpn":["h3"],"udp-relay-mode":"native","congestion-controller":"bbr"}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "TUICv5 节点 [${name}] 添加成功!"
    _show_node_link "tuic" "$name" "$link_ip" "$port" "$tag" "$uuid" "$password" "$server_name" || return 1
}

_generate_shadowsocks_password() {
    local method="$1" key_length
    case "$method" in
        2022-blake3-aes-128-gcm) key_length=16 ;;
        2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305) key_length=32 ;;
        aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305)
            ${SINGBOX_BIN} generate rand --hex 16
            return
            ;;
        *) _error "不支持的 Shadowsocks 加密方式: ${method}"; return 1 ;;
    esac
    ${SINGBOX_BIN} generate rand --base64 "$key_length"
}

_add_shadowsocks_menu() {
    local choice=""
    if [ "$BATCH_MODE" = "true" ]; then
        choice="$BATCH_SS_VARIANT"
    else
        clear
        echo "========================================"
        _info "          添加 Shadowsocks 节点"
        echo "========================================"
        echo " [经典 SS]"
        echo " 1) aes-128-gcm"
        echo " 2) aes-256-gcm"
        echo " 3) chacha20-ietf-poly1305"
        echo " 4) xchacha20-ietf-poly1305"
        echo " [SS-2022 (强抗重放保护)]"
        echo " 5) 2022-blake3-aes-128-gcm"
        echo " 6) 2022-blake3-aes-256-gcm"
        echo " 7) 2022-blake3-chacha20-poly1305"
        echo " 8) 2022-blake3-aes-256-gcm (带 Padding)"
        echo " [SS-2022 + ShadowTLS (完美伪装组合)]"
        echo " 9) 2022-blake3-aes-256-gcm + ShadowTLS v3"
        echo " 0) 返回"
        echo "========================================"
        read -r -p "请选择加密方式 [0-9]: " choice
    fi

    local method="" password="" name_prefix="" use_multiplex=false use_shadowtls=false
    case $choice in
        1)
            method="aes-128-gcm"
            name_prefix="SS-aes128"
            ;;
        2)
            method="aes-256-gcm"
            name_prefix="SS-aes256"
            ;;
        3)
            method="chacha20-ietf-poly1305"
            name_prefix="SS-chacha20"
            ;;
        4)
            method="xchacha20-ietf-poly1305"
            name_prefix="SS-xchacha20"
            ;;
        5)
            method="2022-blake3-aes-128-gcm"
            name_prefix="SS-2022-aes128"
            ;;
        6)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-2022-aes256"
            ;;
        7)
            method="2022-blake3-chacha20-poly1305"
            name_prefix="SS-2022-chacha20"
            ;;
        8)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-2022-Padding"
            use_multiplex=true
            _info "已启用 Multiplex + Padding 模式"
            _warning "注意：客户端也必须启用 Multiplex + Padding 才能连接！"
            ;;
        9)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-ShadowTLS"
            use_shadowtls=true
            ;;
        0) return 1 ;;
        *) _error "无效输入"; return 1 ;;
    esac
    password=$(_generate_shadowsocks_password "$method") || return 1

    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
    else
        read -r -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        local ss_proto="tcp+udp"
        [ "$use_shadowtls" = "true" ] && ss_proto="tcp"
        while true; do
            read -r -p "请输入监听端口: " port
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "$ss_proto" && continue
            break
        done
    fi

    # [!] 新增：自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name="Batch-${name_prefix}-${port}"
    else
        local default_name="${name_prefix}-${port}"
        read -r -p "请输入节点名称 (默认: ${default_name}): " custom_name
        name=${custom_name:-$default_name}
    fi

    local shadowtls_password=""
    local shadowtls_sni="$(_pick_random_default_sni)"
    if [ "$use_shadowtls" == "true" ]; then
        shadowtls_password=$(${SINGBOX_BIN} generate rand --hex 16)
        read -r -p "请输入 ShadowTLS 伪装白名单域名 (默认: ${shadowtls_sni}): " custom_sni
        shadowtls_sni=${custom_sni:-"$shadowtls_sni"}
    fi

    local tag="${name_prefix}-in-${port}"
    node_ip=$(_normalize_client_server "$node_ip")
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    # 根据是否启用 Multiplex 或 ShadowTLS 生成不同配置
    local inbound_json=""
    local shadowtls_inner_tag=""

    if [ "$use_shadowtls" == "true" ]; then
        local ss_tag="${tag}-ss"
        shadowtls_inner_tag="$ss_tag"
        inbound_json=$(jq -n --arg t "$tag" --arg st "$ss_tag" --arg p "$port" --arg m "$method" --arg pw "$password" --arg spw "$shadowtls_password" --arg sni "$shadowtls_sni" \
            '[
                {
                    "type": "shadowtls",
                    "tag": $t,
                    "listen": "::",
                    "listen_port": ($p|tonumber),
                    "version": 3,
                    "users": [
                        {
                            "password": $spw
                        }
                    ],
                    "handshake": {
                        "server": $sni,
                        "server_port": 443
                    },
                    "detour": $st
                },
                {
                    "type": "shadowsocks",
                    "tag": $st,
                    "method": $m,
                    "password": $pw
                }
            ]')
    elif [ "$use_multiplex" == "true" ]; then
        # 带 Multiplex + Padding 的配置
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '[{
                "type": "shadowsocks",
                "tag": $t,
                "listen": "::",
                "listen_port": ($p|tonumber),
                "method": $m,
                "password": $pw,
                "multiplex": {
                    "enabled": true,
                    "padding": true
                }
            }]')
    else
        # 标准配置
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '[{
                "type": "shadowsocks",
                "tag": $t,
                "listen": "::",
                "listen_port": ($p|tonumber),
                "method": $m,
                "password": $pw
            }]')
    fi
    _atomic_modify_json "$CONFIG_FILE" '.inbounds += $inbs | .inbounds |= unique_by(.tag)' --argjson inbs "$inbound_json" || return 1

    # YAML 配置也需要根据特定状态生成
    local proxy_json=""
    if [ "$use_shadowtls" == "true" ]; then
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg m "$method" --arg pw "$password" --arg spw "$shadowtls_password" --arg sni "$shadowtls_sni" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw,
                "plugin": "shadow-tls",
                "plugin-opts": {
                    "host": $sni,
                    "password": $spw,
                    "version": 3
                }
            }')
    elif [ "$use_multiplex" == "true" ]; then
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw,
                "smux": {
                    "enabled": true,
                    "padding": true
                }
            }')
    else
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw
            }')
    fi
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }

    # ShadowTLS 无标准单行分享链接, 仍记归属与内外层关系供管理用。
    if [ "$use_shadowtls" = "true" ]; then
        _atomic_modify_json "$METADATA_FILE" '. + {($tag): ((.[$tag] // {}) + {name:$name, owner:"singbox-main", yaml:true, composite:"shadowtls", inner_tag:$inner})}' \
            --arg tag "$tag" --arg name "$name" --arg inner "$shadowtls_inner_tag" || return 1
    fi

    _success "Shadowsocks (${method}) 节点 [${name}] 添加成功!"
    if [ "$use_multiplex" == "true" ]; then
        _info "Multiplex + Padding 已启用，客户端需配置对应选项"
    fi
    if [ "$use_shadowtls" == "true" ]; then
        _show_node_link "shadowsocks-shadowtls" "$name" "$link_ip" "$port" "$tag" "$method" "$password" "$shadowtls_password" "$shadowtls_sni" || return 1
    else
        _show_node_link "shadowsocks" "$name" "$link_ip" "$port" "$tag" "$method" "$password" || return 1
    fi
    return 0
}


_view_nodes() {
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then _warning "当前没有可由主节点菜单管理的节点。"; return; fi

    local node_count
    node_count=$(printf '%s\n' "$primary_nodes" | awk 'NF {count++} END {print count+0}')
    _info "--- 当前节点信息 (共 ${node_count} 个) ---"

    # 每个进程使用独立临时文件，避免并发查看互相覆盖。
    local links_tmp
    links_tmp=$(mktemp /tmp/singbox_links.XXXXXX) || { _error "无法创建临时订阅文件。"; return 1; }
    VIEW_LINKS_TMP="$links_tmp"

    # [资源优化] 传递紧凑 JSON，循环内用单次 jq 提取 tag/type/port (3次→1次)
    while IFS= read -r node; do
        # 合并3次字段提取为1次
        local _base_fields
        _base_fields=$(echo "$node" | jq -r '[.tag, .type, (.listen_port|tostring)] | @tsv')
        local tag type port
        IFS=$'\t' read -r tag type port <<< "$_base_fields"

        # 循环变量在 Bash 里跨迭代保留, 光 local 声明不清零, 必须显式清零。
        local tls_sn="" uuid="" flow="" is_reality="" transport_type="" tls_enabled="" cert_path="" ws_path="" grpc_service_name="" password="" method="" sn=""
        # 使用统一查找函数
        local proxy_name_to_find=$(_find_proxy_name "$port" "$type" "$tag")

        # 创建显示名称，优先使用 clash.yaml 中的名称，失败则回退到 tag
        local meta_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        local display_name=${proxy_name_to_find:-${meta_name:-$tag}}

        # 优先使用 metadata.json 中的 IP (用于 REALITY 和 TCP)
        local display_server=$(_get_proxy_field "$proxy_name_to_find" ".server")
        # 移除方括号
        local display_ip=$(echo "$display_server" | tr -d '[]')
        # IPv6链接格式：添加[]
        local link_ip="$display_ip"; [[ "$display_ip" == *":"* ]] && link_ip="[$display_ip]"

        echo "-------------------------------------"
        # [!] 已修改：使用 display_name
        _info " 节点: ${display_name}"
        local url=""

        # [新架构] 优先使用持久化生成的链接（从极源解决动态提取可能存在的 SNI 丢失死角）
        url=$(jq -r --arg t "$tag" '.[$t].share_link // empty' "$METADATA_FILE")
        if { [ -z "$url" ] || [ "$url" == "null" ]; } && [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
            url=$(jq -r --arg t "$tag" '.[$t].share_link // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
        fi

        if [ -n "$url" ] && [ "$url" != "null" ]; then
            : # 直接使用持久化链接
        else
            case "$type" in
            "vless")
                # [资源优化] 合并 VLESS 关键字段读取，避免循环内多次 jq
                local _vless_fields
            _vless_fields=$(echo "$node" | jq -r --arg def_sni "$DEFAULT_SNI" '[.users[0].uuid, (.users[0].flow // ""), (.tls.reality.enabled // false | tostring), (.transport.type // ""), (.tls.enabled // false | tostring), (.tls.server_name // .tls.reality.handshake.server // $def_sni), (.tls.certificate_path // ""), (.transport.path // ""), (.transport.service_name // "")] | @tsv')
            IFS=$'\t' read -r uuid flow is_reality transport_type tls_enabled tls_sn cert_path ws_path grpc_service_name <<< "$_vless_fields"

                # [加固] 确保 Reality 模式下的流量控制字段非空 (v2rayN 要求)
                [ "$is_reality" == "true" ] && [ -z "$flow" ] && flow="xtls-rprx-vision"

                if [ "$is_reality" == "true" ]; then
                    # [修复] 放弃对 Base64/Hex 密钥使用 @tsv，避免损坏
                    local pk=$(jq -r --arg t "$tag" '.[$t].publicKey // empty' "$METADATA_FILE")
                    local sid=$(jq -r --arg t "$tag" '.[$t].shortId // empty' "$METADATA_FILE")
                    local sn="$tls_sn"
                    local fp="chrome"
                    if [ "$transport_type" == "xhttp" ]; then
                        local xp=$(echo "$node" | jq -r '.transport.path // "/"')
                        local enc_key=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$METADATA_FILE")
                        url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&pbk=$(_url_encode "${pk}")&fp=${fp}&sni=${sn}&sid=${sid}&path=$(_url_encode "$xp")&x_padding_bytes=100-1000#$(_url_encode "$display_name")"
                    else
                        url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=none&pbk=$(_url_encode "${pk}")&fp=${fp}&type=tcp&flow=${flow}&sni=${sn}&sid=${sid}#$(_url_encode "$display_name")"
                    fi
                elif [ "$transport_type" == "xhttp" ]; then
                    local xp=$(echo "$node" | jq -r '.transport.path // "/"')
                    local enc_key=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$METADATA_FILE")
                    if [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
                        local argo_domain=$(jq -r --arg t "$tag" '.[$t].domain // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                        local argo_enc=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                        [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ] && link_ip="$argo_domain"
                        [ -n "$argo_enc" ] && [ "$argo_enc" != "null" ] && enc_key="$argo_enc"
                    fi
                    if [ "$tls_enabled" == "true" ]; then
                        local sn="$tls_sn"
                        url="vless://${uuid}@${link_ip}:443?security=tls&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&alpn=h2&host=${sn}&path=$(_url_encode "$xp")&x_padding_bytes=100-1000&sni=${sn}&ech=${CDN_ECH}#$(_url_encode "$display_name")"
                    else
                        local host=$(jq -r --arg t "$tag" '.[$t].host // empty' "$METADATA_FILE")
                        [ -z "$host" ] || [ "$host" == "null" ] && host=$(_get_proxy_field "$proxy_name_to_find" '.servername // .["xhttp-opts"].headers.Host // ""')
                        [ -z "$host" ] && host="$DEFAULT_SNI"
                        local ech_param=""
                        if [[ "$tag" == argo-* ]] && [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ]; then
                            host="$argo_domain"
                            ech_param="&ech=${CDN_ECH}"
                        fi
                        url="vless://${uuid}@${link_ip}:443?security=tls&alpn=h2&encryption=${enc_key}&flow=xtls-rprx-vision&type=xhttp&mode=stream-one&host=${host}&sni=${host}&path=$(_url_encode "$xp")&x_padding_bytes=100-1000${ech_param}#$(_url_encode "$display_name")"
                    fi
                elif [ "$transport_type" == "ws" ]; then
                    # ws_path 已在上方合并提取
                    local sn="$tls_sn"
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".servername")
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=ws&host=${sn}&path=$(_url_encode "$ws_path")&sni=${sn}#$(_url_encode "$display_name")"

                    # Argo 节点元数据已迁移到 argo_metadata.json
                    local argo_domain="" argo_enc=""
                    if [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
                        argo_domain=$(jq -r --arg t "$tag" '.[$t].domain // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                        argo_enc=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                    fi
                    if [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ] && [ -n "$argo_enc" ] && [ "$argo_enc" != "null" ]; then
                        local argo_ws_path=$(_ws_path_with_early_data "$ws_path")
                        url="vless://${uuid}@${argo_domain}:443?encryption=${argo_enc}&flow=xtls-rprx-vision&security=tls&type=ws&host=${argo_domain}&path=$(_url_encode "$argo_ws_path")&sni=${argo_domain}&ech=${CDN_ECH}#$(_url_encode "$display_name")"
                    fi
                elif [ "$transport_type" == "grpc" ]; then
                    local sn="$tls_sn"
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".servername")
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn="$DEFAULT_SNI"
                    local svc="$grpc_service_name"
                    if [ -z "$svc" ] || [ "$svc" == "null" ]; then
                        svc=$(_get_proxy_field "$proxy_name_to_find" '.["grpc-opts"]["grpc-service-name"]')
                    fi
                    [ -z "$svc" ] || [ "$svc" == "null" ] && svc="grpc"
                    local skip_verify=$(_get_proxy_field "$proxy_name_to_find" '.["skip-cert-verify"]')
                    local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=grpc&serviceName=$(_url_encode "$svc")&sni=${sn}${insecure_param}#$(_url_encode "$display_name")"
                elif [ "$tls_enabled" == "true" ]; then
                    local sn="$tls_sn"
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=tcp&sni=${sn}#$(_url_encode "$display_name")"
                elif echo "$node" | jq -e '.decryption != null' >/dev/null 2>&1; then
                    local enc_key=$(jq -r --arg t "$tag" '.[$t].encryption // empty' "$METADATA_FILE")
                    url="vless://${uuid}@${link_ip}:${port}?encryption=${enc_key}&flow=xtls-rprx-vision&type=tcp#$(_url_encode "$display_name")"
                else
                    url="vless://${uuid}@${link_ip}:${port}?encryption=none&type=tcp#$(_url_encode "$display_name")"
                fi
                ;;
            "trojan")
                # [资源优化] 合并3次jq为1次
                local _trojan_fields
                _trojan_fields=$(echo "$node" | jq -r '[.users[0].password, (.transport.type // ""), (.transport.path // "")] | @tsv')
                local password transport_type ws_path
                IFS=$'\t' read -r password transport_type ws_path <<< "$_trojan_fields"

                if [ "$transport_type" == "ws" ]; then
                    local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                    url="trojan://${password}@${link_ip}:${port}?security=tls&type=ws&host=${sn}&path=$(_url_encode "$ws_path")&sni=${sn}#$(_url_encode "$display_name")"

                    # Argo 节点元数据已迁移到 argo_metadata.json
                    local argo_domain=""
                    if [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
                        argo_domain=$(jq -r --arg t "$tag" '.[$t].domain // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                    fi
                    if [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ]; then
                        local argo_ws_path=$(_ws_path_with_early_data "$ws_path")
                        url="trojan://${password}@${argo_domain}:443?security=tls&type=ws&host=${argo_domain}&path=$(_url_encode "$argo_ws_path")&sni=${argo_domain}#$(_url_encode "$display_name")"
                    fi
                else
                    local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                    url="trojan://${password}@${link_ip}:${port}?security=tls&type=tcp&sni=${sn}#$(_url_encode "$display_name")"
                fi
                ;;
            "hysteria2")
                local pw=$(echo "$node" | jq -r '.users[0].password')
                local sn="$tls_sn"
                [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                # [修复] 放弃对混合类型元数据使用 @tsv，避免损坏
                local op=$(jq -r --arg t "$tag" '.[$t].obfsPassword // empty' "$METADATA_FILE")
                local hop=$(jq -r --arg t "$tag" '.[$t].portHopping // empty' "$METADATA_FILE")
                local obfs_param=""; [[ -n "$op" && "$op" != "null" ]] && obfs_param="&obfs=salamander&obfs-password=$(_url_encode "${op}")"
                # 端口跳跃参数
                local hop_param=""; [[ -n "$hop" && "$hop" != "null" ]] && hop_param="&mport=${hop}&ports=${hop}"
                url="hysteria2://$(_url_encode "$pw")@${link_ip}:${port}?sni=${sn}&insecure=1${obfs_param}${hop_param}#$(_url_encode "$display_name")"
                ;;
            "tuic")
                # [资源优化] 合并2次jq为1次
                local uuid pw
                IFS=$'\t' read -r uuid pw <<< "$(echo "$node" | jq -r '[.users[0].uuid, .users[0].password] | @tsv')"
                local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                url="tuic://${uuid}:$(_url_encode "$pw")@${link_ip}:${port}?sni=${sn}&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#$(_url_encode "$display_name")"
                ;;
            "anytls")
                # [资源优化] 合并2次jq为1次
                local pw sn
                # [加固] 允许 server_name 回溯
                IFS=$'\t' read -r pw sn <<< "$(echo "$node" | jq -r --arg def_sni "$DEFAULT_SNI" '[.users[0].password, (.tls.server_name // $def_sni)] | @tsv')"
                local skip_verify=$(_get_proxy_field "$proxy_name_to_find" ".skip-cert-verify")
                local insecure_param=""
                if [ "$skip_verify" == "true" ]; then
                    insecure_param="&insecure=1"
                fi
                url="anytls://${pw}@${link_ip}:${port}?security=tls&sni=${sn}${insecure_param}&type=tcp#$(_url_encode "$display_name")"
                ;;
            "shadowsocks")
                # [资源优化] 合并2次jq为1次
                local method password
                IFS=$'\t' read -r method password <<< "$(echo "$node" | jq -r '[.method, .password] | @tsv')"
                local userinfo=$(_ss_base64_encode "${method}:${password}")
                url="ss://${userinfo}@${link_ip}:${port}#$(_url_encode "$display_name")"
                ;;
            "shadowtls")
                local st_pw st_sni st_detour ss_method ss_pw
                IFS=$'\t' read -r st_pw st_sni st_detour <<< "$(echo "$node" | jq -r '[(.users[0].password // ""), (.handshake.server // ""), (.detour // "")] | @tsv')"
                IFS=$'\t' read -r ss_method ss_pw <<< "$(jq -r --arg t "$st_detour" '.inbounds[]? | select(.tag == $t) | [(.method // ""), (.password // "")] | @tsv' "$CONFIG_FILE" 2>/dev/null)"
                _info "  类型: ShadowTLS v3 + SS, 地址: $display_server, 端口: $port, SNI: $st_sni"
                _info "  SS加密: $ss_method, 请从 ${CLASH_YAML_FILE} 复制完整 YAML 块"
                ;;
            "socks")
                # [资源优化] 合并2次jq为1次
                local u p
                IFS=$'\t' read -r u p <<< "$(echo "$node" | jq -r '[.users[0].username, .users[0].password] | @tsv')"
                _info "  类型: SOCKS5, 地址: $display_server, 端口: $port, 用户: $u, 密码: $p"
                ;;
        esac
        fi
        [ -n "$url" ] && echo -e "  ${YELLOW}分享链接:${NC} ${url}"
        # 收集链接到临时文件
        [ -n "$url" ] && echo "$url" >> "$links_tmp"
    done <<< "$primary_nodes"
    echo "-------------------------------------"

    # 生成聚合 Base64 选项
    if [ -s "$links_tmp" ]; then
        echo ""
        read -r -p "是否生成聚合 Base64 订阅? (y/N): " gen_base64
        if [[ "$gen_base64" == "y" || "$gen_base64" == "Y" ]]; then
            echo ""
            _info "=== 聚合 Base64 订阅 ==="
            local base64_result=$(base64 < "$links_tmp" | tr -d '\n')
            echo -e "${CYAN}${base64_result}${NC}"
            echo ""
            _success "可直接复制上方内容导入 v2rayN 等客户端"
        fi
    fi
    rm -f -- "$links_tmp"
    VIEW_LINKS_TMP=""
}

_restore_full_transaction_snapshot() {
    local backup_dir="$1" restart_required="$2" context="$3"
    local restore_rc=0
    if ! _main_create_tx_restore "$backup_dir" "$restart_required"; then
        restore_rc=1
    fi
    if [ "$restore_rc" -eq 0 ]; then
        rm -rf -- "$backup_dir" || _warn "事务已恢复，但快照目录清理失败: $backup_dir"
        _error "${context}未提交，已恢复操作前的配置、凭据与 nftables 状态。"
    else
        _error "${context}失败且回滚不完整，请立即检查配置、凭据、服务与 nftables。"
        _error "为便于人工恢复，事务快照已保留: $backup_dir"
    fi
    return "$restore_rc"
}

_rollback_port_modify_state() {
    local backup_dir="$1" restart_required="$2"
    _restore_full_transaction_snapshot "$backup_dir" "$restart_required" "端口修改"
}

_delete_one_main_node_locked() (
    local tag="$1" type="$2" port="$3" display_name="$4" proxy_name="$5"
    # 删 VLESS 入站时连带删 cloudflared 入站并清 argo_metadata.json。
    local cf_tag=""
    _is_argo_inbound_tag "$tag" && cf_tag="argo-cf-${port}"
    _validate_protected_yaml_metadata || return 1

    local node_count node_json node_fields
    node_count=$(jq -r --arg tag "$tag" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null) || return 1
    [ "$node_count" = "1" ] || { _error "节点已不存在或 tag 不唯一，可能已被其他操作修改。"; return 1; }
    node_json=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null) || return 1
    local actual_type actual_port
    node_fields=$(printf '%s' "$node_json" | jq -r '[.type // "", (.listen_port // "" | tostring)] | @tsv') || return 1
    IFS=$'\t' read -r actual_type actual_port <<< "$node_fields"
    if [ "$actual_type" != "$type" ] || [ "$actual_port" != "$port" ]; then
        _error "节点状态在选择后已变化，已取消删除，请重新选择。"
        return 1
    fi
    proxy_name=$(_find_proxy_name "$actual_port" "$actual_type" "$tag")

    local detour cert_path key_path node_metadata node_type outbound_tag
    detour=$(printf '%s' "$node_json" | jq -r 'if .type == "shadowtls" then (.detour // "") else "" end')
    if [ "$actual_type" = "shadowtls" ]; then
        [ -n "$detour" ] || { _error "ShadowTLS 外层缺少 detour，拒绝删除。"; return 1; }
        [ "$(jq -r --arg tag "$detour" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null)" = "1" ] || {
            _error "ShadowTLS 内层状态异常，拒绝删除以避免误伤。"
            return 1
        }
    fi
    cert_path=$(printf '%s' "$node_json" | jq -r '.tls.certificate_path // empty')
    key_path=$(printf '%s' "$node_json" | jq -r '.tls.key_path // empty')
    node_metadata=$(jq -c --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    node_type=$(printf '%s' "$node_metadata" | jq -r '.type // empty') || return 1
    outbound_tag=$(jq -r --arg inbound "$tag" '[.route.rules[]? | select(.inbound == $inbound) | .outbound // empty][0] // empty' "$CONFIG_FILE" 2>/dev/null) || return 1

    local backup_dir
    backup_dir=$(mktemp -d /tmp/.singbox-delete.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建删除事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        return 1
    fi
    local delete_committed=0 delete_restart_attempted=0
    trap 'delete_rc=$?; trap - EXIT INT TERM; if [ "$delete_committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$delete_restart_attempted" "节点删除"; then delete_rc=1; fi; fi; exit "$delete_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if ! _atomic_modify_json "$CONFIG_FILE" '
        .inbounds |= map(select(
            .tag != $tag and .tag != $detour and .tag != $cf_tag and (((.tag // "") | startswith($tag + "-hop-")) | not)
        ))
        | .route = (.route // {"rules":[]})
        | .route.rules = ((.route.rules // []) | map(select(.inbound != $tag)))
        | if $remove_outbound and $outbound != "" then .outbounds = ((.outbounds // []) | map(select(.tag != $outbound))) else . end
    ' --arg tag "$tag" --arg detour "$detour" --arg cf_tag "$cf_tag" --arg outbound "$outbound_tag" --argjson remove_outbound "$([ "$node_type" = "third-party-adapter" ] && echo true || echo false)"; then
        return 1
    fi
    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag], .[$detour])' --arg tag "$tag" --arg detour "$detour" || {
        return 1
    }
    # Argo 元数据必须在 YAML 检查前清掉, 否则 _is_protected_yaml_name 还会护着它。
    if [ -n "$cf_tag" ]; then
        _atomic_modify_json "$ARGO_METADATA_FILE" 'del(.[$tag])' --arg tag "$tag" || return 1
    fi

    if [ -n "$proxy_name" ] && ! _is_protected_yaml_name "$proxy_name"; then
        _remove_node_from_yaml "$proxy_name" || {
            return 1
        }
    elif [ -n "$proxy_name" ]; then
        _warn "同名代理仍被 Argo/Xray/中转引用，已保留共享 YAML 条目: $proxy_name"
    fi

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "删除后的组合配置校验失败，已回滚："
        echo "$check_result"
        return 1
    fi
    local port_hopping port_hopping_mode
    port_hopping=$(printf '%s' "$node_metadata" | jq -r '.portHopping // empty')
    port_hopping_mode=$(printf '%s' "$node_metadata" | jq -r '.portHoppingMode // empty')
    if [ -n "$port_hopping" ] && [ "$port_hopping_mode" != "native" ]; then
        if [ ! -f "${backup_dir}/nft.available" ]; then
            _error "无法快照 nftables 状态，拒绝删除使用 nftables 端口跳跃的节点。"
            return 1
        fi
        if ! _nft_apply_redirect_rule delete "${port_hopping%-*}" "${port_hopping#*-}" "$port" "singboxlite-hy2-hop-${tag}" \
            || ! _save_nftables_rules; then
            _error "删除节点的 nftables 跳跃规则失败，正在回滚完整删除事务。"
            return 1
        fi
    fi
    delete_restart_attempted=1
    if ! _manage_service restart; then
        _error "服务重启失败，正在恢复删除前状态。"
        return 1
    fi
    _safe_remove_main_credential "$cert_path"
    _safe_remove_main_credential "$key_path"
    delete_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "删除事务快照目录清理失败: $backup_dir"
    _success "节点 ${display_name} 已删除！"
)

_delete_all_main_nodes_locked() (
    _validate_protected_yaml_metadata || return 1
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    [ -n "$primary_nodes" ] || { _warning "没有可删除的主 sing-box 节点。"; return 0; }

    local backup_dir names_file credential_paths_file hop_file
    backup_dir=$(mktemp -d /tmp/.singbox-delete-all.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建批量删除事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        return 1
    fi
    local delete_all_committed=0 delete_all_restart_attempted=0
    trap 'delete_all_rc=$?; trap - EXIT INT TERM; if [ "$delete_all_committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$delete_all_restart_attempted" "批量删除"; then delete_all_rc=1; fi; fi; exit "$delete_all_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    names_file="$backup_dir/names"
    credential_paths_file="$backup_dir/credential-paths"
    hop_file="$backup_dir/hops"
    if ! : > "$names_file" || ! : > "$credential_paths_file" || ! : > "$hop_file"; then
        return 1
    fi

    local node node_fields tag type port proxy_name cert key
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        node_fields=$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring),(.tls.certificate_path // ""),(.tls.key_path // "")] | @tsv') || return 1
        IFS=$'\t' read -r tag type port cert key <<< "$node_fields"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        if [ -n "$proxy_name" ]; then printf '%s\n' "$proxy_name" >> "$names_file" || return 1; fi
        if [ -n "$cert" ]; then printf '%s\n' "$cert" >> "$credential_paths_file" || return 1; fi
        if [ -n "$key" ]; then printf '%s\n' "$key" >> "$credential_paths_file" || return 1; fi
    done <<< "$primary_nodes"
    if ! jq -r 'to_entries[]? | select(.value.portHopping) | [.key,.value.portHopping,(.value.portHoppingMode // "")] | @tsv' "$METADATA_FILE" 2>/dev/null > "$hop_file"; then
        return 1
    fi

    # 批量删除包括 Argo (入站与元数据全清), Xray/中转不在 inbounds 里不受影响。
    if [ -s "$ARGO_METADATA_FILE" ] && ! jq empty "$ARGO_METADATA_FILE" >/dev/null 2>&1; then
        _error "Argo 元数据无效，拒绝批量删除。"
        return 1
    fi
    if ! _atomic_modify_json "$CONFIG_FILE" '
        [.inbounds[]? | (.tag // "")] as $removed
        | [.route.rules[]? | .inbound as $in | select(($in | type) == "string" and ($removed | index($in) != null)) | .outbound | select(. != "direct" and . != "block" and . != "warp")] as $removed_outbounds
        | .inbounds = []
        | .route = (.route // {"rules":[]})
        | .route.rules = ((.route.rules // []) | map(select(.inbound as $ib | [$ib] | flatten | map(select(. as $e | ($removed | index($e)) != null)) | length == 0)))
        | .outbounds = ((.outbounds // []) | map(select((.tag as $tag | $removed_outbounds | index($tag)) == null)))
    '; then
        return 1
    fi
    _atomic_modify_json "$METADATA_FILE" '{}' || {
        return 1
    }
    # 批量删除后如 WARP 启用，把它的规则贴回去。
    if _warp_enabled 2>/dev/null; then
        _warp_apply_config --offline || return 1
    fi
    if [ -f "$ARGO_METADATA_FILE" ]; then
        printf '%s\n' '{}' > "$ARGO_METADATA_FILE" || return 1
    fi

    sort -u "$names_file" | while IFS= read -r proxy_name; do
        [ -n "$proxy_name" ] || continue
        if _is_protected_yaml_name "$proxy_name"; then
            _warn "共享 YAML 条目仍归属 Argo/Xray/中转，已保留: $proxy_name"
        else
            _remove_node_from_yaml "$proxy_name" || exit 1
        fi
    done
    local yaml_pipeline_status=("${PIPESTATUS[@]}")
    if [ "${yaml_pipeline_status[0]:-1}" -ne 0 ] || [ "${yaml_pipeline_status[1]:-1}" -ne 0 ]; then
        return 1
    fi

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "批量删除后的组合配置校验失败，已回滚："
        echo "$check_result"
        return 1
    fi

    local nft_cleanup_needed=0 nft_cleanup_failed=0
    while IFS=$'\t' read -r tag hop hop_mode; do
        [ -n "$tag" ] && [ -n "$hop" ] || continue
        if [ "$hop_mode" != "native" ]; then
            local target_port
            target_port=$(printf '%s' "$tag" | grep -oE '[0-9]+$')
            nft_cleanup_needed=1
            if [ ! -f "${backup_dir}/nft.available" ]; then
                nft_cleanup_failed=1
                break
            fi
            _nft_apply_redirect_rule delete "${hop%-*}" "${hop#*-}" "$target_port" "singboxlite-hy2-hop-${tag}" || {
                nft_cleanup_failed=1
                break
            }
        fi
    done < "$hop_file"
    if [ "$nft_cleanup_failed" -ne 0 ] || { [ "$nft_cleanup_needed" -eq 1 ] && ! _save_nftables_rules; }; then
        _error "批量删除 nftables 跳跃规则失败，正在回滚完整事务。"
        return 1
    fi

    delete_all_restart_attempted=1
    if ! _manage_service restart; then
        _error "服务重启失败，已恢复删除前状态。"
        return 1
    fi

    sort -u "$credential_paths_file" | while IFS= read -r path; do _safe_remove_main_credential "$path"; done
    delete_all_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "批量删除事务快照目录清理失败: $backup_dir"
    _success "主 sing-box 节点（含 Argo）已全部删除；Xray、中转配置已保留。"
)

_delete_node() {
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then _warning "当前没有可由主节点菜单删除的节点。"; return; fi
    _info "--- 节点删除 ---"

    local inbound_tags=() inbound_ports=() inbound_types=() display_names=() proxy_names=()
    local i=1 node tag type port proxy_name meta_name display_name
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        meta_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
        display_name=${proxy_name:-${meta_name:-$tag}}
        inbound_tags+=("$tag"); inbound_ports+=("$port"); inbound_types+=("$type")
        display_names+=("$display_name"); proxy_names+=("$proxy_name")
        echo -e "  ${CYAN}$i)${NC} ${display_name} (${YELLOW}${type}${NC}) @ ${port}"
        ((i++))
    done <<< "$primary_nodes"

    echo ""
    echo -e "  ${RED}99)${NC} 删除所有节点（包括 Argo，保留 Xray/中转）"
    local num
    read -r -p "请输入要删除的节点编号 (输入 0 返回): " num
    [[ "$num" =~ ^[0-9]+$ ]] || return
    [ "$num" -eq 0 ] && return
    if [ "$num" -eq 99 ]; then
        local confirm_all
        read -r -p "$(echo -e ${RED}"确定删除所有主 sing-box 节点? 输入 yes 确认: "${NC})" confirm_all
        [ "$confirm_all" = "yes" ] || { _info "删除已取消。"; return; }
        _with_state_lock _delete_all_main_nodes_locked
        return
    fi
    local count=${#inbound_tags[@]}
    [ "$num" -le "$count" ] || { _error "编号超出范围。"; return; }
    local index=$((num - 1)) confirm
    read -r -p "$(echo -e ${YELLOW}"确定要删除节点 ${display_names[$index]} 吗? (y/N): "${NC})" confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { _info "删除已取消。"; return; }
    _with_state_lock _delete_one_main_node_locked \
        "${inbound_tags[$index]}" "${inbound_types[$index]}" "${inbound_ports[$index]}" \
        "${display_names[$index]}" "${proxy_names[$index]}"
}

_check_config() {
    _info "正在按服务真实启动方式检查 config.json + relay.json..."
    _ensure_relay_config || return 1
    local result
    if result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _success "config.json + relay.json 组合配置校验通过。"
        return 0
    else
        _error "组合配置检查失败:"
        echo "$result"
        return 1
    fi
}

_apply_dns_config() {
    _with_state_lock _apply_dns_config_locked "$@"
}

_apply_dns_config_locked() {
    local dns_address="$1"
    local dns_strategy="$2"
    local tmp_file
    tmp_file=$(mktemp "${CONFIG_FILE}.dns.tmp.XXXXXX") || return 1
    local backup_file="${CONFIG_FILE}.bak_dns_$(date +%Y%m%d_%H%M%S)"
    local check_result

    _ensure_relay_config || { rm -f "$tmp_file"; return 1; }

    local new_dns
    new_dns=$(_build_dns_config_json "$dns_address" "$dns_strategy") || {
        _error "DNS 地址格式不受支持。"
        rm -f "$tmp_file"
        return 1
    }
    if ! jq --argjson dns "$new_dns" --arg strategy "$dns_strategy" '
        .dns = $dns
        | .route = (.route // {"rules":[]})
        | .route.default_domain_resolver = {"server": ($dns.final // "dns-local"), "strategy": $strategy}
    ' "$CONFIG_FILE" > "$tmp_file"; then
        _error "生成 DNS 配置失败。"
        rm -f "$tmp_file"
        return 1
    fi

    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$tmp_file" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新的 DNS 配置未通过 config.json + relay.json 组合校验，原配置未修改："
        echo "$check_result"
        rm -f "$tmp_file"
        return 1
    fi

    chmod 600 "$tmp_file" 2>/dev/null || true
    if ! cp -p "$CONFIG_FILE" "$backup_file" || ! mv -f "$tmp_file" "$CONFIG_FILE"; then
        _error "保存 DNS 配置失败。"
        rm -f "$tmp_file"
        return 1
    fi
    chmod 600 "$CONFIG_FILE" "$backup_file" 2>/dev/null || true

    if ! _manage_service restart; then
        _error "DNS 修改后服务重启失败，正在回滚。"
        cp -p "$backup_file" "$CONFIG_FILE"
        _manage_service restart >/dev/null 2>&1 || true
        return 1
    fi
    _success "DNS 配置已保存并通过组合校验，备份文件：${backup_file}"
}

_dns_config_menu() {
    local current_address current_strategy choice dns_address dns_strategy

    while true; do
        current_address=$(jq -r '
            (.dns.servers[]? | select(.tag == "dns-local")) as $s
            | if $s.type == "local" then "local"
              elif $s.type == "https" then "https://" + $s.server + (if ($s.server_port // 443) == 443 then "" else ":" + ($s.server_port|tostring) end) + ($s.path // "/dns-query")
              elif $s.type == "tls" then "tls://" + $s.server + (if ($s.server_port // 853) == 853 then "" else ":" + ($s.server_port|tostring) end)
              elif ($s.type == "tcp" or $s.type == "udp") then $s.type + "://" + $s.server + (if ($s.server_port // 53) == 53 then "" else ":" + ($s.server_port|tostring) end)
              else "未设置" end
        ' "$CONFIG_FILE" 2>/dev/null)
        current_strategy=$(jq -r '.dns.strategy // "prefer_ipv4"' "$CONFIG_FILE" 2>/dev/null)
        [ -z "$current_address" ] || [ "$current_address" = "null" ] && current_address="未设置"
        [ -z "$current_strategy" ] || [ "$current_strategy" = "null" ] && current_strategy="prefer_ipv4"

        clear
        echo -e "${CYAN}"
        echo "  ╔═══════════════════════════════════════╗"
        echo "  ║          sing-box DNS 设置            ║"
        echo "  ╚═══════════════════════════════════════╝"
        echo -e "${NC}"
        echo -e "  当前 DNS:  ${GREEN}${current_address}${NC}"
        echo -e "  当前策略:  ${GREEN}${current_strategy}${NC}"
        echo ""
        echo -e "    ${GREEN}[1]${NC} 系统 DNS（local）"
        echo -e "    ${GREEN}[2]${NC} 阿里 DNS（DoH）"
        echo -e "    ${GREEN}[3]${NC} 腾讯 DNSPod（DoH）"
        echo -e "    ${GREEN}[4]${NC} Cloudflare（DoH）"
        echo -e "    ${GREEN}[5]${NC} Google（DoH）"
        echo -e "    ${GREEN}[6]${NC} 自定义 DNS 地址"
        echo -e "    ${GREEN}[7]${NC} 修改域名解析策略"
        echo -e "    ${GREEN}[8]${NC} 查看完整 DNS 配置"
        echo ""
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        read -r -p "  请输入选项 [0-8]: " choice

        dns_address=""
        dns_strategy="$current_strategy"
        case "$choice" in
            1) dns_address="local" ;;
            2) dns_address="https://dns.alidns.com/dns-query" ;;
            3) dns_address="https://doh.pub/dns-query" ;;
            4) dns_address="https://1.1.1.1/dns-query" ;;
            5) dns_address="https://dns.google/dns-query" ;;
            6)
                echo ""
                echo "  支持 local、IP、udp://、tcp://、tls://、https:// 等 sing-box DNS 地址。"
                read -r -p "  请输入 DNS 地址（留空取消）: " dns_address
                [ -z "$dns_address" ] && continue
                if [[ "$dns_address" =~ [[:space:]] ]]; then
                    _error "DNS 地址不能包含空白字符。"
                    read -n 1 -s -r -p "按任意键继续..."
                    continue
                fi
                ;;
            7)
                echo ""
                echo "    1) prefer_ipv4（推荐，IPv4 优先）"
                echo "    2) prefer_ipv6（IPv6 优先）"
                echo "    3) ipv4_only（仅 IPv4）"
                echo "    4) ipv6_only（仅 IPv6）"
                read -r -p "  请选择解析策略 [1-4]: " strategy_choice
                case "$strategy_choice" in
                    1) dns_strategy="prefer_ipv4" ;;
                    2) dns_strategy="prefer_ipv6" ;;
                    3) dns_strategy="ipv4_only" ;;
                    4) dns_strategy="ipv6_only" ;;
                    *) _error "无效输入。"; read -n 1 -s -r -p "按任意键继续..."; continue ;;
                esac
                dns_address="$current_address"
                if [ "$dns_address" = "未设置" ]; then
                    dns_address="local"
                fi
                ;;
            8)
                echo ""
                jq '.dns' "$CONFIG_FILE" 2>/dev/null || _error "无法读取 DNS 配置。"
                echo ""
                read -n 1 -s -r -p "按任意键继续..."
                continue
                ;;
            0) return ;;
            *) _error "无效输入，请重试。"; read -n 1 -s -r -p "按任意键继续..."; continue ;;
        esac

        echo ""
        _info "准备设置 DNS 为 ${dns_address}，解析策略为 ${dns_strategy}。"
        read -r -p "  确认保存并重启 sing-box？[Y/n]: " confirm
        if [[ "$confirm" =~ ^[Nn]$ ]]; then
            continue
        fi
        _apply_dns_config "$dns_address" "$dns_strategy"
        echo ""
        read -n 1 -s -r -p "按任意键继续..."
    done
}

_detect_main_node_variant() {
    local tag="$1"
    jq -r --arg tag "$tag" '
        .inbounds[]? | select(.tag == $tag) |
        if .type == "vless" and (.tls.reality.enabled // false) and .transport.type == "xhttp" then "vless-xhttp-reality-enc"
        elif .type == "vless" and (.tls.reality.enabled // false) then "vless-reality"
        elif .type == "vless" and .transport.type == "xhttp" and (.tls.enabled // false) then "vless-xhttp-enc-tls"
        elif .type == "vless" and .transport.type == "xhttp" then "vless-xhttp-enc"
        elif .type == "vless" and .transport.type == "ws" then "vless-ws-tls"
        elif .type == "vless" and .transport.type == "grpc" then "vless-grpc-tls"
        elif .type == "vless" and (.decryption != null) then "vless-enc-tcp"
        elif .type == "vless" then "vless-tcp"
        elif .type == "trojan" and .transport.type == "ws" then "trojan-ws-tls"
        elif .type == "anytls" and (.tls.reality.enabled // false) then "any-reality"
        elif .type == "anytls" then "anytls"
        elif .type == "hysteria2" then "hysteria2"
        elif .type == "tuic" then "tuic"
        elif .type == "shadowtls" then "shadowsocks-shadowtls"
        elif .type == "shadowsocks" then "shadowsocks"
        elif .type == "socks" then "socks"
        else "unsupported"
        end
    ' "$CONFIG_FILE" 2>/dev/null | head -n 1
}

_normalize_client_server() {
    local value="$1"
    value="${value#[}"
    value="${value%]}"
    printf '%s' "$value"
}

_legacy_link_server() {
    local link="$1" authority
    [ -n "$link" ] || return 1
    authority="${link#*://}"
    authority="${authority%%[/?#]*}"
    authority="${authority##*@}"
    if [[ "$authority" == \[*\]:* ]]; then
        authority="${authority#\[}"
        authority="${authority%%\]*}"
    else
        authority="${authority%:*}"
    fi
    [ -n "$authority" ] || return 1
    printf '%s' "$authority"
}

_validate_tls_key_pair() {
    local cert_path="$1" key_path="$2" cert_pub key_pub
    # ACME 证书常用符号链接, 能解析为普通文件就保留原路径, 续签无需再改节点。
    [ -f "$cert_path" ] || { _error "证书文件不存在或链接失效: $cert_path"; return 1; }
    [ -f "$key_path" ] || { _error "私钥文件不存在或链接失效: $key_path"; return 1; }
    openssl x509 -in "$cert_path" -noout >/dev/null 2>&1 || { _error "证书格式无效。"; return 1; }
    openssl pkey -in "$key_path" -noout >/dev/null 2>&1 || { _error "私钥格式无效或需要交互密码。"; return 1; }
    cert_pub=$(openssl x509 -in "$cert_path" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
    key_pub=$(openssl pkey -in "$key_path" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
    [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ] || { _error "证书与私钥不匹配。"; return 1; }
}

# 以服务器配置和规范化元数据为唯一事实源，完整重建客户端 YAML 与分享链接。
_refresh_modified_node_artifacts() {
    local tag="$1" old_proxy_name="$2"
    local node variant port metadata name client_server share_link proxy_name
    node=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1) || return 1
    [ -n "$node" ] || { _error "无法重建节点产物：节点不存在。"; return 1; }
    variant=$(_detect_main_node_variant "$tag")
    [ "$variant" != "unsupported" ] || { _error "暂不支持修改该节点类型。"; return 1; }
    port=$(printf '%s' "$node" | jq -r '.listen_port') || return 1
    metadata=$(jq -c --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    name=$(printf '%s' "$metadata" | jq -r '.name // empty')
    proxy_name="$old_proxy_name"
    if [ -z "$proxy_name" ]; then
        proxy_name=$(_find_proxy_name "$port" "$(printf '%s' "$node" | jq -r '.type')" "$tag")
    fi
    [ -n "$name" ] || name="$proxy_name"
    [ -n "$name" ] || name="$tag"
    client_server=$(printf '%s' "$metadata" | jq -r '.clientServer // empty')
    if [ -z "$client_server" ] && [ -n "$proxy_name" ]; then
        client_server=$(_get_proxy_field "$proxy_name" '.server // ""')
    fi
    if [ -z "$client_server" ]; then
        share_link=$(printf '%s' "$metadata" | jq -r '.share_link // empty')
        client_server=$(_legacy_link_server "$share_link" 2>/dev/null || true)
    fi
    [ -n "$client_server" ] || client_server=$(_get_public_ip)
    client_server=$(_normalize_client_server "$client_server")
    [ -n "$client_server" ] || { _error "无法确定客户端连接地址。"; return 1; }

    _atomic_modify_json "$METADATA_FILE" '
        . + {($tag): ((.[$tag] // {}) + {
            name:$name, owner:"singbox-main", variant:$variant, clientServer:$server
        } | if has("yaml") then . else .yaml = ($variant != "any-reality") end)}
    ' --arg tag "$tag" --arg name "$name" --arg variant "$variant" --arg server "$client_server" || return 1

    local yaml_enabled
    yaml_enabled=$(jq -r --arg tag "$tag" '.[$tag].yaml // true' "$METADATA_FILE" 2>/dev/null)
    if [ "$yaml_enabled" = "true" ]; then
        [ -n "$proxy_name" ] || { _error "找不到节点对应的 Clash YAML 条目。"; return 1; }
        export OLD_NAME="$proxy_name" NEW_NAME="$name" NODE_SERVER="$client_server" NODE_PORT="$port"
        _atomic_modify_yaml "$CLASH_YAML_FILE" '
            (.proxies[] | select(.name == strenv(OLD_NAME))) |=
                (.name = strenv(NEW_NAME) | .server = strenv(NODE_SERVER) | .port = (env(NODE_PORT) | tonumber))
            | (.proxy-groups[].proxies[] | select(. == strenv(OLD_NAME))) = strenv(NEW_NAME)
        ' || return 1
        proxy_name="$name"
    fi

    local uuid password username method sni public_key short_id cert_path key_path skip_verify
    local path service_name obfs_password hop up down inner_tag shadow_password
    case "$variant" in
        vless-reality)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
            public_key=$(jq -r --arg tag "$tag" '.[$tag].publicKey // empty' "$METADATA_FILE")
            short_id=$(printf '%s' "$node" | jq -r '.tls.reality.short_id[0] // empty')
            [ -n "$public_key" ] || { _error "Reality 公钥元数据缺失，无法安全重建客户端配置。"; return 1; }
            if [ "$yaml_enabled" = "true" ]; then
                export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_PUBLIC_KEY="$public_key" NODE_SHORT_ID="$short_id"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .servername = strenv(NODE_SNI) | .["reality-opts"]["public-key"] = strenv(NODE_PUBLIC_KEY) | .["reality-opts"]["short-id"] = strenv(NODE_SHORT_ID))' || return 1
            fi
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$sni" "$public_key" "$short_id" "xtls-rprx-vision" || return 1
            ;;
        vless-xhttp-reality-enc)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
            public_key=$(jq -r --arg tag "$tag" '.[$tag].publicKey // empty' "$METADATA_FILE")
            short_id=$(printf '%s' "$node" | jq -r '.tls.reality.short_id[0] // empty')
            path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
            enc_key=$(jq -r --arg tag "$tag" '.[$tag].encryption // empty' "$METADATA_FILE")
            [ -n "$public_key" ] || { _error "Reality 公钥元数据缺失，无法安全重建客户端配置。"; return 1; }
            if [ "$yaml_enabled" = "true" ]; then
                export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_PUBLIC_KEY="$public_key" NODE_SHORT_ID="$short_id" NODE_PATH="$path" NODE_ENC="$enc_key"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .network = "xhttp" | .flow = "xtls-rprx-vision" | .encryption = strenv(NODE_ENC) | .servername = strenv(NODE_SNI) | .["reality-opts"]["public-key"] = strenv(NODE_PUBLIC_KEY) | .["reality-opts"]["short-id"] = strenv(NODE_SHORT_ID) | .["xhttp-opts"].path = strenv(NODE_PATH) | del(.["xhttp-opts"].mode))' || return 1
            fi
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$sni" "$public_key" "$short_id" "$path" "$enc_key" || return 1
            ;;
        vless-ws-tls|vless-grpc-tls)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_SKIP_VERIFY="$skip_verify"
            if [ "$variant" = "vless-ws-tls" ]; then
                path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
                export NODE_PATH="$path"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .sni = strenv(NODE_SNI) | ."skip-cert-verify" = (strenv(NODE_SKIP_VERIFY) == "true") | .["ws-opts"].path = strenv(NODE_PATH) | .["ws-opts"].headers.Host = strenv(NODE_SNI))' || return 1
                _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$sni" "$path" "$skip_verify" "$cert_path" || return 1
            else
                service_name=$(printf '%s' "$node" | jq -r '.transport.service_name // empty')
                export NODE_SERVICE="$service_name"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .servername = strenv(NODE_SNI) | ."skip-cert-verify" = (strenv(NODE_SKIP_VERIFY) == "true") | .["grpc-opts"]["grpc-service-name"] = strenv(NODE_SERVICE))' || return 1
                _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$sni" "$service_name" "$skip_verify" "$cert_path" || return 1
            fi
            ;;
        vless-xhttp-enc-tls)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
            enc_key=$(jq -r --arg tag "$tag" '.[$tag].encryption // empty' "$METADATA_FILE")
            export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_PATH="$path" NODE_ENC="$enc_key"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .flow = "xtls-rprx-vision" | .encryption = strenv(NODE_ENC) | .servername = strenv(NODE_SNI) | ."skip-cert-verify" = false | .port = 443 | .alpn = ["h2"] | .ech = true | .["xhttp-opts"].path = strenv(NODE_PATH) | del(.["xhttp-opts"].mode) | .["xhttp-opts"].headers.Host = strenv(NODE_SNI))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "443" "$tag" "$uuid" "$sni" "$path" "false" "$cert_path" "$enc_key" || return 1
            ;;
        vless-xhttp-enc)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
            host=$(jq -r --arg tag "$tag" '.[$tag].host // empty' "$METADATA_FILE")
            [ -n "$host" ] || host=$(_get_proxy_field "$name" '.servername // .["xhttp-opts"].headers.Host // ""')
            [ -n "$host" ] || host="$DEFAULT_SNI"
            enc_key=$(jq -r --arg tag "$tag" '.[$tag].encryption // empty' "$METADATA_FILE")
            export NODE_UUID="$uuid" NODE_HOST="$host" NODE_PATH="$path" NODE_ENC="$enc_key"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .port = 443 | .flow = "xtls-rprx-vision" | .encryption = strenv(NODE_ENC) | .tls = true | .alpn = ["h2"] | .servername = strenv(NODE_HOST) | ."skip-cert-verify" = false | .["xhttp-opts"].path = strenv(NODE_PATH) | del(.["xhttp-opts"].mode) | .["xhttp-opts"].headers.Host = strenv(NODE_HOST))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "443" "$tag" "$uuid" "$host" "$path" "$enc_key" || return 1
            ;;
        vless-enc-tcp)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            enc_key=$(jq -r --arg tag "$tag" '.[$tag].encryption // empty' "$METADATA_FILE")
            [ -n "$enc_key" ] || { _error "ENC 密钥元数据缺失，无法重建客户端配置。"; return 1; }
            export NODE_UUID="$uuid" NODE_ENC="$enc_key"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .flow = "xtls-rprx-vision" | .encryption = strenv(NODE_ENC) | .network = "tcp" | .tls = false | .udp = true)' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$enc_key" || return 1
            ;;
        vless-tcp)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            export NODE_UUID="$uuid"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))).uuid = strenv(NODE_UUID)' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" || return 1
            ;;
        trojan-ws-tls)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_PATH="$path" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.password = strenv(NODE_PASSWORD) | .sni = strenv(NODE_SNI) | ."skip-cert-verify" = (strenv(NODE_SKIP_VERIFY) == "true") | .["ws-opts"].path = strenv(NODE_PATH) | .["ws-opts"].headers.Host = strenv(NODE_SNI))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$password" "$sni" "$path" "$skip_verify" "$cert_path" || return 1
            ;;
        anytls)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.password = strenv(NODE_PASSWORD) | .sni = strenv(NODE_SNI) | ."skip-cert-verify" = (strenv(NODE_SKIP_VERIFY) == "true"))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$password" "$sni" "$skip_verify" "$cert_path" || return 1
            ;;
        any-reality)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
            public_key=$(jq -r --arg tag "$tag" '.[$tag].publicKey // empty' "$METADATA_FILE")
            short_id=$(printf '%s' "$node" | jq -r '.tls.reality.short_id[0] // empty')
            [ -n "$public_key" ] || { _error "Any-Reality 公钥元数据缺失，无法安全重建分享链接。"; return 1; }
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$password" "$sni" "$public_key" "$short_id" || return 1
            ;;
        hysteria2)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            obfs_password=$(printf '%s' "$node" | jq -r '.obfs.password // empty')
            hop=$(jq -r --arg tag "$tag" '.[$tag].portHopping // empty' "$METADATA_FILE")
            up=$(jq -r --arg tag "$tag" '.[$tag].up // "100"' "$METADATA_FILE")
            down=$(jq -r --arg tag "$tag" '.[$tag].down // "100"' "$METADATA_FILE")
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_OBFS="$obfs_password" NODE_HOP="$hop" NODE_UP="$up" NODE_DOWN="$down"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.password = strenv(NODE_PASSWORD) | .sni = strenv(NODE_SNI) | .up = (env(NODE_UP) | tonumber) | .down = (env(NODE_DOWN) | tonumber))' || return 1
            if [ -n "$obfs_password" ]; then
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.obfs = "salamander" | ."obfs-password" = strenv(NODE_OBFS))' || return 1
            else
                _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == strenv(NEW_NAME)) | .obfs, .proxies[] | select(.name == strenv(NEW_NAME)) | ."obfs-password")' || return 1
            fi
            if [ -n "$hop" ]; then
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))).ports = strenv(NODE_HOP)' || return 1
            else
                _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == strenv(NEW_NAME)) | .ports)' || return 1
            fi
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$password" "$sni" "$obfs_password" "$hop" || return 1
            ;;
        tuic)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            export NODE_UUID="$uuid" NODE_PASSWORD="$password" NODE_SNI="$sni"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.uuid = strenv(NODE_UUID) | .password = strenv(NODE_PASSWORD) | .sni = strenv(NODE_SNI))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$uuid" "$password" "$sni" || return 1
            ;;
        shadowsocks)
            method=$(printf '%s' "$node" | jq -r '.method')
            password=$(printf '%s' "$node" | jq -r '.password')
            export NODE_METHOD="$method" NODE_PASSWORD="$password"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.cipher = strenv(NODE_METHOD) | .password = strenv(NODE_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$method" "$password" || return 1
            ;;
        shadowsocks-shadowtls)
            inner_tag=$(printf '%s' "$node" | jq -r '.detour // empty')
            shadow_password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.handshake.server // empty')
            method=$(jq -r --arg tag "$inner_tag" '.inbounds[]? | select(.tag == $tag) | .method // empty' "$CONFIG_FILE")
            password=$(jq -r --arg tag "$inner_tag" '.inbounds[]? | select(.tag == $tag) | .password // empty' "$CONFIG_FILE")
            export NODE_METHOD="$method" NODE_PASSWORD="$password" NODE_SHADOW_PASSWORD="$shadow_password" NODE_SNI="$sni"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.cipher = strenv(NODE_METHOD) | .password = strenv(NODE_PASSWORD) | .["plugin-opts"].host = strenv(NODE_SNI) | .["plugin-opts"].password = strenv(NODE_SHADOW_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$method" "$password" "$shadow_password" "$sni" || return 1
            ;;
        socks)
            username=$(printf '%s' "$node" | jq -r '.users[0].username')
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            export NODE_USERNAME="$username" NODE_PASSWORD="$password"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME))) |= (.username = strenv(NODE_USERNAME) | .password = strenv(NODE_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$port" "$tag" "$username" "$password" || return 1
            ;;
    esac

    if [ -n "${cert_path:-}" ] && [ -n "${key_path:-}" ]; then
        local cert_mode="custom" cert_sha
        [[ "$cert_path" == "$SINGBOX_DIR/"* && "$key_path" == "$SINGBOX_DIR/"* ]] && cert_mode="self_signed"
        cert_sha=$(_cert_sha256_hex "$cert_path" 2>/dev/null || true)
        _atomic_modify_json "$METADATA_FILE" '.[$tag] += {serverName:$sni,certMode:$mode,certificatePath:$cert,keyPath:$key,certSha256:$sha,skipVerify:($skip == "true")}' \
            --arg tag "$tag" --arg sni "${sni:-}" --arg mode "$cert_mode" --arg cert "$cert_path" --arg key "$key_path" --arg sha "$cert_sha" --arg skip "${skip_verify:-false}" || return 1
    elif [ -n "${sni:-}" ]; then
        _atomic_modify_json "$METADATA_FILE" '.[$tag].serverName = $sni' --arg tag "$tag" --arg sni "$sni" || return 1
    elif [ "$variant" = "vless-xhttp-enc" ] && [ -n "${host:-}" ]; then
        _atomic_modify_json "$METADATA_FILE" '.[$tag].host = $host' --arg tag "$tag" --arg host "$host" || return 1
    fi
}

_modify_port() (
    local preset_tag="${1:-}"
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then
        _warning "当前没有可由主节点菜单修改的节点。"
        return
    fi

    _info "--- 修改节点端口 ---"

    # 列出所有节点
    local inbound_tags=()
    local inbound_ports=()
    local inbound_types=()
    local display_names=()

    local i=1 preset_num=""
    # [资源优化] 合并3次jq为1次 + 使用公共函数 _find_proxy_name 替代内联查找
    local node
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        local tag type port
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"

        inbound_tags+=("$tag")
        inbound_ports+=("$port")
        inbound_types+=("$type")

        # [M1] 使用公共函数替代内联重复的代理名查找逻辑
        local proxy_name_to_find=$(_find_proxy_name "$port" "$type" "$tag")

        local meta_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        local display_name=${proxy_name_to_find:-${meta_name:-$tag}}
        display_names+=("$display_name")
        [ -n "$preset_tag" ] && [ "$tag" = "$preset_tag" ] && preset_num="$i"

        echo -e "  ${CYAN}$i)${NC} ${display_name} (${YELLOW}${type}${NC}) @ ${GREEN}${port}${NC}"
        ((i++))
    done <<< "$primary_nodes"

    local num=""
    if [ -n "$preset_tag" ]; then
        [ -n "$preset_num" ] || { _error "指定的节点不存在或不可修改。"; return 1; }
        num="$preset_num"
    else
        read -r -p "请输入要修改端口的节点编号 (输入 0 返回): " num
    fi

    [[ ! "$num" =~ ^[0-9]+$ ]] || [ "$num" -eq 0 ] && return

    local count=${#inbound_tags[@]}
    if [ "$num" -gt "$count" ]; then
        _error "编号超出范围。"
        return
    fi

    local index=$((num - 1))
    local tag_to_modify=${inbound_tags[$index]}
    local type_to_modify=${inbound_types[$index]}
    local old_port=${inbound_ports[$index]}
    local display_name_to_modify=${display_names[$index]}
    local selected_detour selected_metadata
    if ! selected_detour=$(jq -r --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag) | .detour // empty' "$CONFIG_FILE" 2>/dev/null); then
        _error "无法读取所选节点的 detour 信息。"
        return 1
    fi
    selected_metadata=$(jq -cS --arg tag "$tag_to_modify" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || {
        _error "无法读取所选节点元数据。"
        return 1
    }
    local shadowtls_inner_tag=""
    if [ "$type_to_modify" = "shadowtls" ]; then
        shadowtls_inner_tag="$selected_detour"
        [ -n "$shadowtls_inner_tag" ] || { _error "ShadowTLS 外层缺少 detour，拒绝修改以避免产生孤儿节点。"; return 1; }
    fi
    local hop_info=""
    local hop_mode=""
    local hop_range_input=""
    local final_hop_info=""
    local final_hop_start=""
    local final_hop_end=""

    _info "当前节点: ${display_name_to_modify} (${type_to_modify})"
    _info "当前端口: ${old_port}"

    if [ "$type_to_modify" = "hysteria2" ] && [ -f "$METADATA_FILE" ] && jq -e ".\"$tag_to_modify\"" "$METADATA_FILE" >/dev/null 2>&1; then
        hop_info=$(jq -r ".\"$tag_to_modify\".portHopping // \"\"" "$METADATA_FILE" 2>/dev/null)
        hop_mode=$(jq -r ".\"$tag_to_modify\".portHoppingMode // \"\"" "$METADATA_FILE" 2>/dev/null)
        if [ -n "$hop_info" ] && [ -z "$hop_mode" ]; then
            if jq -e --arg prefix "${tag_to_modify}-hop-" '.inbounds[] | select(.tag | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then
                hop_mode="native"
            else
                hop_mode="nftables"
            fi
        fi
    fi

    read -r -p "请输入新的端口号: " new_port

    # 验证端口
    if [[ ! "$new_port" =~ ^[1-9][0-9]*$ ]] || [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
        _error "无效的端口号！"
        return
    fi

    if [ "$new_port" -eq "$old_port" ]; then
        _warning "新端口与当前端口相同，无需修改。"
        return
    fi

    local listen_proto="tcp"
    [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]] && listen_proto="udp"
    [ "$type_to_modify" = "shadowsocks" ] && listen_proto="tcp+udp"
    if _check_port_conflict "$new_port" "$listen_proto" "false" "$tag_to_modify"; then return; fi

    if [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]]; then
        local new_port_hop_conflict
        new_port_hop_conflict=$(_find_udp_hop_conflict_in_range "$new_port" "$new_port" "$tag_to_modify")
        if [ -n "$new_port_hop_conflict" ]; then
            local c_tag c_name c_range c_mode
            IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$new_port_hop_conflict"
            _error "新端口 ${new_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
            _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口。"
            return
        fi
    fi

    if [ -n "$hop_info" ]; then
        _info "检测到当前 HY2 节点启用了端口跳跃 (${hop_mode:-unknown}): ${hop_info}"
        read -r -p "请输入新的端口跳跃范围（直接回车保留原范围，输入 none 关闭）: " hop_range_input
        if [ -z "$hop_range_input" ]; then
            final_hop_info="$hop_info"
        elif [ "$hop_range_input" = "none" ]; then
            final_hop_info=""
        else
            if [[ ! "$hop_range_input" =~ ^[1-9][0-9]*-[1-9][0-9]*$ ]]; then
                _error "端口跳跃范围格式无效，应为 start-end。"
                return
            fi
            final_hop_start="${hop_range_input%-*}"
            final_hop_end="${hop_range_input#*-}"
            if [ "$final_hop_start" -lt 1 ] || [ "$final_hop_end" -gt 65535 ] || [ "$final_hop_start" -gt "$final_hop_end" ]; then
                _error "端口跳跃范围无效。"
                return
            fi
            local pf_conflict
            pf_conflict=$(_find_pf_udp_conflict_in_range "$final_hop_start" "$final_hop_end")
            if [ -n "$pf_conflict" ]; then
                local c_port c_name c_net c_target
                IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                _error "端口跳跃范围 ${hop_range_input} 覆盖了已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                _error "请调整跳跃范围或先删除/修改该端口转发规则。"
                return
            fi
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$final_hop_start" "$final_hop_end" "$tag_to_modify")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "端口跳跃范围 ${hop_range_input} 与已有跳跃范围 ${c_range} 重叠。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请调整跳跃范围。"
                return
            fi
            final_hop_info="$hop_range_input"
        fi
    fi

    if [ -n "$final_hop_info" ]; then
        final_hop_start="${final_hop_info%-*}"
        final_hop_end="${final_hop_info#*-}"
        if [ "$hop_mode" = "native" ] && [ $((10#$final_hop_end - 10#$final_hop_start + 1)) -gt 1000 ]; then
            _error "原生 HY2 跳跃最多允许 1000 个端口；当前范围包含 $((10#$final_hop_end - 10#$final_hop_start + 1)) 个。"
            return 1
        fi
    fi

    local modify_lock_owned="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        if ! command -v flock &>/dev/null; then
            _error "缺少 flock，拒绝无锁修改节点端口。"
            return 1
        fi
        exec 8>"${SINGBOX_DIR}/.singboxlite.lock" || return 1
        if ! _flock_wait 8 30; then exec 8>&-; _error "等待状态锁超时。"; return 1; fi
        export SINGBOXLITE_LOCK_HELD=1
        modify_lock_owned="true"
    fi

    local modify_backup_dir modify_restart_attempted=0
    modify_backup_dir=$(mktemp -d /tmp/.singbox-modify-port.XXXXXX) || {
        if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    }
    if ! _main_create_tx_snapshot "$modify_backup_dir"; then
        _error "无法完整创建改端口事务快照，操作尚未开始。"
        rm -rf -- "$modify_backup_dir"
        if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    fi
    local modify_committed=0
    trap 'modify_rc=$?; trap - EXIT INT TERM; if [ "$modify_committed" -ne 1 ]; then if ! _rollback_port_modify_state "$modify_backup_dir" "$modify_restart_attempted"; then modify_rc=1; fi; fi; if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi; exit "$modify_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    _validate_protected_yaml_metadata || return 1

    # 用户交互留在锁外；持锁后必须重新读取并严格比对所选对象，拒绝基于旧状态提交。
    local locked_count locked_node locked_type locked_port locked_detour locked_metadata locked_fields
    local locked_hop_info="" locked_hop_mode=""
    locked_count=$(jq -r --arg tag "$tag_to_modify" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null) || return 1
    [ "$locked_count" = "1" ] || { _error "目标节点在选择后已删除或 tag 不唯一，请重新操作。"; return 1; }
    locked_node=$(jq -c --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null) || return 1
    locked_fields=$(printf '%s' "$locked_node" | jq -r '[.type // "", (.listen_port // "" | tostring), (.detour // "")] | @tsv') || return 1
    IFS=$'\t' read -r locked_type locked_port locked_detour <<< "$locked_fields"
    if [ "$locked_type" != "$type_to_modify" ] || [ "$locked_port" != "$old_port" ] || [ "$locked_detour" != "$selected_detour" ]; then
        _error "目标节点的类型、旧端口或 detour 在选择后已变化，请重新操作。"
        return 1
    fi
    _is_argo_inbound_tag "$tag_to_modify" && { _error "目标已变为 Argo 节点，请返回重进修改菜单走 Argo 修改。"; return 1; }
    [[ "$tag_to_modify" == *"-hop-"* ]] && { _error "端口跳跃辅助节点不能单独修改。"; return 1; }
    _is_shadowtls_inner_tag "$tag_to_modify" && { _error "ShadowTLS 内层节点不能单独修改。"; return 1; }
    if [ "$type_to_modify" = "shadowtls" ]; then
        [ "$(jq -r --arg tag "$shadowtls_inner_tag" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null)" = "1" ] || {
            _error "ShadowTLS 内层节点在选择后发生变化，拒绝修改。"
            return 1
        }
    fi
    locked_metadata=$(jq -cS --arg tag "$tag_to_modify" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    if [ "$locked_metadata" != "$selected_metadata" ]; then
        _error "目标节点元数据在选择后已变化，请重新操作。"
        return 1
    fi
    if [ "$type_to_modify" = "hysteria2" ]; then
        locked_hop_info=$(printf '%s' "$locked_metadata" | jq -r '.portHopping // empty') || return 1
        locked_hop_mode=$(printf '%s' "$locked_metadata" | jq -r '.portHoppingMode // empty') || return 1
        if [ -n "$locked_hop_info" ] && [ -z "$locked_hop_mode" ]; then
            if jq -e --arg prefix "${tag_to_modify}-hop-" '.inbounds[]? | select((.tag // "") | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then
                locked_hop_mode="native"
            else
                locked_hop_mode="nftables"
            fi
        fi
        if [ "$locked_hop_info" != "$hop_info" ] || [ "$locked_hop_mode" != "$hop_mode" ]; then
            _error "目标节点的端口跳跃状态在选择后已变化，请重新操作。"
            return 1
        fi
    fi

    # 锁内重新执行所有端口和跳跃范围冲突检查，消除交互期间的 TOCTOU。
    if _check_port_conflict "$new_port" "$listen_proto" "false" "$tag_to_modify"; then
        _error "新端口在等待锁期间出现冲突，已取消修改。"
        return 1
    fi
    if [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]]; then
        local locked_new_port_hop_conflict
        locked_new_port_hop_conflict=$(_find_udp_hop_conflict_in_range "$new_port" "$new_port" "$tag_to_modify")
        [ -z "$locked_new_port_hop_conflict" ] || { _error "新端口在等待锁期间落入其他 HY2 跳跃范围，已取消修改。"; return 1; }
    fi
    if [ -n "$final_hop_info" ]; then
        local locked_pf_conflict locked_hop_conflict
        locked_pf_conflict=$(_find_pf_udp_conflict_in_range "$final_hop_start" "$final_hop_end")
        [ -z "$locked_pf_conflict" ] || { _error "新跳跃范围在等待锁期间出现端口转发冲突，已取消修改。"; return 1; }
        locked_hop_conflict=$(_find_udp_hop_conflict_in_range "$final_hop_start" "$final_hop_end" "$tag_to_modify")
        [ -z "$locked_hop_conflict" ] || { _error "新跳跃范围在等待锁期间与其他节点冲突，已取消修改。"; return 1; }
    fi

    local proposed_new_tag proposed_new_inner proposed_old_proxy_name proposed_new_proxy_name
    proposed_new_tag=$(echo "$tag_to_modify" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
    if [ "$proposed_new_tag" != "$tag_to_modify" ] && jq -e --arg tag "$proposed_new_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
        _error "新 tag 已被其他节点占用: $proposed_new_tag"
        return 1
    fi
    if [ "$proposed_new_tag" != "$tag_to_modify" ] && jq -e --arg tag "$proposed_new_tag" 'has($tag)' "$METADATA_FILE" >/dev/null 2>&1; then
        _error "新 tag 已被其他元数据占用: $proposed_new_tag"
        return 1
    fi
    if [ "$type_to_modify" = "shadowtls" ]; then
        if [[ "$shadowtls_inner_tag" == "$tag_to_modify"* ]]; then
            proposed_new_inner="${proposed_new_tag}${shadowtls_inner_tag#${tag_to_modify}}"
        else
            proposed_new_inner=$(echo "$shadowtls_inner_tag" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
        fi
        if [ "$proposed_new_inner" != "$shadowtls_inner_tag" ] && jq -e --arg tag "$proposed_new_inner" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
            _error "新的 ShadowTLS 内层 tag 已被占用: $proposed_new_inner"
            return 1
        fi
    fi

    local _mod_cert_path _mod_key_path
    _mod_cert_path=$(jq -r --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag) | .tls.certificate_path // empty' "$CONFIG_FILE" 2>/dev/null)
    _mod_key_path=$(jq -r --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag) | .tls.key_path // empty' "$CONFIG_FILE" 2>/dev/null)
    if [ "$proposed_new_tag" != "$tag_to_modify" ] \
        && [ "$_mod_cert_path" = "${SINGBOX_DIR}/${tag_to_modify}.pem" ] \
        && [ "$_mod_key_path" = "${SINGBOX_DIR}/${tag_to_modify}.key" ]; then
        local proposed_old_cert="${SINGBOX_DIR}/${tag_to_modify}.pem"
        local proposed_old_key="${SINGBOX_DIR}/${tag_to_modify}.key"
        local proposed_new_cert="${SINGBOX_DIR}/${proposed_new_tag}.pem"
        local proposed_new_key="${SINGBOX_DIR}/${proposed_new_tag}.key"
        local old_cert_present=0 old_key_present=0
        { [ -e "$proposed_old_cert" ] || [ -L "$proposed_old_cert" ]; } && old_cert_present=1
        { [ -e "$proposed_old_key" ] || [ -L "$proposed_old_key" ]; } && old_key_present=1
        if [ "$old_cert_present" -ne "$old_key_present" ]; then
            _error "旧证书与私钥不成对，拒绝修改端口。"
            return 1
        fi
        if [ "$old_cert_present" -eq 1 ] && { [ ! -f "$proposed_old_cert" ] || [ -L "$proposed_old_cert" ] || [ ! -f "$proposed_old_key" ] || [ -L "$proposed_old_key" ]; }; then
            _error "旧证书或私钥不是可安全迁移的普通文件，拒绝修改端口。"
            return 1
        fi
        if [ -e "$proposed_new_cert" ] || [ -L "$proposed_new_cert" ] || [ -e "$proposed_new_key" ] || [ -L "$proposed_new_key" ]; then
            _error "新 tag 对应的证书或私钥路径已存在，拒绝覆盖。"
            return 1
        fi
    fi

    proposed_old_proxy_name=$(_find_proxy_name "$old_port" "$type_to_modify" "$tag_to_modify")
    if [ -n "$proposed_old_proxy_name" ]; then
        if _is_protected_yaml_name "$proposed_old_proxy_name"; then
            _error "该 Clash 节点名仍被 Argo/Xray/中转共享引用，拒绝原地改名或改端口: $proposed_old_proxy_name"
            return 1
        fi
        proposed_new_proxy_name=$(echo "$proposed_old_proxy_name" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
        if [ "$proposed_new_proxy_name" != "$proposed_old_proxy_name" ]; then
            export PROXY_NAME="$proposed_new_proxy_name"
            if ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$proposed_new_proxy_name"; then
                _error "共享 Clash YAML 已存在目标节点名: $proposed_new_proxy_name"
                return 1
            fi
        fi
    fi

    # 在完整 nft 快照之后执行探针；探针清理失败也必须触发整表回滚。
    if [ "$hop_mode" = "nftables" ] && [ -n "$hop_info" ] && [ ! -f "${modify_backup_dir}/nft.available" ]; then
        _error "无法快照 nftables 状态，拒绝修改使用 nftables 端口跳跃的节点。"
        return 1
    fi
    if [ "$hop_mode" = "nftables" ] && [ -n "$final_hop_info" ]; then
        local nft_probe_comment="singboxlite-hy2-hop-probe-$$"
        if ! _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "$nft_probe_comment" \
            || ! _nft_apply_redirect_rule delete "$final_hop_start" "$final_hop_end" "$new_port" "$nft_probe_comment"; then
            _error "新的 HY2 nftables 跳跃规则探针未能完整创建并清理。"
            return 1
        fi
    fi

    _info "正在修改端口: ${old_port} -> ${new_port}"

    # 1. 修改 config.json 主节点端口（按 tag 精确匹配，避免过滤 hop 子节点后索引错位）
    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .listen_port) = $port' --arg tag "$tag_to_modify" --argjson port "$new_port" || return

    # 2. 修改 clash.yaml (全链路同步模式)
    local old_proxy_name="$proposed_old_proxy_name"
    if [ -n "$old_proxy_name" ]; then
        # 生成新名字：将名字中的旧端口替换为新端口
        local new_proxy_name="$proposed_new_proxy_name"

        export OLD_NAME="$old_proxy_name"
        export NEW_NAME="$new_proxy_name"
        export NEW_PORT_VAL="$new_port"

        # 原子改名与改端口
        _atomic_modify_yaml "$CLASH_YAML_FILE" '
            (.proxies[] | select(.name == strenv(OLD_NAME))) |= (.name = strenv(NEW_NAME) | .port = (env(NEW_PORT_VAL) | tonumber))
            | (.proxy-groups[].proxies[] | select(. == strenv(OLD_NAME))) = strenv(NEW_NAME)
        ' || return 1

        if [ -n "$final_hop_info" ]; then
            export NEW_PORTS_VAL="$final_hop_info"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(NEW_NAME)) | .ports) = strenv(NEW_PORTS_VAL)' || return 1
        elif [ -n "$hop_info" ]; then
            _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == strenv(NEW_NAME)) | .ports)' || return 1
        fi

        _info "Clash 节点名同步: ${old_proxy_name} -> ${new_proxy_name}"
    fi

    # 分享链接在服务端、YAML 和 tag 变更完成后由统一构建器重新生成。
    if [ -f "$METADATA_FILE" ]; then
        if jq -e ".\"$tag_to_modify\"" "$METADATA_FILE" >/dev/null 2>&1; then
            local current_meta_name
            current_meta_name=$(jq -r ".\"$tag_to_modify\".name // \"\"" "$METADATA_FILE")
            if [ -n "$current_meta_name" ]; then
                local new_meta_name
                new_meta_name=$(echo "$current_meta_name" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
                if [ "$new_meta_name" != "$current_meta_name" ]; then
                    _atomic_modify_json "$METADATA_FILE" '.[$tag].name = $name' --arg tag "$tag_to_modify" --arg name "$new_meta_name" || return
                fi
            fi
            if [ -n "$hop_info" ]; then
                if [ -n "$final_hop_info" ]; then
                    _atomic_modify_json "$METADATA_FILE" '.[$tag].portHopping = $hop' --arg tag "$tag_to_modify" --arg hop "$final_hop_info" || return
                    if [ -n "$hop_mode" ]; then
                        _atomic_modify_json "$METADATA_FILE" '.[$tag].portHoppingMode = $mode' --arg tag "$tag_to_modify" --arg mode "$hop_mode" || return
                    fi
                else
                    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].portHopping, .[$tag].portHoppingMode)' --arg tag "$tag_to_modify" || return
                fi
            fi
        fi
    fi

    # 4. 通用 tag 重命名（所有含端口的 tag 都可能需要更新）
    local new_tag=$(echo "$tag_to_modify" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
    if [ "$new_tag" != "$tag_to_modify" ]; then
        # 4a. 处理证书文件重命名（证书在 $SINGBOX_DIR/<tag>.pem 的节点随 tag 迁移）
        if [ "$_mod_cert_path" = "${SINGBOX_DIR}/${tag_to_modify}.pem" ] && [ "$_mod_key_path" = "${SINGBOX_DIR}/${tag_to_modify}.key" ]; then
            local old_cert="${SINGBOX_DIR}/${tag_to_modify}.pem"
            local old_key="${SINGBOX_DIR}/${tag_to_modify}.key"
            local new_cert="${SINGBOX_DIR}/${new_tag}.pem"
            local new_key="${SINGBOX_DIR}/${new_tag}.key"
            if [ -f "$old_cert" ] && [ -f "$old_key" ]; then
                mv -- "$old_cert" "$new_cert" || return 1
                mv -- "$old_key" "$new_key" || return 1
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.certificate_path) = $cert' --arg tag "$tag_to_modify" --arg cert "$new_cert" || return
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.key_path) = $key' --arg tag "$tag_to_modify" --arg key "$new_key" || return
            fi
        fi

        # 4b. 更新 config.json 中主节点的 tag；ShadowTLS 同步迁移内层 tag 和 detour。
        local new_shadowtls_inner_tag="$shadowtls_inner_tag"
        if [ "$type_to_modify" = "shadowtls" ]; then
            if [[ "$shadowtls_inner_tag" == "$tag_to_modify"* ]]; then
                new_shadowtls_inner_tag="${new_tag}${shadowtls_inner_tag#${tag_to_modify}}"
            else
                new_shadowtls_inner_tag=$(echo "$shadowtls_inner_tag" | sed -E "s/(^|[-_ ])${old_port}$/\1${new_port}/")
            fi
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $outer) | .tag) = $new_outer
                | (.inbounds[] | select(.tag == $new_outer) | .detour) = $new_inner
                | (.inbounds[] | select(.tag == $old_inner) | .tag) = $new_inner
                | .route = (.route // {"rules":[]})
                | .route.rules = ((.route.rules // []) | map(
                    if .inbound == $outer then .inbound = $new_outer
                    elif .inbound == $old_inner then .inbound = $new_inner
                    elif ((.inbound // null) | type) == "array" then
                        .inbound |= map(if . == $outer then $new_outer elif . == $old_inner then $new_inner else . end)
                    else . end
                  ))
            ' --arg outer "$tag_to_modify" --arg new_outer "$new_tag" --arg old_inner "$shadowtls_inner_tag" --arg new_inner "$new_shadowtls_inner_tag" || return
        else
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $old) | .tag) = $new
                | .route = (.route // {"rules":[]})
                | .route.rules = ((.route.rules // []) | map(
                    if .inbound == $old then .inbound = $new
                    elif ((.inbound // null) | type) == "array" then .inbound |= map(if . == $old then $new else . end)
                    else . end
                  ))
            ' \
                --arg old "$tag_to_modify" --arg new "$new_tag" || return
        fi

        # 4c. 迁移 metadata.json 中的 key (旧tag -> 新tag)
        if [ -f "$METADATA_FILE" ] && jq -e ".\"$tag_to_modify\"" "$METADATA_FILE" >/dev/null 2>&1; then
            local meta_content=$(jq --arg tag "$tag_to_modify" '.[$tag]' "$METADATA_FILE")
            if [ "$type_to_modify" = "shadowtls" ]; then
                meta_content=$(printf '%s' "$meta_content" | jq --arg inner "$new_shadowtls_inner_tag" '.inner_tag = $inner')
            fi
            _atomic_modify_json "$METADATA_FILE" 'del(.[$old]) | . + {($new):$meta}' \
                --arg old "$tag_to_modify" --arg new "$new_tag" --argjson meta "$meta_content" || return
        fi

        _info "Tag 同步: ${tag_to_modify} -> ${new_tag}"
    fi

    # 5. 联动更新端口跳跃规则
    local final_tag="${new_tag:-$tag_to_modify}"
    if [ -n "$hop_info" ]; then
        if [ "$hop_mode" = "nftables" ]; then
            local old_hop_start="${hop_info%-*}"
            local old_hop_end="${hop_info#*-}"

            if [ -n "$final_hop_info" ]; then
                if [ "$final_tag" != "$tag_to_modify" ]; then
                    # 新注释先创建成功，再删除旧规则，始终保留一条可用映射。
                    _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "singboxlite-hy2-hop-${final_tag}" || {
                        _error "创建新的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                    _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                        _error "删除旧的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                else
                    _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                        _error "删除旧的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                    if ! _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "singboxlite-hy2-hop-${final_tag}"; then
                        _error "创建新的端口跳跃 nftables 规则失败。"
                        return 1
                    fi
                fi
                _save_nftables_rules || {
                    _error "持久化端口跳跃 nftables 规则失败。"
                    return 1
                }
                _info "已将端口跳跃映射从 ${old_port} 联动更新到 ${new_port}，范围: ${final_hop_info}"
            else
                # === 无新跳跃范围：仅删除旧规则 ===
                _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                    _error "删除端口跳跃 nftables 规则失败。"
                    return 1
                }
                _save_nftables_rules || {
                    _error "持久化端口跳跃 nftables 规则失败。"
                    return 1
                }
                _info "已移除端口跳跃映射。"
            fi
        elif [ "$hop_mode" = "native" ]; then
            _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select(((.tag // "") | startswith($prefix)) | not))' --arg prefix "${tag_to_modify}-hop-" || return
            if [ -n "$new_tag" ] && [ "$new_tag" != "$tag_to_modify" ]; then
                _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select(((.tag // "") | startswith($prefix)) | not))' --arg prefix "${new_tag}-hop-" || return
            fi
            if [ -n "$final_hop_info" ]; then
                local cert_path key_path
                cert_path=$(jq -r --arg tag "$final_tag" '.inbounds[]? | select(.tag == $tag) | .tls.certificate_path // empty' "$CONFIG_FILE" 2>/dev/null)
                key_path=$(jq -r --arg tag "$final_tag" '.inbounds[]? | select(.tag == $tag) | .tls.key_path // empty' "$CONFIG_FILE" 2>/dev/null)
                [ -n "$cert_path" ] || cert_path="${SINGBOX_DIR}/${final_tag}.pem"
                [ -n "$key_path" ] || key_path="${SINGBOX_DIR}/${final_tag}.key"
                local hy2_password=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .users[0].password // ""' "$CONFIG_FILE")
                local hy2_obfs_password=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .obfs.password // ""' "$CONFIG_FILE")
                local batch_array="[]"
                local skipped=0 hop_ports=""
                local p
                local -A _used_udp=() _sys_udp=()
                _hy2_load_used_udp_ports _used_udp _sys_udp "$final_tag"
                for ((p=10#$final_hop_start; p<=10#$final_hop_end; p++)); do
                    if [ "$p" -eq "$new_port" ]; then continue; fi
                    local skip_live="false"
                    if [ "$p" -ge "${hop_info%-*}" ] && [ "$p" -le "${hop_info#*-}" ]; then skip_live="true"; fi
                    # metadata key 已迁移为 final_tag, 排除旧 tag 会把节点自己的跳跃范围误判为冲突。
                    if [[ -n "${_used_udp[$p]:-}" ]] || { [ "$skip_live" != "true" ] && [[ -n "${_sys_udp[$p]:-}" ]]; }; then ((skipped++)); continue; fi
                    hop_ports="$hop_ports $p"
                done
                if [ -n "$hop_ports" ]; then
                    batch_array=$(jq -cn --arg t "$final_tag" --arg pw "$hy2_password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$hy2_obfs_password" --arg ports "$hop_ports" '($ports | split(" ") | map(select(. != "") | tonumber)) as $ps | [ $ps[] | {type:"hysteria2",tag:($t + "-hop-" + (. | tostring)),listen:"::",listen_port:.,users:[{password:$pw}],tls:{enabled:true,alpn:["h3"],certificate_path:$cert,key_path:$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end ]') || return
                fi
                if [ "$(echo "$batch_array" | jq 'length')" -gt 0 ]; then
                    _atomic_modify_json "$CONFIG_FILE" '.inbounds += $batch' --argjson batch "$batch_array" || return
                fi
                _info "已重建原生端口跳跃子节点，范围: ${final_hop_info}"
                if [ "$skipped" -gt 0 ]; then
                    _warning "有 ${skipped} 个跳跃端口因冲突被跳过。"
                fi
            else
                _info "已移除原生端口跳跃子节点。"
            fi
        fi
    fi

    # 不再对旧链接做字符串替换, 从最终配置和元数据完整重建, 避免端口数字误伤密码/UUID。
    local final_proxy_name="${proposed_new_proxy_name:-$proposed_old_proxy_name}"
    _refresh_modified_node_artifacts "$final_tag" "$final_proxy_name" || return 1

    local modify_check_result
    if ! modify_check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "端口修改后的组合配置校验失败："
        echo "$modify_check_result"
        return 1
    fi
    modify_restart_attempted=1
    if ! _manage_service restart; then
        _error "端口修改后服务重启失败。"
        return 1
    fi
    modify_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$modify_backup_dir" || _warn "端口修改事务快照目录清理失败: $modify_backup_dir"
    if [ "$modify_lock_owned" = "true" ]; then
        export SINGBOXLITE_LOCK_HELD=0
        flock -u 8
        exec 8>&-
    fi
    _success "端口修改成功: ${old_port} -> ${new_port}"
)

# Argo 只重建分享链接并同步 YAML 路径, 服务器与端口永远是域名:443。
_refresh_argo_node_artifacts() {
    local tag="$1" old_proxy_name="$2"
    local argo_meta name domain uuid enc path protocol proxy_name
    argo_meta=$(jq -c --arg tag "$tag" '.[$tag] // {}' "$ARGO_METADATA_FILE" 2>/dev/null) || return 1
    [ "$argo_meta" != "{}" ] || { _error "Argo 元数据缺失，无法重建分享链接。"; return 1; }
    name=$(printf '%s' "$argo_meta" | jq -r '.name // empty')
    domain=$(printf '%s' "$argo_meta" | jq -r '.domain // empty')
    uuid=$(printf '%s' "$argo_meta" | jq -r '.uuid // empty')
    enc=$(printf '%s' "$argo_meta" | jq -r '.encryption // empty')
    path=$(printf '%s' "$argo_meta" | jq -r '.path // empty')
    protocol=$(printf '%s' "$argo_meta" | jq -r '.protocol // empty')
    [ -n "$name" ] && [ -n "$domain" ] && [ -n "$uuid" ] || { _error "Argo 元数据不完整，无法重建分享链接。"; return 1; }
    proxy_name="$name"
    [ -n "$proxy_name" ] || proxy_name="$old_proxy_name"
    if [ -n "$proxy_name" ] && [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ]; then
        export OLD_NAME="$proxy_name" NODE_PATH="$path"
        if [ "$protocol" = "vless-xhttp-enc" ]; then
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME)) | .["xhttp-opts"].path) = strenv(NODE_PATH)' || return 1
        elif [ "$protocol" = "vless-ws-enc" ]; then
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME)) | .["ws-opts"].path) = strenv(NODE_PATH)' || return 1
        fi
    fi
    if [ "$protocol" = "vless-xhttp-enc" ]; then
        _show_node_link "vless-xhttp-argo" "$name" "$domain" "443" "$tag" "$uuid" "$path" "$enc" || return 1
    elif [ "$protocol" = "vless-ws-enc" ]; then
        _show_node_link "vless-ws-enc-argo" "$name" "$domain" "443" "$tag" "$uuid" "$path" "$enc" || return 1
    else
        _error "未知的 Argo 协议: $protocol"
        return 1
    fi
}

_modify_node_apply() (
    local tag="$1" expected_node="$2" expected_metadata="$3" old_proxy_name="$4" action="$5"
    shift 5
    local arg1="${1:-}" arg2="${2:-}" arg3="${3:-}" arg4="${4:-}" arg5="${5:-}"
    local lock_owned="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        command -v flock >/dev/null 2>&1 || { _error "缺少 flock，拒绝无锁修改节点。"; return 1; }
        exec 8>"${SINGBOX_DIR}/.singboxlite.lock" || return 1
        if ! _flock_wait 8 30; then exec 8>&-; _error "等待状态锁超时。"; return 1; fi
        export SINGBOXLITE_LOCK_HELD=1
        lock_owned="true"
    fi

    local backup_dir restart_attempted=0 restart_needed=0 committed=0
    backup_dir=$(mktemp -d /tmp/.singbox-modify-node.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建节点修改事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    fi
    export MAIN_CREATE_TX_ACTIVE=1
    if [ -f "${backup_dir}/nft.available" ]; then
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=1
    else
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    fi
    trap 'modify_rc=$?; trap - EXIT INT TERM; if [ "$committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$restart_attempted" "节点修改"; then modify_rc=1; fi; fi; export MAIN_CREATE_TX_ACTIVE=0 MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0; if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi; exit "$modify_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    _validate_protected_yaml_metadata || return 1
    # Argo 节点只允许 argo_port/argo_domain/argo_token/argo_path 四种动作。
    local is_argo=0
    _is_argo_inbound_tag "$tag" && is_argo=1
    if [ "$is_argo" -eq 1 ]; then
        case "$action" in
            argo_port|argo_domain|argo_token|argo_path|argo_name) ;;
            *) _error "Argo 节点只支持修改本地端口/域名/Token/传输路径/名称。"; return 1 ;;
        esac
        local expected_argo="${arg2:-}"
        local current_argo
        current_argo=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$ARGO_METADATA_FILE" 2>/dev/null) || return 1
        [ "$current_argo" = "$expected_argo" ] || { _error "Argo 元数据在选择后已被其他操作修改，请重新进入菜单。"; return 1; }
    fi
    [[ "$tag" == *"-hop-"* ]] && { _error "HY2 跳跃辅助入站不能单独修改。"; return 1; }
    _is_shadowtls_inner_tag "$tag" && { _error "ShadowTLS 内层不能单独修改。"; return 1; }

    local current_node current_metadata variant type port
    current_node=$(jq -cS --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1) || return 1
    current_metadata=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    if [ "$current_node" != "$expected_node" ] || [ "$current_metadata" != "$expected_metadata" ]; then
        _error "节点在选择后已被其他操作修改，请重新进入菜单。"
        return 1
    fi
    variant=$(_detect_main_node_variant "$tag")
    type=$(printf '%s' "$current_node" | jq -r '.type')
    port=$(printf '%s' "$current_node" | jq -r '.listen_port')
    [ "$variant" != "unsupported" ] || { _error "暂不支持修改该节点类型。"; return 1; }

    case "$action" in
        name)
            if [ -n "$old_proxy_name" ] && [ "$arg1" != "$old_proxy_name" ]; then
                export PROXY_NAME="$arg1"
                if ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$arg1"; then
                    _error "共享 Clash YAML 已存在同名节点: $arg1"
                    return 1
                fi
            fi
            _atomic_modify_json "$METADATA_FILE" '.[$tag].name = $value' --arg tag "$tag" --arg value "$arg1" || return 1
            ;;
        address)
            _atomic_modify_json "$METADATA_FILE" '.[$tag].clientServer = $value' --arg tag "$tag" --arg value "$arg1" || return 1
            ;;
        auth)
            case "$variant" in
                vless-*) _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0].uuid) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                trojan-ws-tls|hysteria2|anytls|any-reality)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0].password) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                tuic)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0]) |= (.uuid = $uuid | .password = $password)' --arg tag "$tag" --arg uuid "$arg1" --arg password "$arg2" || return 1 ;;
                shadowsocks)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .password) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                shadowsocks-shadowtls)
                    local inner_tag
                    inner_tag=$(printf '%s' "$current_node" | jq -r '.detour // empty')
                    [ -n "$inner_tag" ] || { _error "ShadowTLS 内层 tag 缺失。"; return 1; }
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .users[0].password) = $outer
                        | (.inbounds[] | select(.tag == $inner) | .password) = $inner_password
                    ' --arg tag "$tag" --arg inner "$inner_tag" --arg outer "$arg1" --arg inner_password "$arg2" || return 1
                    ;;
                socks)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0]) |= (.username = $username | .password = $password)' --arg tag "$tag" --arg username "$arg1" --arg password "$arg2" || return 1 ;;
            esac
            restart_needed=1
            ;;
        identity)
            case "$variant" in
                vless-reality|vless-xhttp-reality-enc|any-reality)
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .tls.server_name) = $sni
                        | (.inbounds[] | select(.tag == $tag) | .tls.reality.handshake.server) = $sni
                    ' --arg tag "$tag" --arg sni "$arg1" || return 1
                    ;;
                shadowsocks-shadowtls)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .handshake.server) = $sni' --arg tag "$tag" --arg sni "$arg1" || return 1
                    ;;
                    vless-xhttp-enc)
                    _atomic_modify_json "$METADATA_FILE" '.[$tag].host = $host' --arg tag "$tag" --arg host "$arg1" || return 1
                    if [ -n "$old_proxy_name" ]; then
                        export OLD_NAME="$old_proxy_name" NODE_HOST="$arg1"
                        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME))) |= (.servername = strenv(NODE_HOST) | .["xhttp-opts"].headers.Host = strenv(NODE_HOST))' || return 1
                    fi
                    ;;
                vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic|vless-xhttp-enc-tls)
                    local cert_path key_path skip_verify
                    if [ "$arg2" = "self_signed" ]; then
                        cert_path="${SINGBOX_DIR}/${tag}.pem"
                        key_path="${SINGBOX_DIR}/${tag}.key"
                        _generate_self_signed_cert "$arg1" "$cert_path" "$key_path" || return 1
                        skip_verify="true"
                    else
                        cert_path="$arg3"
                        key_path="$arg4"
                        skip_verify="$arg5"
                        _validate_tls_key_pair "$cert_path" "$key_path" || return 1
                    fi
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .tls) |=
                            (.server_name = $sni | .certificate_path = $cert | .key_path = $key)
                    ' --arg tag "$tag" --arg sni "$arg1" --arg cert "$cert_path" --arg key "$key_path" || return 1
                    if [ -n "$old_proxy_name" ]; then
                        export OLD_NAME="$old_proxy_name" NODE_SKIP_VERIFY="$skip_verify"
                        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME)))."skip-cert-verify" = (strenv(NODE_SKIP_VERIFY) == "true")' || return 1
                    fi
                    ;;
            esac
            restart_needed=1
            ;;
        transport)
            case "$variant" in
                vless-ws-tls|trojan-ws-tls|vless-xhttp-enc-tls|vless-xhttp-enc|vless-xhttp-reality-enc)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .transport.path) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                vless-grpc-tls)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .transport.service_name) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                *) _error "该节点没有可修改的传输路径。"; return 1 ;;
            esac
            restart_needed=1
            ;;
        reality_keys)
            [[ "$variant" == "vless-reality" || "$variant" == "vless-xhttp-reality-enc" || "$variant" == "any-reality" ]] || return 1
            local keypair private_key public_key short_id
            keypair=$(${SINGBOX_BIN} generate reality-keypair) || return 1
            private_key=$(printf '%s\n' "$keypair" | awk '/PrivateKey/ {print $2; exit}')
            public_key=$(printf '%s\n' "$keypair" | awk '/PublicKey/ {print $2; exit}')
            short_id=$(${SINGBOX_BIN} generate rand --hex 8) || return 1
            [ -n "$private_key" ] && [ -n "$public_key" ] && [ -n "$short_id" ] || { _error "Reality 密钥生成失败。"; return 1; }
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $tag) | .tls.reality.private_key) = $private
                | (.inbounds[] | select(.tag == $tag) | .tls.reality.short_id) = [$sid]
            ' --arg tag "$tag" --arg private "$private_key" --arg sid "$short_id" || return 1
            _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {publicKey:$public,shortId:$sid})' --arg tag "$tag" --arg public "$public_key" --arg sid "$short_id" || return 1
            restart_needed=1
            ;;
        enc_keys)
            [ "$variant" = "vless-enc-tcp" ] || return 1
            # ENC 认证密钥（X25519 或 ML-KEM-768，轮换时选；共用 _gen_vless_enc_keys）
            local server_decryption="" client_encryption=""
            _gen_vless_enc_keys || return 1
            local private_key="${server_decryption##*.}" public_key="${client_encryption##*.}"
            _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .decryption) = $dec' \
                --arg tag "$tag" --arg dec "$server_decryption" || return 1
            _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {encryption:$enc, decryption:$dec, publicKey:$pk, privateKey:$sk})' \
                --arg tag "$tag" --arg enc "$client_encryption" --arg dec "$server_decryption" --arg pk "$public_key" --arg sk "$private_key" || return 1
            restart_needed=1
            ;;
        hy2_obfs)
            [ "$variant" = "hysteria2" ] || return 1
            if [ -n "$arg1" ]; then
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .obfs) = {type:"salamander",password:$password}' --arg tag "$tag" --arg password "$arg1" || return 1
                _atomic_modify_json "$METADATA_FILE" '.[$tag].obfsPassword = $password' --arg tag "$tag" --arg password "$arg1" || return 1
            else
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag)) |= del(.obfs)' --arg tag "$tag" || return 1
                _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].obfsPassword)' --arg tag "$tag" || return 1
            fi
            restart_needed=1
            ;;
        hy2_bandwidth)
            [ "$variant" = "hysteria2" ] || return 1
            _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {up:$up,down:$down})' --arg tag "$tag" --arg up "$arg1" --arg down "$arg2" || return 1
            ;;
        hy2_hop)
            [ "$variant" = "hysteria2" ] || return 1
            local old_hop old_mode start end count pf_conflict hop_conflict new_mode=""
            old_hop=$(printf '%s' "$current_metadata" | jq -r '.portHopping // empty')
            old_mode=$(printf '%s' "$current_metadata" | jq -r '.portHoppingMode // empty')
            if [ -n "$old_hop" ] && [ -z "$old_mode" ]; then
                if jq -e --arg prefix "${tag}-hop-" '.inbounds[]? | select((.tag // "") | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then old_mode="native"; else old_mode="nftables"; fi
            fi
            if [ -n "$arg1" ]; then
                start="${arg1%-*}"; end="${arg1#*-}"; count=$((10#$end - 10#$start + 1))
                pf_conflict=$(_find_pf_udp_conflict_in_range "$start" "$end" || true)
                [ -z "$pf_conflict" ] || { _error "跳跃范围覆盖已有端口转发入口。"; return 1; }
                hop_conflict=$(_find_udp_hop_conflict_in_range "$start" "$end" "$tag" || true)
                [ -z "$hop_conflict" ] || { _error "跳跃范围与其他 HY2 节点冲突。"; return 1; }
            fi
            _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select((((.tag // "") | startswith($prefix))) | not))' --arg prefix "${tag}-hop-" || return 1
            if [ "$old_mode" = "nftables" ] && [ -n "$old_hop" ]; then
                _nft_apply_redirect_rule delete "${old_hop%-*}" "${old_hop#*-}" "$port" "singboxlite-hy2-hop-${tag}" || return 1
            fi
            if [ -n "$arg1" ]; then
                if _nft_apply_redirect_rule add "$start" "$end" "$port" "singboxlite-hy2-hop-${tag}" && _save_nftables_rules; then
                    new_mode="nftables"
                else
                    _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" >/dev/null 2>&1 || true
                    # 只有删过旧 nft 规则才需持久化；没写权限时跳过，降级继续走原生。
                    if [ "$old_mode" = "nftables" ] && [ -n "$old_hop" ]; then
                        _save_nftables_rules || return 1
                    fi
                    [ "$count" -le 1000 ] || { _error "当前环境不能使用 nftables，原生跳跃最多允许 1000 个端口。"; return 1; }
                    local main_node password obfs_password cert_path key_path batch_array="[]" p hop_tag hop_ports=""
                    main_node=$(jq -c --arg tag "$tag" '.inbounds[] | select(.tag == $tag)' "$CONFIG_FILE")
                    password=$(printf '%s' "$main_node" | jq -r '.users[0].password')
                    obfs_password=$(printf '%s' "$main_node" | jq -r '.obfs.password // empty')
                    cert_path=$(printf '%s' "$main_node" | jq -r '.tls.certificate_path')
                    key_path=$(printf '%s' "$main_node" | jq -r '.tls.key_path')
                    local -A _used_udp=() _sys_udp=()
                    _hy2_load_used_udp_ports _used_udp _sys_udp "$tag"
                    for ((p=10#$start; p<=10#$end; p++)); do
                        [ "$p" -eq "$port" ] && continue
                        local skip_live="false"
                        if [ -n "$old_hop" ] && [ "$p" -ge "${old_hop%-*}" ] && [ "$p" -le "${old_hop#*-}" ]; then
                            skip_live="true"
                        fi
                        if [[ -n "${_used_udp[$p]:-}" ]] || { [ "$skip_live" != "true" ] && [[ -n "${_sys_udp[$p]:-}" ]]; }; then continue; fi
                        hop_ports="$hop_ports $p"
                    done
                    if [ -n "$hop_ports" ]; then
                        batch_array=$(jq -cn --arg t "$tag" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$obfs_password" --arg ports "$hop_ports" '($ports | split(" ") | map(select(. != "") | tonumber)) as $ps | [ $ps[] | {type:"hysteria2",tag:($t + "-hop-" + (. | tostring)),listen:"::",listen_port:.,users:[{password:$pw}],tls:{enabled:true,alpn:["h3"],certificate_path:$cert,key_path:$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end ]') || return 1
                    fi
                    _atomic_modify_json "$CONFIG_FILE" '.inbounds += $nodes' --argjson nodes "$batch_array" || return 1
                    new_mode="native"
                fi
                _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {portHopping:$hop,portHoppingMode:$mode})' --arg tag "$tag" --arg hop "$arg1" --arg mode "$new_mode" || return 1
            else
                [ "$old_mode" != "nftables" ] || _save_nftables_rules || return 1
                _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].portHopping, .[$tag].portHoppingMode)' --arg tag "$tag" || return 1
            fi
            restart_needed=1
            ;;
        argo_name)
            local new_name="$arg1"
            [ -n "$new_name" ] && [[ "$new_name" != *$'\n'* ]] || { _error "节点名称不能为空或包含换行。"; return 1; }
            if [ -n "$old_proxy_name" ] && [ "$new_name" != "$old_proxy_name" ]; then
                export PROXY_NAME="$new_name"
                if ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$new_name"; then
                    _error "共享 Clash YAML 已存在同名节点: $new_name"
                    return 1
                fi
            fi
            _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].name = $name' --arg tag "$tag" --arg name "$new_name" || return 1
            if [ -n "$old_proxy_name" ] && [ "$new_name" != "$old_proxy_name" ]; then
                export OLD_NAME="$old_proxy_name" NEW_NAME="$new_name"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME)) | .name) = strenv(NEW_NAME)' || return 1
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[].proxies[] | select(. == strenv(OLD_NAME))) = strenv(NEW_NAME)' || return 1
            fi
            restart_needed=0
            ;;
        argo_port)
            local new_port="$arg1" new_tag new_cf_tag old_cf_tag
            [[ "$new_port" =~ ^[1-9][0-9]*$ ]] && [ "$new_port" -ge 1024 ] && [ "$new_port" -le 65535 ] || { _error "端口无效，应为 1024-65535。"; return 1; }
            [ "$new_port" != "$port" ] || { _error "端口未变。"; return 1; }
            if _check_port_conflict "$new_port" "tcp" "false" "$tag"; then _error "新端口已被占用。"; return 1; fi
            new_tag="${tag%-${port}}-${new_port}"
            new_cf_tag="argo-cf-${new_port}"
            old_cf_tag=$(_argo_cf_tag "$port") || return 1
            if jq -e --arg tag "$new_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then _error "新 tag 已被占用: $new_tag"; return 1; fi
            if jq -e --arg tag "$new_cf_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then _error "新 cloudflared tag 已被占用: $new_cf_tag"; return 1; fi
            if jq -e --arg tag "$new_tag" 'has($tag)' "$ARGO_METADATA_FILE" >/dev/null 2>&1; then _error "新 tag 已被 Argo 元数据占用: $new_tag"; return 1; fi
            if [ -n "$old_proxy_name" ]; then
                local _new_name
                _new_name=$(printf '%s' "$old_proxy_name" | sed -E "s/(^|[-_ ])${port}$/\\1${new_port}/")
                if [ "$_new_name" != "$old_proxy_name" ]; then
                    export PROXY_NAME="$_new_name"
                    if ${YQ_BINARY} eval '.proxies[] | select(.name == strenv(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$_new_name"; then
                        _error "共享 Clash YAML 已存在同名节点: $_new_name"
                        return 1
                    fi
                fi
            fi
            _atomic_modify_json "$CONFIG_FILE" '
                .inbounds |= map(
                    if .tag == $tag then (.tag = $new | .listen_port = $port)
                    elif .tag == $cf then .tag = $new_cf
                    else . end)
            ' --arg tag "$tag" --arg new "$new_tag" --argjson port "$new_port" --arg cf "$old_cf_tag" --arg new_cf "$new_cf_tag" || return 1
            _atomic_modify_json "$ARGO_METADATA_FILE" '
                . + {($new): ((.[$old] // {}) + {local_port:$port})}
                | del(.[$old])
            ' --arg old "$tag" --arg new "$new_tag" --argjson port "$new_port" || return 1
            # 证书按旧 tag 命名（仅 vless-xhttp-enc 有自签证书），改端口时跟着迁，否则删节点会按新 tag 删错文件。
            local old_cert="${SINGBOX_DIR}/${tag}.pem" old_key="${SINGBOX_DIR}/${tag}.key"
            local new_cert="${SINGBOX_DIR}/${new_tag}.pem" new_key="${SINGBOX_DIR}/${new_tag}.key"
            local old_cert_present=0 old_key_present=0
            { [ -e "$old_cert" ] || [ -L "$old_cert" ]; } && old_cert_present=1
            { [ -e "$old_key" ] || [ -L "$old_key" ]; } && old_key_present=1
            if [ "$old_cert_present" -ne "$old_key_present" ]; then
                _error "旧证书与私钥不成对，拒绝修改端口。"
                return 1
            fi
            if [ "$old_cert_present" -eq 1 ]; then
                if [ -e "$new_cert" ] || [ -L "$new_cert" ] || [ -e "$new_key" ] || [ -L "$new_key" ]; then
                    _error "新 tag 对应的证书或私钥路径已存在，拒绝覆盖。"
                    return 1
                fi
                mv -- "$old_cert" "$new_cert" || return 1
                mv -- "$old_key" "$new_key" || return 1
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.certificate_path) = $cert' --arg tag "$new_tag" --arg cert "$new_cert" || return 1
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.key_path) = $key' --arg tag "$new_tag" --arg key "$new_key" || return 1
            fi
            # 代理名里带旧端口时跟着改名 (默认名 Argo-XHTTP-<端口>), YAML 端口保持 443 不动。
            if [ -n "$old_proxy_name" ]; then
                local new_name
                new_name=$(printf '%s' "$old_proxy_name" | sed -E "s/(^|[-_ ])${port}$/\1${new_port}/")
                if [ "$new_name" != "$old_proxy_name" ]; then
                    _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].name = $name' --arg tag "$new_tag" --arg name "$new_name" || return 1
                    export OLD_NAME="$old_proxy_name" NEW_NAME="$new_name"
                    _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == strenv(OLD_NAME)) | .name) = strenv(NEW_NAME)' || return 1
                    _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[].proxies[] | select(. == strenv(OLD_NAME))) = strenv(NEW_NAME)' || return 1
                fi
            fi
            _warn "记得去 Cloudflare Zero Trust 后台把该隧道的 Service 端口同步改成 ${new_port}，否则隧道连不上。"
            tag="$new_tag"
            restart_needed=1
            ;;
        argo_domain)
            local new_domain="$arg1" argo_name
            [[ "$new_domain" =~ ^[A-Za-z0-9.-]+$ ]] && [[ "$new_domain" == *.* ]] || { _error "域名格式无效。"; return 1; }
            _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].domain = $domain' --arg tag "$tag" --arg domain "$new_domain" || return 1
            argo_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
            [ -n "$argo_name" ] && _sync_argo_domain_to_yaml "$argo_name" "$new_domain"
            restart_needed=0
            ;;
        argo_token)
            local new_token="$arg1" old_cf_tag
            _argo_token_is_valid "$new_token" || { _error "Token 格式无效。"; return 1; }
            old_cf_tag=$(_argo_cf_tag "$port") || return 1
            _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $cf) | .token) = $token' --arg cf "$old_cf_tag" --arg token "$new_token" || return 1
            _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].token = $token' --arg tag "$tag" --arg token "$new_token" || return 1
            restart_needed=1
            ;;
        argo_path)
            local new_path="$arg1"
            [ -n "$new_path" ] || { _error "路径不能为空。"; return 1; }
            [[ "$new_path" == /* ]] || new_path="/${new_path}"
            _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .transport.path) = $value' --arg tag "$tag" --arg value "$new_path" || return 1
            _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].path = $value' --arg tag "$tag" --arg value "$new_path" || return 1
            restart_needed=1
            ;;
        *) _error "未知节点修改动作。"; return 1 ;;
    esac

    # HY2 原生跳跃的所有子入站必须跟随主节点的密码、混淆和证书变化。
    if [ "$variant" = "hysteria2" ]; then
        local main_after hy2_password hy2_obfs cert_after key_after sni_after
        main_after=$(jq -c --arg tag "$tag" '.inbounds[] | select(.tag == $tag)' "$CONFIG_FILE") || return 1
        hy2_password=$(printf '%s' "$main_after" | jq -r '.users[0].password')
        hy2_obfs=$(printf '%s' "$main_after" | jq -r '.obfs.password // empty')
        cert_after=$(printf '%s' "$main_after" | jq -r '.tls.certificate_path')
        key_after=$(printf '%s' "$main_after" | jq -r '.tls.key_path')
        sni_after=$(printf '%s' "$main_after" | jq -r '.tls.server_name // empty')
        _atomic_modify_json "$CONFIG_FILE" '
            .inbounds |= map(
                if ((.tag // "") | startswith($prefix)) then
                    .users = [{password:$password}]
                    | .tls.certificate_path = $cert | .tls.key_path = $key
                    | if $sni != "" then .tls.server_name = $sni else . end
                    | if $obfs != "" then .obfs = {type:"salamander",password:$obfs} else del(.obfs) end
                else . end)
        ' --arg prefix "${tag}-hop-" --arg password "$hy2_password" --arg obfs "$hy2_obfs" --arg cert "$cert_after" --arg key "$key_after" --arg sni "$sni_after" || return 1
    fi

    # Argo 节点走专用产物重建, 通用重建会把 YAML 端口错写成本地端口。
    if [ "$is_argo" -eq 1 ]; then
        _refresh_argo_node_artifacts "$tag" "$old_proxy_name" || return 1
    else
        _refresh_modified_node_artifacts "$tag" "$old_proxy_name" || return 1
    fi
    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "节点修改后的组合配置校验失败："
        echo "$check_result"
        return 1
    fi
    if [ "$restart_needed" -eq 1 ]; then
        restart_attempted=1
        _manage_service restart || { _error "节点修改后服务重启失败。"; return 1; }
    fi
    committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "节点修改事务快照清理失败: $backup_dir"
    export MAIN_CREATE_TX_ACTIVE=0 MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
    _success "节点修改已保存并通过配置校验。"
)

_confirm_node_change() {
    local confirm
    read -r -p "确认保存并应用本次修改？[Y/n]: " confirm
    [[ "$confirm" =~ ^[Nn]$ ]] && return 1
    _modify_node_apply "$@"
}

_modify_argo_node() {
    local tag="$1" expected_node="$2" proxy_name="$3" display_name="$4" port="$5"
    local argo_meta name domain path protocol choice value
    argo_meta=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$ARGO_METADATA_FILE" 2>/dev/null) || return 1
    [ "$argo_meta" != "{}" ] || { _error "Argo 元数据缺失，无法修改。"; return 1; }
    name=$(printf '%s' "$argo_meta" | jq -r '.name // empty')
    domain=$(printf '%s' "$argo_meta" | jq -r '.domain // empty')
    path=$(printf '%s' "$argo_meta" | jq -r '.path // empty')
    protocol=$(printf '%s' "$argo_meta" | jq -r '.protocol // empty')
    echo ""
    _info "当前节点: ${display_name} (Argo ${protocol})"
    echo "  本地端口: ${port} | 域名: ${domain} | 路径: ${path}"
    echo "  1) 修改本地端口"
    echo "  2) 修改 Argo 域名"
    echo "  3) 修改 Argo Token"
    echo "  4) 修改传输路径 (Path)"
    echo "  5) 修改节点名称"
    echo "  0) 返回"
    read -r -p "请选择修改项: " choice
    case "$choice" in
        1)
            read -r -p "请输入新本地端口 (当前: ${port}): " value
            [[ "$value" =~ ^[1-9][0-9]*$ ]] && [ "$value" -ge 1024 ] && [ "$value" -le 65535 ] || { _error "端口无效，应为 1024-65535。"; return 1; }
            [ "$value" != "$port" ] || { _info "端口未变。"; return; }
            if _check_port_conflict "$value" "tcp" "false" "$tag"; then _error "端口 ${value} 已被占用。"; return 1; fi
            _info "本地端口: ${port} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "{}" "$proxy_name" argo_port "$value" "$argo_meta"
            ;;
        2)
            read -r -p "请输入新 Argo 域名 (当前: ${domain}): " value
            value=$(_normalize_client_server "$value")
            [[ "$value" =~ ^[A-Za-z0-9.-]+$ ]] && [[ "$value" == *.* ]] || { _error "域名格式无效。"; return 1; }
            [ "$value" != "$domain" ] || { _info "域名未变。"; return; }
            _info "Argo 域名: ${domain} -> ${value} (Zero Trust 里 Public Hostname 也要改成这个, 否则隧道不通)"
            _confirm_node_change "$tag" "$expected_node" "{}" "$proxy_name" argo_domain "$value" "$argo_meta"
            ;;
        3)
            _warn "Token 换错了 sing-box 启动会失败，全部节点一起停；重启失败时脚本会自动回滚。"
            read -r -p "请输入新 Token (可直接粘贴整条 cloudflared tunnel run 命令): " value
            value=$(_argo_extract_token "$value")
            [ -n "$value" ] && _argo_token_is_valid "$value" || { _error "Token 格式无效: 应为 Zero Trust 后台的 Base64 token (eyJ 开头)。"; return 1; }
            _info "Argo Token: 已更换 (不显示明文)"
            _confirm_node_change "$tag" "$expected_node" "{}" "$proxy_name" argo_token "$value" "$argo_meta"
            ;;
        4)
            read -r -p "请输入新传输路径 (当前: ${path}): " value
            [ -n "$value" ] || { _error "路径不能为空。"; return 1; }
            [[ "$value" == /* ]] || value="/${value}"
            [ "$value" != "$path" ] || { _info "路径未变。"; return; }
            _info "传输路径: ${path} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "{}" "$proxy_name" argo_path "$value" "$argo_meta"
            ;;
        5)
            read -r -p "请输入新节点名称 (当前: ${name}): " value
            [ -n "$value" ] && [[ "$value" != *$'\n'* ]] || { _error "节点名称不能为空或包含换行。"; return 1; }
            [ "$value" != "$name" ] || { _info "名称未变。"; return; }
            _info "节点名称: ${name} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "{}" "$proxy_name" argo_name "$value" "$argo_meta"
            ;;
        0) return ;;
        *) _error "无效输入，请重试。"; return 1 ;;
    esac
}

_modify_node() {
    local primary_nodes node i=1 num count index tag type port display_name proxy_name variant
    local tags=() types=() ports=() names=()
    primary_nodes=$(_list_main_primary_inbounds)
    [ -n "$primary_nodes" ] || { _warning "当前没有可修改的主节点。"; return; }
    _info "--- 修改节点 ---"
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        display_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
        display_name=${display_name:-${proxy_name:-$tag}}
        tags+=("$tag"); types+=("$type"); ports+=("$port"); names+=("$display_name")
        variant=$(_detect_main_node_variant "$tag")
        echo -e "  ${CYAN}${i})${NC} ${display_name} (${YELLOW}${variant}${NC}) @ ${GREEN}${port}${NC}"
        ((i++))
    done <<< "$primary_nodes"
    read -r -p "请输入要修改的节点编号 (输入 0 返回): " num
    [[ "$num" =~ ^[0-9]+$ ]] || { _error "请输入有效编号。"; return 1; }
    [ "$num" -ne 0 ] || return
    count=${#tags[@]}; [ "$num" -le "$count" ] || { _error "编号超出范围。"; return 1; }
    index=$((num - 1)); tag=${tags[$index]}; type=${types[$index]}; port=${ports[$index]}; display_name=${names[$index]}
    variant=$(_detect_main_node_variant "$tag")
    proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
    local expected_node expected_metadata choice
    expected_node=$(jq -cS --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE") || return 1
    expected_metadata=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE") || return 1

    if _is_argo_inbound_tag "$tag"; then
        _modify_argo_node "$tag" "$expected_node" "$proxy_name" "$display_name" "$port"
        return $?
    fi

    echo ""
    _info "当前节点: ${display_name} (${variant})"
    echo "  1) 修改节点名称"
    echo "  2) 修改客户端连接地址"
    echo "  3) 修改监听端口"
    case "$variant" in
        tuic) echo "  4) 修改 UUID 和密码" ;;
        shadowsocks-shadowtls) echo "  4) 修改 ShadowTLS 与内部 SS 密码" ;;
        socks) echo "  4) 修改用户名和密码" ;;
        *) echo "  4) 修改认证信息" ;;
    esac
    case "$variant" in
        vless-reality|vless-xhttp-reality-enc|any-reality|shadowsocks-shadowtls) echo "  5) 修改伪装域名/SNI" ;;
        vless-xhttp-enc) echo "  5) 修改 CF 回源域名(Host/SNI)" ;;
        vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic|vless-xhttp-enc-tls) echo "  5) 修改 SNI 与证书" ;;
    esac
    case "$variant" in
        vless-reality|any-reality) echo "  6) 重新生成 Reality 密钥和 Short ID" ;;
        vless-enc-tcp) echo "  6) 重新生成 ENC 密钥对" ;;
        vless-xhttp-reality-enc) echo "  6) 修改传输路径 (Path)"; echo "  7) 重新生成 Reality 密钥和 Short ID" ;;
        vless-ws-tls|trojan-ws-tls|vless-xhttp-enc-tls|vless-xhttp-enc) echo "  6) 修改传输路径 (Path)" ;;
        vless-grpc-tls) echo "  6) 修改 gRPC serviceName" ;;
        hysteria2) echo "  6) 修改 Salamander 混淆"; echo "  7) 修改端口跳跃"; echo "  8) 修改客户端带宽参数" ;;
    esac
    echo "  0) 返回"
    read -r -p "请选择修改项: " choice

    local value value2 current method cert_choice cert_path key_path skip_verify confirm
    case "$choice" in
        1)
            read -r -p "请输入新节点名称: " value
            [ -n "$value" ] && [[ "$value" != *$'\n'* ]] || { _error "节点名称不能为空或包含换行。"; return 1; }
            _info "节点名称: ${display_name} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" name "$value"
            ;;
        2)
            current=$(jq -r --arg tag "$tag" '.[$tag].clientServer // empty' "$METADATA_FILE")
            [ -n "$current" ] || current=$(_get_proxy_field "$proxy_name" '.server // ""')
            read -r -p "请输入新的客户端连接地址 (当前: ${current}): " value
            value=$(_normalize_client_server "$value")
            [ -n "$value" ] && [[ "$value" != *[[:space:]]* ]] && [[ "$value" != *"://"* ]] || { _error "连接地址格式无效，请只输入 IP 或域名。"; return 1; }
            _info "客户端连接地址: ${current} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" address "$value"
            ;;
        3) _modify_port "$tag" ;;
        4)
            case "$variant" in
                vless-*)
                    read -r -p "请输入新 UUID (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate uuid)}
                    [[ "$value" =~ ^[0-9A-Fa-f-]{36}$ ]] || { _error "UUID 格式无效。"; return 1; }
                    ;;
                trojan-ws-tls|hysteria2|anytls|any-reality)
                    read -r -s -p "请输入新密码 (回车随机生成): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
                tuic)
                    read -r -p "请输入新 UUID (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate uuid)}
                    [[ "$value" =~ ^[0-9A-Fa-f-]{36}$ ]] || { _error "UUID 格式无效。"; return 1; }
                    read -r -s -p "请输入新密码 (回车随机生成): " value2; echo ""; value2=${value2:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
                shadowsocks)
                    method=$(printf '%s' "$expected_node" | jq -r '.method')
                    read -r -s -p "请输入新密钥/密码 (回车按当前算法随机生成): " value; echo ""
                    [ -n "$value" ] || value=$(_generate_shadowsocks_password "$method") || return 1
                    ;;
                shadowsocks-shadowtls)
                    st_inner_tag=$(printf '%s' "$expected_node" | jq -r '.detour // empty')
                    st_inner_method=$(jq -r --arg t "$st_inner_tag" '.inbounds[]? | select(.tag == $t) | .method // empty' "$CONFIG_FILE" 2>/dev/null)
                    read -r -s -p "请输入新 ShadowTLS 密码 (回车随机生成): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    read -r -s -p "请输入新内部 SS 密钥 (回车随机生成): " value2; echo ""
                    if [ -z "$value2" ]; then
                        [ -n "$st_inner_method" ] || { _error "找不到 ShadowTLS 内层 SS 节点，无法按算法生成密钥。"; return 1; }
                        value2=$(_generate_shadowsocks_password "$st_inner_method") || return 1
                    fi
                    ;;
                socks)
                    read -r -p "请输入新用户名 (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate rand --hex 8)}
                    read -r -s -p "请输入新密码 (回车随机生成): " value2; echo ""; value2=${value2:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
            esac
            [ -n "$value" ] || { _error "认证信息不能为空。"; return 1; }
            _info "认证信息将被更新（新凭据不会在确认信息中显示）。"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" auth "$value" "$value2"
            ;;
        5)
            case "$variant" in
                vless-reality|vless-xhttp-reality-enc|any-reality)
                    current=$(printf '%s' "$expected_node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
                    read -r -p "请输入新伪装域名/SNI (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名/SNI 格式无效。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value"
                    ;;
                shadowsocks-shadowtls)
                    current=$(printf '%s' "$expected_node" | jq -r '.handshake.server // empty')
                    read -r -p "请输入新伪装域名 (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "伪装域名格式无效。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value"
                    ;;
                vless-xhttp-enc)
                    current=$(jq -r --arg tag "$tag" '.[$tag].host // empty' "$METADATA_FILE")
                    [ -n "$current" ] || current=$(_get_proxy_field "$proxy_name" '.servername // .["xhttp-opts"].headers.Host // ""')
                    read -r -p "请输入新回源域名 (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名格式无效。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value"
                    ;;
                vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic|vless-xhttp-enc-tls)
                    current=$(printf '%s' "$expected_node" | jq -r '.tls.server_name // empty')
                    [ -n "$current" ] || current=$(_get_proxy_field "$proxy_name" '.sni // .servername // ""')
                    read -r -p "请输入新 SNI/证书域名 (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名/SNI 格式无效。"; return 1; }
                    echo "  1) 重新生成脚本管理的自签证书"
                    echo "  2) 使用自定义证书和私钥"
                    read -r -p "请选择证书方式 [1-2] (默认: 1): " cert_choice; cert_choice=${cert_choice:-1}
                    if [ "$cert_choice" = "1" ]; then
                        _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value" self_signed
                    elif [ "$cert_choice" = "2" ]; then
                        read -r -p "请输入证书完整路径: " cert_path
                        read -r -p "请输入私钥完整路径: " key_path
                        _validate_tls_key_pair "$cert_path" "$key_path" || return 1
                        skip_verify=false
                        if [ "$variant" != "vless-xhttp-enc-tls" ]; then
                            read -r -p "客户端是否跳过证书链验证？[y/N]: " confirm
                            [[ "$confirm" =~ ^[Yy]$ ]] && skip_verify=true
                        fi
                        _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value" custom "$cert_path" "$key_path" "$skip_verify"
                    else
                        _error "无效选择。"; return 1
                    fi
                    ;;
                *) _error "该节点没有 SNI/证书修改项。"; return 1 ;;
            esac
            ;;
        6)
            case "$variant" in
                vless-reality|any-reality)
                    read -r -p "重新生成后旧客户端将立即失效，确认继续？[y/N]: " confirm
                    [[ "$confirm" =~ ^[Yy]$ ]] || return
                    _modify_node_apply "$tag" "$expected_node" "$expected_metadata" "$proxy_name" reality_keys
                    ;;
                vless-enc-tcp)
                    read -r -p "重新生成后旧客户端将立即失效，确认继续？[y/N]: " confirm
                    [[ "$confirm" =~ ^[Yy]$ ]] || return
                    read -r -p "认证密钥选 [1] X25519 (默认) / [2] ML-KEM-768: " _enc_choice
                    case "$_enc_choice" in
                        2) ENC_AUTH="mlkem768" ;;
                        ""|1) ENC_AUTH="x25519" ;;
                        *) _error "无效选择。"; return 1 ;;
                    esac
                    _modify_node_apply "$tag" "$expected_node" "$expected_metadata" "$proxy_name" enc_keys
                    unset ENC_AUTH
                    ;;
                vless-ws-tls|trojan-ws-tls|vless-xhttp-enc-tls|vless-xhttp-enc|vless-xhttp-reality-enc)
                    current=$(printf '%s' "$expected_node" | jq -r '.transport.path // "/"')
                    read -r -p "请输入新传输路径 (当前: ${current}): " value
                    [ -n "$value" ] || { _error "路径不能为空。"; return 1; }; [[ "$value" == /* ]] || value="/$value"
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" transport "$value"
                    ;;
                vless-grpc-tls)
                    current=$(printf '%s' "$expected_node" | jq -r '.transport.service_name // empty')
                    read -r -p "请输入新 gRPC serviceName (当前: ${current}): " value
                    [ -n "$value" ] && [[ "$value" != *[[:space:]]* ]] || { _error "serviceName 不能为空或包含空白。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" transport "$value"
                    ;;
                hysteria2)
                    echo "  1) 开启/重新生成 Salamander 密码"; echo "  2) 关闭混淆"
                    read -r -p "请选择 [1-2]: " value2
                    if [ "$value2" = "1" ]; then read -r -s -p "请输入混淆密码 (回车随机): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}; elif [ "$value2" = "2" ]; then value=""; else _error "无效选择。"; return 1; fi
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_obfs "$value"
                    ;;
                *) _error "该节点没有此修改项。"; return 1 ;;
            esac
            ;;
        7)
            if [ "$variant" = "vless-xhttp-reality-enc" ]; then
                read -r -p "重新生成后旧客户端将立即失效，确认继续？[y/N]: " confirm
                [[ "$confirm" =~ ^[Yy]$ ]] || return
                _modify_node_apply "$tag" "$expected_node" "$expected_metadata" "$proxy_name" reality_keys
                return $?
            fi
            [ "$variant" = "hysteria2" ] || { _error "该节点没有端口跳跃。"; return 1; }
            current=$(jq -r --arg tag "$tag" '.[$tag].portHopping // "未启用"' "$METADATA_FILE")
            read -r -p "请输入新跳跃范围 start-end，输入 none 关闭 (当前: ${current}): " value
            if [ "$value" = "none" ]; then value=""; else
                [[ "$value" =~ ^([1-9][0-9]*)-([1-9][0-9]*)$ ]] || { _error "范围格式无效。"; return 1; }
                [ "${BASH_REMATCH[1]}" -ge 1 ] && [ "${BASH_REMATCH[2]}" -le 65535 ] && [ "${BASH_REMATCH[1]}" -le "${BASH_REMATCH[2]}" ] || { _error "跳跃范围无效。"; return 1; }
            fi
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_hop "$value"
            ;;
        8)
            [ "$variant" = "hysteria2" ] || { _error "该节点没有带宽参数。"; return 1; }
            read -r -p "请输入客户端上行 Mbps: " value
            read -r -p "请输入客户端下行 Mbps: " value2
            [[ "$value" =~ ^[1-9][0-9]*$ && "$value2" =~ ^[1-9][0-9]*$ ]] && [ "$value" -ge 1 ] && [ "$value2" -ge 1 ] || { _error "带宽必须是正整数。"; return 1; }
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_bandwidth "$value" "$value2"
            ;;
        0) return ;;
        *) _error "无效选择。"; return 1 ;;
    esac
}

# --- 更新管理脚本 ---
_download_bash_script_atomic() {
    local url="$1" target="$2" label="${3:-脚本}"
    [[ "$url" == https://* ]] || { _error "拒绝从非 HTTPS 地址下载 ${label}。"; return 1; }
    mkdir -p "$(dirname "$target")" || return 1
    local tmp
    tmp=$(mktemp "$(dirname "$target")/.${label}.new.XXXXXX") || return 1
    if ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 -o "$tmp" "$url" || [ ! -s "$tmp" ]; then
        rm -f "$tmp"
        _error "${label} 下载失败或内容为空。"
        return 1
    fi
    if ! head -n 1 "$tmp" | grep -q '^#!/bin/bash' || ! bash -n "$tmp" 2>/dev/null; then
        rm -f "$tmp"
        _error "${label} 未通过 Bash 脚本格式/语法校验，已拒绝覆盖。"
        return 1
    fi
    chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$target" || { rm -f "$tmp"; return 1; }
}

_update_script_locked() {
    _info "--- 更新脚本 ---"

    if [ "$SCRIPT_UPDATE_URL" == "YOUR_GITHUB_RAW_URL_HERE/singbox.sh" ]; then
        _error "错误：您尚未在脚本中配置 SCRIPT_UPDATE_URL 变量。"
        _warning "请编辑此脚本，找到 SCRIPT_UPDATE_URL 并填入您正确的 GitHub raw 链接。"
        return 1
    fi

    local cache_bust downloaded_version script_name script_path script_url stage backup i j
    local names=("singbox.sh")
    local targets=("$SELF_SCRIPT_PATH")
    local urls=()
    local stages=() backups=() had_original=()
    cache_bust=$(date +%s)
    urls+=("${SCRIPT_UPDATE_URL}?v=${cache_bust}")

    _info "正在预下载并校验全部脚本组件..."
    for i in "${!names[@]}"; do
        script_name=${names[$i]}
        script_path=${targets[$i]}
        script_url=${urls[$i]}
        mkdir -p "$(dirname "$script_path")" || return 1
        stage=$(mktemp "$(dirname "$script_path")/.${script_name}.stage.XXXXXX") || return 1
        rm -f -- "$stage"
        if ! _download_bash_script_atomic "$script_url" "$stage" "$script_name"; then
            rm -f -- "$stage" "${stages[@]}"
            _error "脚本组件 ${script_name} 下载或校验失败；本地文件均未修改。"
            return 1
        fi
        stages+=("$stage")
    done

    downloaded_version=$(sed -n 's/^export SCRIPT_VERSION="\([^"]*\)".*/\1/p' "${stages[0]}" | head -n 1)
    if [ -z "$downloaded_version" ]; then
        rm -f -- "${stages[@]}"
        _error "下载的主脚本缺少 SCRIPT_VERSION，已拒绝更新。"
        return 1
    fi
    if [[ "$SCRIPT_VERSION" =~ ^[0-9]+$ && "$downloaded_version" =~ ^[0-9]+$ ]] \
        && [ "$((10#$downloaded_version))" -lt "$((10#$SCRIPT_VERSION))" ]; then
        rm -f -- "${stages[@]}"
        _error "仓库版本 v${downloaded_version} 低于本地 v${SCRIPT_VERSION}，已拒绝自动降级。"
        return 1
    fi

    # 全部验证成功后才建回滚副本, 任一替换失败即恢复整组文件。
    for i in "${!targets[@]}"; do
        script_path=${targets[$i]}
        if [ -e "$script_path" ] || [ -L "$script_path" ]; then
            backup=$(mktemp "$(dirname "$script_path")/.${names[$i]}.rollback.XXXXXX") || {
                rm -f -- "${stages[@]}" "${backups[@]}"
                return 1
            }
            if ! cp -p -- "$script_path" "$backup"; then
                rm -f -- "$backup" "${stages[@]}" "${backups[@]}"
                return 1
            fi
            backups+=("$backup")
            had_original+=(1)
        else
            backups+=("")
            had_original+=(0)
        fi
    done

    local commit_failed=0
    for i in "${!targets[@]}"; do
        if ! chmod 755 "${stages[$i]}" || ! mv -f -- "${stages[$i]}" "${targets[$i]}"; then
            commit_failed=1
            break
        fi
    done
    if [ "$commit_failed" -ne 0 ]; then
        _error "脚本组提交失败，正在恢复更新前的全部组件。"
        for j in "${!targets[@]}"; do
            if [ "${had_original[$j]}" -eq 1 ] && [ -n "${backups[$j]}" ]; then
                mv -f -- "${backups[$j]}" "${targets[$j]}" 2>/dev/null || true
            else
                rm -f -- "${targets[$j]}"
            fi
        done
        rm -f -- "${stages[@]}" "${backups[@]}"
        return 1
    fi

    rm -f -- "${stages[@]}" "${backups[@]}"
    _success "脚本组件已作为一个事务完成更新：v${SCRIPT_VERSION} -> v${downloaded_version}"

    # yq 是独立工具，不参与脚本文件事务；失败时明确提示，不伪报全部成功。
    if ! _install_yq; then
        _warning "脚本已更新，但 yq 检查/更新失败，请检查网络后重试。"
    fi

    _info "请重新运行脚本以应用所有变更："
    echo -e "${YELLOW}bash ${SELF_SCRIPT_PATH}${NC}"
    return 0
}

_update_script() {
    _with_state_lock _update_script_locked
    local rc=$?
    [ "$rc" -eq 0 ] && exit 0
    return "$rc"
}

# 守卫函数：检查 sing-box 核心是否已安装
_require_singbox() {
    if [ ! -f "${SINGBOX_BIN}" ]; then
        _error "此功能需要先安装 Sing-box 核心。请前往主菜单【核心管理】-> [15] 进行安装。"
        return 1
    fi
    return 0
}

_install_or_update_singbox() {
    local current_ver="未安装" choice confirm locked_ver=""
    if [ -f "${SINGBOX_BIN}" ]; then
        current_ver=$(env GOMEMLIMIT="$(_get_mem_limit)MiB" "${SINGBOX_BIN}" version 2>/dev/null | head -n1 | awk '{print $3}')
        [ -n "$current_ver" ] || current_ver="未知"
    fi
    locked_ver=$(_read_singbox_core_lock 2>/dev/null || true)

    clear
    echo -e "${CYAN}"
    echo '  ╔═══════════════════════════════════════╗'
    echo '  ║       安装/更新 Sing-box 核心         ║'
    echo '  ╚═══════════════════════════════════════╝'
    echo -e "${NC}"
    echo -e "  来源: ${CYAN}github.com/${SINGBOX_LEAN_REPO} (tag ${SINGBOX_LEAN_RELEASE_TAG})${NC}"
    if [ "$current_ver" = "未安装" ]; then
        echo -e "  当前版本: ${YELLOW}未安装${NC}"
    else
        echo -e "  当前版本: ${GREEN}v${current_ver}${NC}"
    fi
    if [ -n "$locked_ver" ]; then
        echo -e "  版本策略: ${YELLOW}已锁定 v${locked_ver} (禁止更换版本, 可重装同版本)${NC}"
        if [ "$current_ver" != "$locked_ver" ] && [ "$current_ver" != "未安装" ]; then
            _warn "检测到锁定版本与当前核心不一致, 请先 [4] 解锁, 或重装 v${locked_ver} 恢复。"
        fi
    else
        echo -e "  版本策略: ${GREEN}未锁定, 可自由更新${NC}"
    fi
    echo ""
    echo -e "    ${GREEN}[1]${NC} 安装/更新最新版 (tag ${SINGBOX_LEAN_RELEASE_TAG} 的最新资产)"
    echo -e "    ${GREEN}[2]${NC} 安装历史版本 (列出仓库里所有已发布版本, 自选)"
    echo -e "    ${GREEN}[3]${NC} 锁定当前版本 v${current_ver} (锁定后禁止更换版本)"
    echo -e "    ${YELLOW}[4]${NC} 解除锁定 (之后可自由更新)"
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    read -r -p "  请选择 [0-4]: " choice
    case "$choice" in
        1)
            if [ -n "$locked_ver" ]; then
                _error "当前核心已锁定为 v${locked_ver}, 不允许更新到其他版本。"
                _info "如需更新, 请先选 [4] 解除锁定; 如需修复, 可用 [2] 选 v${locked_ver} 重装。"
                return 1
            fi
            _do_update_singbox latest
            ;;
        2)
            if [ -n "$locked_ver" ]; then
                _error "当前核心已锁定为 v${locked_ver}, 不允许更换版本。"
                _info "如需更换, 请先选 [4] 解除锁定; 如需修复, 可在下面选 v${locked_ver} 重装。"
                # 锁定时仍允许进列表选同版本重装, _do_update_singbox 会再校验。
            fi
            _install_lean_historical
            ;;
        3)
            if [ "$current_ver" = "未安装" ] || [ "$current_ver" = "未知" ]; then
                _error "当前未安装可锁定的核心, 请先选 [1] 安装。"
                return 1
            fi
            if [ "$locked_ver" = "$current_ver" ]; then
                _info "已锁定 v${current_ver}, 无需重复锁定。"
                return 0
            fi
            if [ -n "$locked_ver" ]; then
                _warn "当前已锁定 v${locked_ver}, 将改为锁定 v${current_ver}。"
            fi
            read -r -p "  确认锁定当前版本 v${current_ver}? 锁定后 [1][2] 将拒绝更换版本 (y/N): " confirm
            [[ "$confirm" =~ ^[Yy]$ ]] || { _info "已取消锁定。"; return 0; }
            if _write_singbox_core_lock "$current_ver"; then
                _secure_state_permissions
                _success "已锁定当前版本 v${current_ver}。"
            else
                _error "锁定写入失败。"
                return 1
            fi
            ;;
        4)
            if [ -z "$locked_ver" ]; then
                _info "当前未锁定, 无需解除。"
                return 0
            fi
            read -r -p "  确认解除 v${locked_ver} 的锁定? (y/N): " confirm
            [[ "$confirm" =~ ^[Yy]$ ]] || { _info "已取消。"; return 0; }
            _unlock_singbox_core
            _success "已解除锁定, 现在可以自由更新核心。"
            ;;
        0) return 0 ;;
        *) _error "无效输入, 请选择 [0-4]。"; return 1 ;;
    esac
}

_install_lean_historical() {
    local versions_tsv
    versions_tsv=$(_lean_list_versions) || versions_tsv=""
    if [ -z "$versions_tsv" ]; then
        _error "无法读取 ${SINGBOX_LEAN_REPO} 的发布信息。"
        return 1
    fi
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) _error "精简版不支持架构: $arch (仅 amd64 / arm64)"; return 1 ;;
    esac
    versions_tsv=$(printf '%s\n' "$versions_tsv" | awk -F'\t' -v suffix="-lean-${arch}" 'length($2) >= length(suffix) && substr($2, length($2) - length(suffix) + 1) == suffix')
    if [ -z "$versions_tsv" ]; then
        _error "仓库里没有本机架构 (${arch}) 可用的精简版资产。"
        return 1
    fi
    echo ""
    echo "  历史版本 (按发布时间倒序, 资产名 sing-box-<版本>-lean-<架构>):"
    local i=1 ver tag published
    local -a vers=()
    while IFS=$'\t' read -r ver _name _url _digest tag published; do
        [ -n "$ver" ] || continue
        # 同版本只显示一次 (滚动 tag 里可能多资产同名)。
        local dup=0 v
        for v in "${vers[@]}"; do [ "$v" = "$ver" ] && dup=1 && break; done
        [ "$dup" = "1" ] && continue
        vers+=("$ver")
        echo -e "    ${GREEN}[$i]${NC} v${ver}  (tag ${tag}, ${published:0:10})"
        i=$((i + 1))
    done < <(printf '%s\n' "$versions_tsv")
    if [ "${#vers[@]}" -eq 0 ]; then
        _error "仓库里没有可用的精简版资产。"
        return 1
    fi
    echo "    [0] 返回"
    echo ""
    read -r -p "  请选择编号, 或直接输入版本号 (如 1.14.3-extended-2.7.3 / 1.15.0-alpha.13-xiaobaf14g.11): " choice
    local target=""
    if [ "$choice" = "0" ]; then return 0; fi
    if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#vers[@]}" ]; then
        target="${vers[$((choice - 1))]}"
    elif [[ "$choice" =~ $SINGBOX_VERSION_RE ]]; then
        target="$choice"
    else
        _error "无效输入。"
        return 1
    fi
    _do_update_singbox "$target"
}

# 锁定时只放行同版本重装; 未锁定时装完不自动锁定, 要单独选 [3]。
_do_update_singbox() {
    local install_target="${1:-latest}" locked_ver=""
    locked_ver=$(_read_singbox_core_lock 2>/dev/null || true)
    if [ -n "$locked_ver" ]; then
        if [ "$install_target" = "latest" ]; then
            _error "版本锁已启用 (v${locked_ver}), 拒绝更新到最新版。"
            return 1
        fi
        if [ "$install_target" != "$locked_ver" ]; then
            _error "版本锁已启用 (v${locked_ver}), 拒绝安装 v${install_target}。"
            return 1
        fi
        _info "与锁定版本一致 (v${locked_ver}), 允许重装修复。"
    fi
    case "$install_target" in
        latest) ;;
        [0-9]*-extended-*) ;;
        [0-9]*-alpha.*-xiaobaf14g.*) ;;
        *) _error "无效的 sing-box 安装目标: ${install_target}"; return 1 ;;
    esac

    _info "--- 安装/更新 Sing-box 核心 (精简版) ---"
    _install_dependencies
    if ! _install_sing_box "$install_target"; then
        _error "Sing-box 核心安装/更新失败。"
        return 1
    fi

    _success "sing-box 核心已暂存, 正在执行配置和服务验证。"
    if [ ! -f "${CONFIG_FILE}" ] || [ ! -f "${CLASH_YAML_FILE}" ]; then
        _info "检测到主配置文件缺失, 正在初始化..."
        _initialize_config_files || { _rollback_singbox_binary; return 1; }
    fi
    _init_relay_config
    _ensure_relay_config || { _rollback_singbox_binary; return 1; }
    _secure_state_permissions

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新核心未通过 config.json + relay.json 组合校验, 正在恢复旧核心:"
        echo "$check_result"
        _rollback_singbox_binary
        return 1
    fi

    _create_service_files
    _setup_log_cleanup
    _info "正在启动/重启 [主] 服务 (sing-box)..."
    if ! _manage_service restart; then
        _error "新核心启动失败, 正在恢复旧核心。"
        _rollback_singbox_binary
        if [ -x "$SINGBOX_BIN" ]; then _manage_service restart >/dev/null 2>&1 || true; fi
        return 1
    fi

    _commit_singbox_binary
    if [ -n "$locked_ver" ]; then
        _success "[主] 服务已使用锁定核心 v${SINGBOX_STAGED_VERSION:-未知} 启动, 锁定 v${locked_ver} 保持生效。"
    else
        _success "[主] 服务已使用精简核心 v${SINGBOX_STAGED_VERSION:-未知} 启动, 更新已提交 (未锁定, 可在菜单 [3] 锁定当前版本)。"
    fi
}

# --- WARP ---
# Google 送中时默认规则与自定义域名走 WARP，其余直连；凭据来自 wgcf 注册。
# reserved 不在 wgcf 输出里，须用 API client_id 再算：base64 解码得到的 3 个字节。

_warp_state_init() {
    mkdir -p "$SINGBOX_DIR" || return 1
    if [ ! -s "$WARP_STATE_FILE" ]; then
        printf '%s\n' '{"enabled":false,"rule_google":true,"rule_meta":false,"rule_youtube":false,"custom_domains":[]}' > "$WARP_STATE_FILE" || return 1
    else
        jq empty "$WARP_STATE_FILE" >/dev/null 2>&1 || return 1
        if ! jq -e 'has("rule_google") and has("rule_meta") and has("rule_youtube")' "$WARP_STATE_FILE" >/dev/null 2>&1; then
            _atomic_modify_json "$WARP_STATE_FILE" '
                .rule_google = (if has("rule_google") then .rule_google else true end)
                | .rule_meta = (if has("rule_meta") then .rule_meta else false end)
                | .rule_youtube = (if has("rule_youtube") then .rule_youtube else false end)
                | .custom_domains = (.custom_domains // [])
            ' || return 1
        fi
    fi
    chmod 600 "$WARP_STATE_FILE" 2>/dev/null || true
    jq empty "$WARP_STATE_FILE" >/dev/null 2>&1
}

_warp_managed_tags_json() {
    jq -cn \
        --arg g1 "$WARP_GOOGLE_SRS_TAG" --arg g2 "$WARP_GOOGLE_INLINE_TAG" \
        --arg m1 "$WARP_META_SRS_TAG" --arg m2 "$WARP_META_INLINE_TAG" \
        --arg y1 "$WARP_YOUTUBE_SRS_TAG" --arg y2 "$WARP_YOUTUBE_INLINE_TAG" \
        --arg c1 "$WARP_CUSTOM_TAG" \
        '[$g1, $g2, $m1, $m2, $y1, $y2, $c1]'
}

_warp_fetch_srs() {
    local url="$1" file="$2" label="$3" offline="${4:-}" srs_tmp
    [ "$offline" = "--offline" ] && return 0
    srs_tmp=$(mktemp "${file}.tmp.XXXXXX") || return 1
    if curl -fsSL --retry 3 --connect-timeout 10 --max-time 30 "$url" -o "$srs_tmp" 2>/dev/null && [ -s "$srs_tmp" ]; then
        chmod 600 "$srs_tmp" 2>/dev/null || true
        mv -f -- "$srs_tmp" "$file" || { rm -f -- "$srs_tmp"; return 1; }
    else
        rm -f -- "$srs_tmp"
        if [ -s "$file" ]; then
            _warn "${label} 规则集更新失败，继续沿用本地缓存。"
        else
            _warn "${label} 规则集下载失败，将使用内联兜底域名。"
        fi
    fi
    return 0
}

_warp_inline_ruleset_json() {
    local tag="$1"
    shift
    printf '%s\n' "$@" | jq -R . | jq -cs --arg tag "$tag" '
        {type:"inline", tag:$tag, rules:[{domain:., domain_suffix:map("." + .)}]}
    '
}

_warp_enabled() {
    [ -s "$WARP_STATE_FILE" ] && jq -e '.enabled == true' "$WARP_STATE_FILE" >/dev/null 2>&1
}

_warp_has_credentials() {
    [ -s "$WARP_STATE_FILE" ] && jq -e '(.private_key // "" | length > 0) and (.address // [] | length > 0) and (.reserved // [] | length == 3)' "$WARP_STATE_FILE" >/dev/null 2>&1
}

_warp_install_wgcf() {
    [ -x "$WGCF_BIN" ] && return 0
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) _error "wgcf 不支持架构: $arch (仅 amd64 / arm64)"; return 1 ;;
    esac
    local url="https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VERSION}/wgcf_${WGCF_VERSION}_linux_${arch}"
    local tmp try ok=0
    tmp=$(mktemp /tmp/.wgcf.XXXXXX) || return 1
    for try in 1 2 3; do
        if curl -fsSL --connect-timeout 10 --max-time 60 -o "$tmp" "$url" && [ -s "$tmp" ]; then ok=1; break; fi
        sleep 2
    done
    if [ "$ok" != "1" ]; then rm -f "$tmp"; _error "wgcf 下载失败 (3 次重试后)。"; return 1; fi
    chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$WGCF_BIN" || { rm -f "$tmp"; return 1; }
}

# 核心是否含 WireGuard；不含时拒绝启用，避免配了个永远握不上手的 endpoint。
_warp_core_supports_wireguard() {
    [ -x "$SINGBOX_BIN" ] || return 1
    # 不用 mktemp：部分系统（busybox/toybox）的 mktemp 要求模板以 XXXXXX 结尾，
    # 带 .json 后缀的模板会直接报错，探针还没跑就判不支持。
    local tmp="/tmp/.warp-core-check.$$.json" rc
    printf '%s\n' '{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[{"type":"wireguard","tag":"warp","address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"engage.cloudflareclient.com","port":2408,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","allowed_ips":["0.0.0.0/0"]}],"mtu":1280}]}' > "$tmp" || return 1
    env GOMEMLIMIT="$(_get_mem_limit)MiB" "$SINGBOX_BIN" check -c "$tmp" >/dev/null 2>&1
    rc=$?
    rm -f "$tmp"
    return $rc
}

_warp_register() {
    _warp_install_wgcf || return 1
    mkdir -p "$SINGBOX_DIR" || return 1
    if [ ! -s "$WARP_ACCOUNT_FILE" ] || ! grep -q "device_id" "$WARP_ACCOUNT_FILE" 2>/dev/null; then
        _info "正在向 Cloudflare 注册 WARP 账号..."
        if ! (cd "$SINGBOX_DIR" && "$WGCF_BIN" register --accept-tos >/dev/null 2>&1); then
            _error "WARP 注册失败，请检查网络后重试。"
            return 1
        fi
    fi
    if ! (cd "$SINGBOX_DIR" && "$WGCF_BIN" generate >/dev/null 2>&1); then
        _error "WARP 配置生成失败。"
        return 1
    fi
    local device_id access_token private_key v4 v6 client_id reserved_json api_resp
    device_id=$(grep -E "^device_id" "$WARP_ACCOUNT_FILE" | sed -E "s/^[^=]*=[[:space:]]*//; s/^'//; s/'$//")
    access_token=$(grep -E "^access_token" "$WARP_ACCOUNT_FILE" | sed -E "s/^[^=]*=[[:space:]]*//; s/^'//; s/'$//")
    private_key=$(grep -E "^PrivateKey" "$WARP_PROFILE_FILE" | sed -E "s/^[^=]*=[[:space:]]*//; s/^'//; s/'$//")
    local _addr_all
    _addr_all=$(grep -E "^Address" "$WARP_PROFILE_FILE" | cut -d= -f2- | tr -d ' ' | paste -sd, -)
    v4=$(printf '%s' "$_addr_all" | cut -d, -f1)
    v6=$(printf '%s' "$_addr_all" | cut -d, -f2)
    [ -n "$device_id" ] && [ -n "$access_token" ] && [ -n "$private_key" ] && [ -n "$v4" ] && [ -n "$v6" ] || {
        _error "WARP 凭据解析失败。"
        return 1
    }
    api_resp=$(curl -s --max-time 20 -H "Authorization: Bearer $access_token" -H "User-Agent: 1.1.1.1/6.38.9-5641 (Android 16.0.0)" -H "CF-Client-Version: a-6.38.9-5641" "https://api.cloudflareclient.com/v0a5641/reg/$device_id" 2>/dev/null)
    client_id=$(printf '%s' "$api_resp" | jq -r '.config.client_id // empty' 2>/dev/null)
    [ -n "$client_id" ] || { _error "拿不到 client_id，reserved 无法计算，WARP 不启用。"; return 1; }
    reserved_json=$(printf '%s' "$client_id" | base64 -d 2>/dev/null | od -An -v -tu1 | awk 'NF == 3 {printf "[%s,%s,%s]", $1, $2, $3}')
    printf '%s' "$reserved_json" | jq -e 'length == 3' >/dev/null 2>&1 || { _error "reserved 计算失败，WARP 不启用。"; return 1; }
    _warp_state_init || return 1
    _atomic_modify_json "$WARP_STATE_FILE" '.private_key = $pk | .address = [$v4, $v6] | .reserved = $rs' \
        --arg pk "$private_key" --arg v4 "$v4" --arg v6 "$v6" --argjson rs "$reserved_json" || return 1
    _secure_state_permissions
}

# 任一已开启预设规则的 .srs 缺失时返回 0（需要联网重拉），否则返回 1。
_warp_srs_missing() {
    local missing=1
    if jq -e 'if has("rule_google") then .rule_google else true end' "$WARP_STATE_FILE" >/dev/null 2>&1; then
        [ -s "$WARP_GOOGLE_SRS_FILE" ] || missing=0
    fi
    if jq -e '.rule_meta == true' "$WARP_STATE_FILE" >/dev/null 2>&1; then
        [ -s "$WARP_META_SRS_FILE" ] || missing=0
    fi
    if jq -e '.rule_youtube == true' "$WARP_STATE_FILE" >/dev/null 2>&1; then
        [ -s "$WARP_YOUTUBE_SRS_FILE" ] || missing=0
    fi
    [ "$missing" = "0" ]
}

# 按需联网应用 WARP 配置并重启：缺已开启规则的 .srs 时在线拉取，否则离线重建。
_warp_apply_restart() {
    if _warp_srs_missing; then
        _warp_apply_config && _manage_service "restart"
    else
        _warp_apply_config --offline && _manage_service "restart"
    fi
}

_warp_custom_ruleset_json() {
    jq -c --arg tag "$WARP_CUSTOM_TAG" '
        (.custom_domains // []) as $d
        | if ($d | length) > 0 then
            {type:"inline", tag:$tag, rules:[{domain:$d, domain_suffix:($d | map("." + .))}]}
          else null end
    ' "$WARP_STATE_FILE"
}

# 只改配置不重启（调用方负责）；未启用时等价于移除 WARP 配置。
# 端点必须写 IP：这版核只往写死的 endpoint IP 发包，写域名握手通、数据永远报 no known endpoint for peer；每次 apply 重解析，解析不到用 Cloudflare 固定 anycast IP。
_warp_resolve_peer_ip() {
    local ip="" v6=""
    # 纯 IPv6 机器的 DNS 照样返回 A 记录，先看有没有 IPv4 默认路由；ip 命令缺失时按有路由处理。
    local has_v4_route=1
    if command -v ip >/dev/null 2>&1; then
        has_v4_route=""
        ip -4 route show default 2>/dev/null | grep -q . && has_v4_route=1
    fi
    if [ -n "$has_v4_route" ] && command -v getent >/dev/null 2>&1; then
        ip=$(getent ahosts "$WARP_ENDPOINT_HOST" 2>/dev/null | awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $1; exit}')
    fi
    if [ -z "$ip" ] && command -v getent >/dev/null 2>&1; then
        v6=$(getent ahosts "$WARP_ENDPOINT_HOST" 2>/dev/null | awk '$1 ~ /:/ {print $1; exit}')
    fi
    if [ -z "$ip" ] && [ -z "$v6" ] && command -v nslookup >/dev/null 2>&1; then
        # nslookup 头两行是 DNS 服务器自身的 Server:/Address:，只取空行后的应答区。
        if [ -n "$has_v4_route" ]; then
            ip=$(nslookup "$WARP_ENDPOINT_HOST" 2>/dev/null | awk '/^$/{seen=1; next} seen && /Address/ && $NF ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {ip=$NF} END {print ip}')
        fi
        [ -z "$ip" ] && v6=$(nslookup -type=AAAA "$WARP_ENDPOINT_HOST" 2>/dev/null | awk '/^$/{seen=1; next} seen && /Address/ && $NF ~ /:/ {ip=$NF} END {print ip}')
    fi
    if [ -n "$ip" ]; then
        printf '%s' "$ip"
    elif [ -n "$v6" ]; then
        printf '%s' "$v6"
    else
        if [ -n "$has_v4_route" ]; then
            printf '%s' "$WARP_ENDPOINT_IP_FALLBACK"
        else
            printf '%s' "$WARP_ENDPOINT_IP_FALLBACK_V6"
        fi
    fi
}

_warp_apply_config() {
    _warp_state_init || return 1
    if ! _warp_enabled; then _warp_remove_config; return 0; fi
    _warp_has_credentials || { _error "WARP 凭据不完整，请先重新启用。"; return 1; }

    local endpoint_json warp_ip offline="${1:-}"
    local rule_google rule_meta rule_youtube
    rule_google=$(jq -r 'if has("rule_google") then .rule_google else true end' "$WARP_STATE_FILE")
    rule_meta=$(jq -r '.rule_meta // false' "$WARP_STATE_FILE")
    rule_youtube=$(jq -r '.rule_youtube // false' "$WARP_STATE_FILE")

    warp_ip=$(_warp_resolve_peer_ip)
    _info "WARP 节点地址：${warp_ip}:2408（${WARP_ENDPOINT_HOST} 解析结果）"
    endpoint_json=$(jq -c --arg pk "$WARP_PUBLIC_KEY" --arg host "$warp_ip" '
        {type:"wireguard", tag:"warp", address:.address, private_key:.private_key,
         peers:[{address:$host, port:2408, public_key:$pk, allowed_ips:["0.0.0.0/0","::/0"], reserved:.reserved}],
         mtu:1280}
    ' "$WARP_STATE_FILE") || return 1

    local rule_sets_json='[]' v4_tags_json='[]' v6_tags_json='[]' item_json

    # 1. YouTube 规则（v4 优先，排在最前避免被 Google 规则抢先匹配）
    if [ "$rule_youtube" = "true" ]; then
        _warp_fetch_srs "$WARP_YOUTUBE_SRS_URL" "$WARP_YOUTUBE_SRS_FILE" "YouTube" "$offline" || return 1
        if [ -s "$WARP_YOUTUBE_SRS_FILE" ]; then
            item_json=$(jq -cn --arg tag "$WARP_YOUTUBE_SRS_TAG" --arg path "$WARP_YOUTUBE_SRS_FILE" '{type:"local",tag:$tag,format:"binary",path:$path}') || return 1
            rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
            v4_tags_json=$(jq -cn --argjson a "$v4_tags_json" --arg t "$WARP_YOUTUBE_SRS_TAG" '$a + [$t]')
        fi
        item_json=$(_warp_inline_ruleset_json "$WARP_YOUTUBE_INLINE_TAG" "youtube.com" "youtu.be" "ytimg.com" "googlevideo.com" "ggpht.com" "youtubei.googleapis.com") || return 1
        rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
        v4_tags_json=$(jq -cn --argjson a "$v4_tags_json" --arg t "$WARP_YOUTUBE_INLINE_TAG" '$a + [$t]')
    fi

    # 2. Google 系规则（v6 优先，默认开启）
    if [ "$rule_google" = "true" ]; then
        _warp_fetch_srs "$WARP_GOOGLE_SRS_URL" "$WARP_GOOGLE_SRS_FILE" "Google/Gemini" "$offline" || return 1
        if [ -s "$WARP_GOOGLE_SRS_FILE" ]; then
            item_json=$(jq -cn --arg tag "$WARP_GOOGLE_SRS_TAG" --arg path "$WARP_GOOGLE_SRS_FILE" '{type:"local",tag:$tag,format:"binary",path:$path}') || return 1
            rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
            v6_tags_json=$(jq -cn --argjson a "$v6_tags_json" --arg t "$WARP_GOOGLE_SRS_TAG" '$a + [$t]')
        fi
        item_json=$(_warp_inline_ruleset_json "$WARP_GOOGLE_INLINE_TAG" "google.com") || return 1
        rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
        v6_tags_json=$(jq -cn --argjson a "$v6_tags_json" --arg t "$WARP_GOOGLE_INLINE_TAG" '$a + [$t]')
    fi

    # 3. Meta 系 / Muse AI 规则（v6 优先）
    if [ "$rule_meta" = "true" ]; then
        _warp_fetch_srs "$WARP_META_SRS_URL" "$WARP_META_SRS_FILE" "Meta/Muse AI" "$offline" || return 1
        if [ -s "$WARP_META_SRS_FILE" ]; then
            item_json=$(jq -cn --arg tag "$WARP_META_SRS_TAG" --arg path "$WARP_META_SRS_FILE" '{type:"local",tag:$tag,format:"binary",path:$path}') || return 1
            rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
            v6_tags_json=$(jq -cn --argjson a "$v6_tags_json" --arg t "$WARP_META_SRS_TAG" '$a + [$t]')
        fi
        item_json=$(_warp_inline_ruleset_json "$WARP_META_INLINE_TAG" "meta.ai" "meta.com" "muse.ai" "facebook.com" "instagram.com" "threads.net" "fbcdn.net" "cdninstagram.com") || return 1
        rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
        v6_tags_json=$(jq -cn --argjson a "$v6_tags_json" --arg t "$WARP_META_INLINE_TAG" '$a + [$t]')
    fi

    # 4. 自定义域名（v6 优先）
    item_json=$(_warp_custom_ruleset_json) || return 1
    if [ "$item_json" != "null" ]; then
        rule_sets_json=$(jq -cn --argjson a "$rule_sets_json" --argjson b "$item_json" '$a + [$b]')
        v6_tags_json=$(jq -cn --argjson a "$v6_tags_json" --arg t "$WARP_CUSTOM_TAG" '$a + [$t]')
    fi

    local dns_tag managed_tags
    dns_tag=$(jq -r '.dns.final // .dns.servers[0].tag // "dns-local"' "$CONFIG_FILE" 2>/dev/null)
    [ -n "$dns_tag" ] && [ "$dns_tag" != "null" ] || dns_tag="dns-local"
    managed_tags=$(_warp_managed_tags_json)

    _atomic_modify_json "$CONFIG_FILE" '
        def is_warp_rule($tags):
            (.outbound == "warp") or
            ((.action == "resolve") and (((.rule_set // []) | if type == "string" then [.] else . end) | any(. as $t | ($tags | index($t)) != null)));
        .endpoints = ((.endpoints // []) | map(select(.tag != "warp")) + [$ep])
        | .route = (.route // {"rules":[]})
        | .route.rule_set = ((.route.rule_set // []) | map(select((.tag as $t | ($managed | index($t)) == null))) + $new_rs)
        | .route.rules = (
            (if ($v4 | length) > 0 then [{rule_set:$v4, action:"resolve", server:$dns_tag, strategy:"prefer_ipv4"}, {rule_set:$v4, outbound:"warp"}] else [] end)
            + (if ($v6 | length) > 0 then [{rule_set:$v6, action:"resolve", server:$dns_tag, strategy:"prefer_ipv6"}, {rule_set:$v6, outbound:"warp"}] else [] end)
            + ((.route.rules // []) | map(select(is_warp_rule($managed) | not)))
          )
        | .experimental = ((.experimental // {}) + {cache_file:{enabled:true, path:$cache}})
    ' --argjson ep "$endpoint_json" --argjson new_rs "$rule_sets_json" \
      --argjson v4 "$v4_tags_json" --argjson v6 "$v6_tags_json" \
      --argjson managed "$managed_tags" --arg cache "${SINGBOX_DIR}/cache.db" --arg dns_tag "$dns_tag" || return 1
    _check_combined_config_files || return 1
}

_warp_remove_config() {
    [ -s "$CONFIG_FILE" ] || return 0
    local managed_tags
    managed_tags=$(_warp_managed_tags_json)
    _atomic_modify_json "$CONFIG_FILE" '
        def is_warp_rule($tags):
            (.outbound == "warp") or
            ((.action == "resolve") and (((.rule_set // []) | if type == "string" then [.] else . end) | any(. as $t | ($tags | index($t)) != null)));
        .endpoints = ((.endpoints // []) | map(select(.tag != "warp")))
        | .route.rule_set = ((.route.rule_set // []) | map(select((.tag as $t | ($managed | index($t)) == null))))
        | .route.rules = ((.route.rules // []) | map(select(is_warp_rule($managed) | not)))
    ' --argjson managed "$managed_tags" || return 1
    rm -f "$WARP_GOOGLE_SRS_FILE" "$WARP_META_SRS_FILE" "$WARP_YOUTUBE_SRS_FILE"
    _check_combined_config_files || return 1
}

_warp_enable() { _with_state_lock _warp_enable_locked "$@"; }

_warp_enable_locked() {
    _warp_state_init || return 1
    if ! _warp_core_supports_wireguard; then
        _error "当前核心不含 WireGuard (with_wireguard)，无法启用 WARP。"
        _info "请先安装带 with_wireguard,with_gvisor 的核心，再启用。"
        return 1
    fi
    if ! _warp_has_credentials; then
        _warp_register || return 1
    fi
    _atomic_modify_json "$WARP_STATE_FILE" '.enabled = true' || return 1
    if ! _warp_apply_config; then
        _atomic_modify_json "$WARP_STATE_FILE" '.enabled = false' 2>/dev/null || true
        _warp_remove_config 2>/dev/null || true
        return 1
    fi
    if ! _manage_service "restart"; then
        _atomic_modify_json "$WARP_STATE_FILE" '.enabled = false' 2>/dev/null || true
        _warp_remove_config 2>/dev/null || true
        _manage_service "restart" >/dev/null 2>&1 || true
        return 1
    fi
    _success "WARP 已启用：预设规则与自定义域名按开关走 WARP，其余直连。"
    _info "验证：用客户端访问 google.com 应不再跳到 google.com.hk；把 1.1.1.1 加进自定义域名后，https://1.1.1.1/cdn-cgi/trace 才显示 warp=on。"
}

_warp_disable() { _with_state_lock _warp_disable_locked "$@"; }

_warp_disable_locked() {
    _warp_state_init || return 1
    _atomic_modify_json "$WARP_STATE_FILE" '.enabled = false' || return 1
    _warp_remove_config || return 1
    _manage_service "restart" || return 1
    _success "WARP 已停用。"
}

_warp_toggle_rule() { _with_state_lock _warp_toggle_rule_locked "$@"; }

_warp_toggle_rule_locked() {
    local key="$1" label="$2" current new_val
    _warp_state_init || return 1
    current=$(jq -r --arg k "$key" '.[$k] // false' "$WARP_STATE_FILE")
    [ "$current" = "true" ] && new_val=false || new_val=true
    _atomic_modify_json "$WARP_STATE_FILE" '.[$k] = $v' --arg k "$key" --argjson v "$new_val" || return 1
    if _warp_enabled; then
        if ! _warp_apply_config || ! _manage_service "restart"; then
            _atomic_modify_json "$WARP_STATE_FILE" '.[$k] = ($c == "true")' --arg k "$key" --arg c "$current" 2>/dev/null || true
            _warp_apply_config --offline >/dev/null 2>&1 && _manage_service "restart" >/dev/null 2>&1 || true
            return 1
        fi
    fi
    if [ "$new_val" = "true" ]; then
        _success "已开启 [${label}] WARP 规则。"
    else
        _success "已关闭 [${label}] WARP 规则。"
    fi
}

# 换 IP：丢弃旧账号重新注册，自定义域名与规则开关保留；未启用时只换账号不启用。
_warp_rotate() {
    local confirm
    read -r -p "  换 IP 会丢弃当前 WARP 账号并重新注册（注册失败会恢复旧账号），自定义域名与规则开关保留，确定吗？[y/N] " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { _info "已取消。"; return 0; }
    _with_state_lock _warp_rotate_locked "$@"
}

_warp_rotate_locked() {
    local saved_prefs was_enabled=0 backup_dir
    saved_prefs=$(jq -c '{
        custom_domains: (.custom_domains // []),
        rule_google: (if has("rule_google") then .rule_google else true end),
        rule_meta: (.rule_meta // false),
        rule_youtube: (.rule_youtube // false)
    }' "$WARP_STATE_FILE" 2>/dev/null || echo '{"custom_domains":[],"rule_google":true,"rule_meta":false,"rule_youtube":false}')
    _warp_enabled && was_enabled=1
    backup_dir=$(mktemp -d /tmp/.warp-rotate.XXXXXX) || return 1
    # 只挪走凭据文件，不动 config.json 与 .srs；注册失败时原地恢复，运行中的 WARP 零中断。
    mv -f -- "$WARP_STATE_FILE" "$WARP_ACCOUNT_FILE" "$WARP_PROFILE_FILE" "$backup_dir/" 2>/dev/null || true
    if ! _warp_register; then
        _error "WARP 重新注册失败，正在恢复旧账号..."
        mv -f -- "$backup_dir/warp.json" "$WARP_STATE_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-account.toml" "$WARP_ACCOUNT_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-profile.conf" "$WARP_PROFILE_FILE" 2>/dev/null || true
        rm -rf -- "$backup_dir"
        _error "WARP 重新注册失败，已恢复旧账号。"
        return 1
    fi
    _atomic_modify_json "$WARP_STATE_FILE" '. + $p' --argjson p "$saved_prefs" || {
        mv -f -- "$backup_dir/warp.json" "$WARP_STATE_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-account.toml" "$WARP_ACCOUNT_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-profile.conf" "$WARP_PROFILE_FILE" 2>/dev/null || true
        rm -rf -- "$backup_dir"
        return 1
    }
    if [ "$was_enabled" != "1" ]; then
        rm -rf -- "$backup_dir"
        _success "WARP 账号已更换（当前未启用，启用后生效）。"
        return 0
    fi
    _atomic_modify_json "$WARP_STATE_FILE" '.enabled = true' || {
        mv -f -- "$backup_dir/warp.json" "$WARP_STATE_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-account.toml" "$WARP_ACCOUNT_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-profile.conf" "$WARP_PROFILE_FILE" 2>/dev/null || true
        rm -rf -- "$backup_dir"
        return 1
    }
    if ! _warp_apply_config; then
        mv -f -- "$backup_dir/warp.json" "$WARP_STATE_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-account.toml" "$WARP_ACCOUNT_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-profile.conf" "$WARP_PROFILE_FILE" 2>/dev/null || true
        rm -rf -- "$backup_dir"
        _warp_apply_config >/dev/null 2>&1 || true
        _manage_service "restart" >/dev/null 2>&1 || true
        _error "WARP 新账号配置失败，已恢复旧账号。"
        return 1
    fi
    if ! _manage_service "restart"; then
        mv -f -- "$backup_dir/warp.json" "$WARP_STATE_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-account.toml" "$WARP_ACCOUNT_FILE" 2>/dev/null || true
        mv -f -- "$backup_dir/wgcf-profile.conf" "$WARP_PROFILE_FILE" 2>/dev/null || true
        rm -rf -- "$backup_dir"
        _warp_apply_config >/dev/null 2>&1 || true
        _manage_service "restart" >/dev/null 2>&1 || true
        _error "WARP 重启失败，已恢复旧账号。"
        return 1
    fi
    rm -rf -- "$backup_dir"
    _success "WARP IP 已更换：新账号已注册并启用，自定义域名与规则开关已保留。"
    _info "验证：用客户端访问 google.com 应不再跳到 google.com.hk；把 1.1.1.1 加进自定义域名后，https://1.1.1.1/cdn-cgi/trace 才显示 warp=on。"
}

_warp_normalize_domain() {
    local d="$1"
    d=$(printf '%s' "$d" | tr '[:upper:]' '[:lower:]' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\*\.//' -e 's/^\.//' -e 's/\.$//')
    [[ "$d" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || return 1
    printf '%s' "$d"
}

_warp_add_domain() {
    local input
    read -r -p "  输入域名 (如 cloudflare.com，*.cloudflare.com 也行): " input
    _with_state_lock _warp_add_domain_locked "$input" "$@"
}

_warp_add_domain_locked() {
    local input="$1" domain old_domains
    domain=$(_warp_normalize_domain "$input") || { _error "域名格式无效: $input"; return 1; }
    _warp_state_init || return 1
    old_domains=$(jq -c '.custom_domains // []' "$WARP_STATE_FILE") || return 1
    _atomic_modify_json "$WARP_STATE_FILE" '.custom_domains = ((.custom_domains // []) + [$d] | unique)' --arg d "$domain" || return 1
    if _warp_enabled; then
        if ! _warp_apply_restart; then
            _atomic_modify_json "$WARP_STATE_FILE" '.custom_domains = $d' --argjson d "$old_domains" 2>/dev/null || true
            _warp_apply_config --offline >/dev/null 2>&1 && _manage_service "restart" >/dev/null 2>&1 || true
            return 1
        fi
    fi
    _success "已加: $domain (本体与 *.${domain} 都走 WARP)"
}

_warp_remove_domain() {
    _warp_state_init || return 1
    local -a domains=()
    local line input token idx total=0
    while IFS= read -r line; do
        [ -n "$line" ] && domains+=("$line")
    done < <(jq -r '.custom_domains[]?' "$WARP_STATE_FILE" 2>/dev/null)
    total=${#domains[@]}
    if [ "$total" -eq 0 ]; then
        _info "没有自定义域名。"
        return 0
    fi
    echo ""
    for ((idx = 0; idx < total; idx++)); do
        echo -e "    ${GREEN}[$((idx + 1))]${NC} ${domains[$idx]}"
    done
    echo -e "    ${RED}[all]${NC} 清空全部自定义域名"
    echo -e "    ${YELLOW}[0]${NC} 返回"
    echo ""
    read -r -p "  请输入要删除的编号 (支持多选如 1 3 或 1,2): " input
    [ -n "$input" ] || return 0
    local -a tokens=()
    read -r -a tokens <<< "${input//,/ }"
    [ "${#tokens[@]}" -eq 0 ] && return 0
    if [ "${#tokens[@]}" -eq 1 ] && [ "${tokens[0]}" = "0" ]; then return 0; fi
    if [ "${#tokens[@]}" -eq 1 ] && [[ "${tokens[0],,}" == "all" ]]; then
        local confirm
        read -r -p "  确定清空全部 ${total} 个自定义域名? (y/N): " confirm
        [[ "$confirm" == "y" || "$confirm" == "Y" ]] || return 0
    fi
    local -a to_remove=()
    local seen=" "
    if [ "${#tokens[@]}" -eq 1 ] && [[ "${tokens[0],,}" == "all" ]]; then
        to_remove=("${domains[@]}")
    else
        for token in "${tokens[@]}"; do
            [[ "$token" =~ ^[0-9]+$ ]] || { _error "无效编号: ${token} (范围 1-${total})"; return 1; }
            local n=$((10#$token))
            if [ "$n" -lt 1 ] || [ "$n" -gt "$total" ]; then
                _error "无效编号: ${token} (范围 1-${total})"
                return 1
            fi
            if [[ "$seen" != *" $n "* ]]; then
                seen+=" $n "
                to_remove+=("${domains[$((n - 1))]}")
            fi
        done
    fi
    [ "${#to_remove[@]}" -gt 0 ] || return 0
    _with_state_lock _warp_remove_domain_locked "${to_remove[@]}"
}

_warp_remove_domain_locked() {
    _warp_state_init || return 1
    local -a to_remove=("$@")
    [ "${#to_remove[@]}" -gt 0 ] || return 0
    local remove_json old_domains
    remove_json=$(printf '%s\n' "${to_remove[@]}" | jq -R . | jq -s .) || return 1
    old_domains=$(jq -c '.custom_domains // []' "$WARP_STATE_FILE") || return 1
    _atomic_modify_json "$WARP_STATE_FILE" '.custom_domains = ((.custom_domains // []) - $rm)' --argjson rm "$remove_json" || return 1
    if _warp_enabled; then
        if ! _warp_apply_restart; then
            _atomic_modify_json "$WARP_STATE_FILE" '.custom_domains = $d' --argjson d "$old_domains" 2>/dev/null || true
            _warp_apply_config --offline >/dev/null 2>&1 && _manage_service "restart" >/dev/null 2>&1 || true
            return 1
        fi
    fi
    _success "已删除 ${#to_remove[@]} 个域名: ${to_remove[*]}"
}

_warp_menu() {
    local warp_core_ok=""
    while true; do
        clear
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║            WARP 设置                  ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        _warp_state_init 2>/dev/null || true
        local status="未启用" core="未知"
        _warp_enabled && status="${GREEN}已启用${NC}"
        if [ -z "$warp_core_ok" ]; then _warp_core_supports_wireguard && warp_core_ok=1 || warp_core_ok=0; fi
        if [ "$warp_core_ok" = "1" ]; then core="${GREEN}支持${NC}"; else core="${RED}不支持 (缺 with_wireguard)${NC}"; fi

        local st_google="${RED}关${NC}" st_meta="${RED}关${NC}" st_yt="${RED}关${NC}"
        jq -e '.rule_google == true' "$WARP_STATE_FILE" >/dev/null 2>&1 && st_google="${GREEN}开${NC}"
        jq -e '.rule_meta == true' "$WARP_STATE_FILE" >/dev/null 2>&1 && st_meta="${GREEN}开${NC}"
        jq -e '.rule_youtube == true' "$WARP_STATE_FILE" >/dev/null 2>&1 && st_yt="${GREEN}开${NC}"

        echo -e "  状态: ${status}  |  核心: ${core}"
        echo -e "  预设规则:"
        echo -e "    - Google / Gemini (v6 优先): ${st_google}"
        echo -e "    - Meta / Muse AI  (v6 优先): ${st_meta}"
        echo -e "    - YouTube 去广告  (v4 优先): ${st_yt}"
        echo -e "  自定义域名 (v6 优先):"
        if [ -s "$WARP_STATE_FILE" ]; then
            jq -r '.custom_domains[]?' "$WARP_STATE_FILE" | sed 's/^/    - /'
        fi
        echo ""
        echo -e "    ${GREEN}[1]${NC} 启用 WARP (首次自动注册账号)"
        echo -e "    ${GREEN}[2]${NC} 停用 WARP"
        echo -e "    ${GREEN}[3]${NC} 开关 Google / Gemini 规则"
        echo -e "    ${GREEN}[4]${NC} 开关 Meta / Muse AI 规则"
        echo -e "    ${GREEN}[5]${NC} 开关 YouTube 规则 (WARP v4)"
        echo -e "    ${GREEN}[6]${NC} 添加自定义域名"
        echo -e "    ${GREEN}[7]${NC} 删除自定义域名"
        echo -e "    ${GREEN}[8]${NC} 更换 WARP IP (丢弃旧账号重新注册)"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        local choice
        read -r -p "  请选择 [0-8]: " choice
        case "$choice" in
            1) _warp_enable ;;
            2) _warp_disable ;;
            3) _warp_toggle_rule "rule_google" "Google / Gemini" ;;
            4) _warp_toggle_rule "rule_meta" "Meta / Muse AI" ;;
            5) _warp_toggle_rule "rule_youtube" "YouTube" ;;
            6) _warp_add_domain ;;
            7) _warp_remove_domain ;;
            8) _warp_rotate ;;
            0) return 0 ;;
            *) _error "无效输入，请重试。" ;;
        esac
        echo
        read -n 1 -s -r -p "按任意键返回..."
    done
}

_main_menu() {
    while true; do
        clear
        # ASCII Logo
        echo -e "${CYAN}"
        echo '  ____  _             ____            '
        echo ' / ___|(_)_ __   __ _| __ )  _____  __'
        echo ' \___ \| | '\''_ \ / _` |  _ \ / _ \ \/ /'
        echo '  ___) | | | | | (_| | |_) | (_) >  < '
        echo ' |____/|_|_| |_|\__, |____/ \___/_/\_\'
        echo '                |___/    Lite Manager '
        echo -e "${NC}"

        # 版本标题
        echo -e "${CYAN}"
        echo "  ╔═══════════════════════════════════════╗"
        echo "  ║         sing-box 管理脚本 v${SCRIPT_VERSION}         ║"
        echo "  ╚═══════════════════════════════════════╝"
        echo -e "${NC}"
        echo ""

        # 获取系统信息
        local os_info="未知"
        if [ -f /etc/os-release ]; then
            os_info=$(grep -E "^PRETTY_NAME=" /etc/os-release 2>/dev/null | cut -d'"' -f2 | head -1)
            [ -z "$os_info" ] && os_info=$(grep -E "^NAME=" /etc/os-release 2>/dev/null | cut -d'"' -f2 | head -1)
        fi
        [ -z "$os_info" ] && os_info=$(uname -s)

        # 获取 Sing-box 版本和状态
        local sb_version=""
        local service_status="○ 未知"
        if [ -f "$SINGBOX_BIN" ]; then
            sb_version=" v$(env GOMEMLIMIT="$(_get_mem_limit)MiB" "$SINGBOX_BIN" version 2>/dev/null | head -n1 | awk '{print $3}')"
            if _singbox_core_is_locked; then
                sb_version="${sb_version} [固定]"
            fi
            if [ "$INIT_SYSTEM" == "systemd" ]; then
                if systemctl is-active --quiet sing-box 2>/dev/null; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                if rc-service sing-box status 2>/dev/null | grep -q "started"; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            elif [ "$INIT_SYSTEM" == "direct" ]; then
                if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            fi
        else
            service_status="${RED}○ 未安装${NC}"
        fi

        # Argo 状态 = 元数据里有命名隧道节点且 sing-box 在跑。
        local argo_status="${RED}○ 未安装${NC}"
        if [ -s "$ARGO_METADATA_FILE" ] && jq -e 'length > 0' "$ARGO_METADATA_FILE" >/dev/null 2>&1; then
            if _singbox_is_running; then
                argo_status="${GREEN}● 运行中${NC}"
            else
                argo_status="${YELLOW}○ 已安装 (未运行)${NC}"
            fi
        fi

        echo -e "  系统: ${CYAN}${os_info}${NC}  |  模式: ${CYAN}${INIT_SYSTEM}${NC}"
        echo -e "  Sing-box${CYAN}${sb_version}${NC}: ${service_status}  |  Argo: ${argo_status}"
        echo ""

        # 节点管理
        echo -e "  ${CYAN}【节点管理】${NC}"
        echo -e "    ${GREEN}[1]${NC} 添加节点          ${GREEN}[2]${NC} 查看节点链接"
        echo -e "    ${GREEN}[3]${NC} 删除节点          ${GREEN}[4]${NC} 修改节点"
        echo ""

        # 服务控制
        echo -e "  ${CYAN}【服务控制】${NC}"
        echo -e "    ${GREEN}[5]${NC} 重启服务          ${GREEN}[6]${NC} 停止服务"
        echo -e "    ${GREEN}[7]${NC} 查看运行状态      ${GREEN}[8]${NC} 查看实时日志"
        echo -e "    ${GREEN}[9]${NC} 定时重启设置"
        echo -e "    ${GREEN}[10]${NC} 时间诊断/校时"
        echo ""

        # 配置与更新
        echo -e "  ${CYAN}【配置与更新】${NC}"
        echo -e "    ${GREEN}[11]${NC} 检查配置文件    ${GREEN}[12]${NC} 更新脚本"
        echo -e "    ${GREEN}[13]${NC} DNS 设置        ${GREEN}[14]${NC} WARP 设置"
        echo ""

        # 核心管理
        echo -e "  ${CYAN}【核心管理】${NC}"
        echo -e "    ${GREEN}[15]${NC} 安装/更新 Sing-box 核心"
        echo -e "    ${RED}[16]${NC} 卸载脚本"
        echo ""

        echo ""

        echo -e "  ─────────────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 退出脚本"
        echo ""

        read -r -p "  请输入选项 [0-16]: " choice

        case $choice in
            1) _require_singbox && _show_add_node_menu ;;
            2) _require_singbox && _view_nodes ;;
            3) _require_singbox && _delete_node ;;
            4) _require_singbox && _modify_node ;;
            5) _require_singbox && _manage_service "restart" ;;
            6) _require_singbox && _manage_service "stop" ;;
            7) _require_singbox && _manage_service "status" ;;
            8) _require_singbox && _view_log ;;
            9) _require_singbox && _scheduled_restart_menu ;;
            10) _time_menu ;;
            11) _require_singbox && _check_config ;;
            12) _update_script ;;
            13) _require_singbox && _dns_config_menu ;;
            14) _require_singbox && _warp_menu ;;
            15) _install_or_update_singbox ;;
            16) _uninstall ;;
            0) exit 0 ;;
            *) _error "无效输入，请重试。" ;;
        esac
        echo
        read -n 1 -s -r -p "按任意键返回主菜单..."
    done
}

    # 定时重启功能 - 零依赖版本 (Systemd Timer & OpenRC Logic)
    _scheduled_restart_menu() {
        clear
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║         定时重启 sing-box             ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        echo ""

        # 零依赖策略: 不再安装 cron, 仅做简单的环境预判。
        if [ "$INIT_SYSTEM" == "direct" ]; then
            _error "未能识别系统初始化环境 (systemd/openrc)，定时重启功能暂不可用。"
            return
        fi


    # 获取服务器时间信息
    local server_time=$(date '+%Y-%m-%d %H:%M:%S')
    local server_tz_offset=$(date +%z)  # 如: +0800, +0000, -0500
    local server_tz_name=$(date +%Z 2>/dev/null || echo "Unknown")  # 如: CST, UTC

    # 解析时区偏移 (格式: +0800 或 -0500)
    local offset_sign="${server_tz_offset:0:1}"
    local offset_hours="${server_tz_offset:1:2}"
    local offset_mins="${server_tz_offset:3:2}"

    # 去除前导零
    offset_hours=$((10#$offset_hours))
    offset_mins=$((10#$offset_mins))

    # 计算总偏移分钟数
    local server_offset_mins=$((offset_hours * 60 + offset_mins))
    if [ "$offset_sign" == "-" ]; then
        server_offset_mins=$((-server_offset_mins))
    fi

    # 北京时间 = UTC+8 = +480 分钟
    local beijing_offset_mins=480
    local diff_mins=$((beijing_offset_mins - server_offset_mins))
    local diff_hours=$((diff_mins / 60))
    local diff_remaining_mins=$((diff_mins % 60))

    # 格式化显示
    local diff_display=""
    if [ $diff_mins -gt 0 ]; then
        diff_display="北京时间比服务器快 ${diff_hours} 小时"
        if [ $diff_remaining_mins -ne 0 ]; then
            diff_display="${diff_display} ${diff_remaining_mins} 分钟"
        fi
    elif [ $diff_mins -lt 0 ]; then
        diff_display="北京时间比服务器慢 $((-diff_hours)) 小时"
        if [ $diff_remaining_mins -ne 0 ]; then
            diff_display="${diff_display} $((-diff_remaining_mins)) 分钟"
        fi
    else
        diff_display="服务器与北京时间同步"
    fi

    # 检查当前定时任务状态
    local cron_status="未设置"
    local cron_time=""

    if [ "$INIT_SYSTEM" == "systemd" ]; then
        if [ -f "/etc/systemd/system/sing-box-restart.timer" ]; then
            cron_time=$(grep "OnCalendar" /etc/systemd/system/sing-box-restart.timer | cut -d' ' -f2 | cut -d: -f1,2)
            cron_status="已启用 (每天 ${cron_time} 重启 - Systemd)"
        fi
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        if [ -f "/etc/init.d/sing-box-timer" ] && rc-service sing-box-timer status &>/dev/null; then
            cron_time=$(grep "RESTART_TIME=" /etc/init.d/sing-box-timer | cut -d'"' -f2)
            cron_status="已启用 (每天 ${cron_time} 重启 - OpenRC)"
        fi
    fi

    echo -e "  ${CYAN}【服务器时间信息】${NC}"
    echo -e "    当前时间: ${GREEN}${server_time}${NC}"
    echo -e "    时区: ${GREEN}${server_tz_name} (UTC${server_tz_offset})${NC}"
    echo -e "    与北京时间: ${YELLOW}${diff_display}${NC}"
    echo ""
    echo -e "  ${CYAN}【定时重启状态】${NC}"
    if [ "$cron_status" != "未设置" ]; then
        echo -e "    状态: ${GREEN}${cron_status}${NC}"
    else
        echo -e "    状态: ${YELLOW}${cron_status}${NC}"
    fi
    echo ""
    echo -e "  ─────────────────────────────────────────"
    echo -e "    ${GREEN}[1]${NC} 设置定时重启"
    echo -e "    ${GREEN}[2]${NC} 查看当前设置"
    echo -e "    ${RED}[3]${NC} 取消定时重启"
    echo ""
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""

    read -r -p "  请输入选项 [0-3]: " choice

    case $choice in
        1)
            echo ""
            echo -e "  ${CYAN}设置定时重启时间${NC}"
            echo -e "  提示: 输入服务器时区的时间 (24小时制)"
            echo ""
            read -r -p "  请输入重启时间 (格式 HH:MM, 如 04:30): " restart_time

            # 验证时间格式
            if [[ ! "$restart_time" =~ ^([0-1]?[0-9]|2[0-3]):([0-5][0-9])$ ]]; then
                _error "时间格式错误！请使用 HH:MM 格式 (如 04:30)"
                return
            fi

            local hour=$(echo "$restart_time" | cut -d: -f1)
            local min=$(echo "$restart_time" | cut -d: -f2)
            local time_str=$(printf "%02d:%02d" "$((10#$hour))" "$((10#$min))")

            if [ "$INIT_SYSTEM" == "systemd" ]; then
                # Systemd Timer 方案
                cat > /etc/systemd/system/sing-box-restart.service <<EOF
[Unit]
Description=Sing-box Scheduled Restart
[Service]
Type=oneshot
ExecStart=$(command -v systemctl) restart sing-box
EOF
                chmod 644 /etc/systemd/system/sing-box-restart.service 2>/dev/null || true
                cat > /etc/systemd/system/sing-box-restart.timer <<EOF
[Unit]
Description=Sing-box Scheduled Restart Timer
[Timer]
OnCalendar=*-*-* ${time_str}:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
                chmod 644 /etc/systemd/system/sing-box-restart.timer 2>/dev/null || true
                systemctl daemon-reload
                systemctl enable --now sing-box-restart.timer
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                # OpenRC 调度服务方案
                cat > /usr/local/bin/sb-timer.sh <<EOF
#!/bin/bash
TARGET_TIME="\$1"
while true; do
    if [ "\$(date +%H:%M)" == "\$TARGET_TIME" ]; then rc-service sing-box restart; sleep 61; fi
    sleep 30
done
EOF
                chmod 755 /usr/local/bin/sb-timer.sh
                cat > /etc/init.d/sing-box-timer <<EOF
#!/sbin/openrc-run
description="Sing-box Scheduled Restart Timer"
command="/usr/local/bin/sb-timer.sh"
command_args="${time_str}"
pidfile="/run/sing-box-timer.pid"
command_background=true
RESTART_TIME="${time_str}"
EOF
                chmod 755 /etc/init.d/sing-box-timer
                rc-service sing-box-timer restart 2>/dev/null
                rc-update add sing-box-timer default 2>/dev/null
            fi

            _success "定时重启已通过 ${INIT_SYSTEM} 原生组件设置完成！"
            echo ""
            echo -e "  重启时间: ${GREEN}每天 ${time_str}${NC} (服务器时区)"

                # 计算对应的北京时间
                local beijing_hour=$((10#$hour + diff_hours))
                local beijing_min=$((10#$min + diff_remaining_mins))

                # 处理分钟溢出
                if [ $beijing_min -ge 60 ]; then
                    beijing_min=$((beijing_min - 60))
                    beijing_hour=$((beijing_hour + 1))
                elif [ $beijing_min -lt 0 ]; then
                    beijing_min=$((beijing_min + 60))
                    beijing_hour=$((beijing_hour - 1))
                fi

                # 处理小时溢出
                if [ $beijing_hour -ge 24 ]; then
                    beijing_hour=$((beijing_hour - 24))
                elif [ $beijing_hour -lt 0 ]; then
                    beijing_hour=$((beijing_hour + 24))
                fi

                echo -e "  对应北京时间: ${YELLOW}$(printf "%02d:%02d" "$beijing_hour" "$beijing_min")${NC}"
            ;;
        2)
            echo ""
            echo -e "  ${CYAN}当前定时任务详情:${NC}"
            if [ "$INIT_SYSTEM" == "systemd" ]; then
                systemctl list-timers sing-box-restart.timer --no-pager
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                rc-service sing-box-timer status
            fi
            ;;
        3)
            echo ""
            if [ "$cron_status" == "未设置" ]; then
                _warning "当前没有设置定时重启"
            else
                read -r -p "$(echo -e ${YELLOW}"  确定取消定时重启? (y/N): "${NC})" confirm
                if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                    _remove_scheduled_restart_components
                    _success "定时重启已取消，相关系统组件已清理。"
                else
                    _info "已取消操作"
                fi
            fi
            ;;
        0)
            return
            ;;
        *)
            _error "无效输入"
            ;;
    esac
}

# 主节点创建整体提交, 任一步失败恢复创建前状态, 校验通过后只重启一次。
_main_create_tx_snapshot_file() {
    local tx_dir="$1" label="$2" source_file="$3"
    if [ -e "$source_file" ] || [ -L "$source_file" ]; then
        [ -f "$source_file" ] || { _error "事务快照目标不是普通文件: $source_file"; return 1; }
        cp -p "$source_file" "${tx_dir}/${label}" || return 1
        : > "${tx_dir}/${label}.present" || return 1
    fi
}

_main_create_tx_restore_file() {
    local tx_dir="$1" label="$2" target_file="$3"
    if [ -f "${tx_dir}/${label}.present" ]; then
        mkdir -p "$(dirname "$target_file")" || return 1
        cp -p "${tx_dir}/${label}" "$target_file" || return 1
    else
        rm -f -- "$target_file" || return 1
    fi
}

_main_create_tx_snapshot() {
    local tx_dir="$1" credential credential_name nft_tables
    mkdir -p "${tx_dir}/credentials" || return 1

    _main_create_tx_snapshot_file "$tx_dir" config.json "$CONFIG_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" metadata.json "$METADATA_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" clash.yaml "$CLASH_YAML_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" argo_metadata.json "$ARGO_METADATA_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" relay.json "$RELAY_CONFIG_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" nft-persist.nft "$NFT_PERSIST_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" nftables.conf /etc/nftables.conf || return 1

    for credential in "$SINGBOX_DIR"/*.pem "$SINGBOX_DIR"/*.key; do
        [ -f "$credential" ] && [ ! -L "$credential" ] || continue
        credential_name="${credential##*/}"
        cp -p "$credential" "${tx_dir}/credentials/${credential_name}" || return 1
    done

    # 该表只归 singboxlite 使用, 能枚举 nftables 时存完整可回放快照, 否则 HY2 降级为原生多监听。
    if command -v nft >/dev/null 2>&1 && nft_tables=$(nft list tables 2>/dev/null); then
        : > "${tx_dir}/nft.available" || return 1
        if printf '%s\n' "$nft_tables" | grep -Eq "^[[:space:]]*table[[:space:]]+inet[[:space:]]+${NFT_TABLE}[[:space:]]*$"; then
            nft list table inet "$NFT_TABLE" > "${tx_dir}/nft-table.nft" 2>/dev/null || return 1
            : > "${tx_dir}/nft.present" || return 1
        fi
    else
        : > "${tx_dir}/nft.unavailable" || return 1
    fi
}

_main_create_tx_restore_credentials() {
    local tx_dir="$1" credential credential_name restore_failed=0
    while IFS= read -r -d '' credential; do
        credential_name="${credential##*/}"
        if [ ! -f "${tx_dir}/credentials/${credential_name}" ]; then
            rm -f -- "$credential" || restore_failed=1
        fi
    done < <(find "$SINGBOX_DIR" -maxdepth 1 -type f \( -name '*.pem' -o -name '*.key' \) -print0 2>/dev/null)

    for credential in "${tx_dir}/credentials"/*.pem "${tx_dir}/credentials"/*.key; do
        [ -f "$credential" ] || continue
        cp -p "$credential" "${SINGBOX_DIR}/${credential##*/}" || restore_failed=1
    done
    [ "$restore_failed" -eq 0 ]
}

_main_create_tx_remove_new_nft_comments() {
    local tx_dir="$1" tag cleanup_failed=0
    [ -s "$CONFIG_FILE" ] || return 0

    if [ -f "${tx_dir}/config.json.present" ]; then
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" || cleanup_failed=1
        done < <(jq -r --slurpfile before "${tx_dir}/config.json" '
            ($before[0].inbounds // [] | map(.tag // "")) as $old
            | .inbounds[]? | (.tag // "") as $tag
            | select($tag != "" and (($old | index($tag)) == null)) | $tag
        ' "$CONFIG_FILE" 2>/dev/null)
    else
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" || cleanup_failed=1
        done < <(jq -r '.inbounds[]?.tag // empty' "$CONFIG_FILE" 2>/dev/null)
    fi
    [ "$cleanup_failed" -eq 0 ]
}

_main_create_tx_restore() {
    local tx_dir="$1" restart_required="$2" restore_failed=0

    # nft 可枚举时以整表快照恢复；否则按新增 tag 精确清理可能创建的 HY2 规则。
    if [ -f "${tx_dir}/nft.available" ]; then
        if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || restore_failed=1
        fi
        if [ -f "${tx_dir}/nft.present" ]; then
            nft -f "${tx_dir}/nft-table.nft" >/dev/null 2>&1 || restore_failed=1
        fi
    elif [ ! -f "${tx_dir}/nft.unavailable" ]; then
        _main_create_tx_remove_new_nft_comments "$tx_dir" || restore_failed=1
    fi

    _main_create_tx_restore_file "$tx_dir" config.json "$CONFIG_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" metadata.json "$METADATA_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" clash.yaml "$CLASH_YAML_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" argo_metadata.json "$ARGO_METADATA_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" relay.json "$RELAY_CONFIG_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" nft-persist.nft "$NFT_PERSIST_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" nftables.conf /etc/nftables.conf || restore_failed=1
    _main_create_tx_restore_credentials "$tx_dir" || restore_failed=1
    _secure_state_permissions

    if [ "$restart_required" -eq 1 ]; then
        _manage_service restart >/dev/null 2>&1 || restore_failed=1
    fi
    [ "$restore_failed" -eq 0 ]
}

_run_main_create_transaction_locked() (
    local tx_dir committed=0 restart_attempted=0 target_rc=0 check_result
    tx_dir=$(mktemp -d /tmp/.singbox-create.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$tx_dir"; then
        _error "无法完整创建主节点事务快照，操作尚未开始。"
        rm -rf -- "$tx_dir"
        return 1
    fi

    export MAIN_CREATE_TX_ACTIVE=1
    if [ -f "${tx_dir}/nft.available" ]; then
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=1
    else
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    fi
    trap 'tx_exit_rc=$?; trap - EXIT INT TERM; if [ "$committed" -ne 1 ]; then if _main_create_tx_restore "$tx_dir" "$restart_attempted"; then _error "主节点创建未提交，已恢复创建前状态。"; rm -rf -- "$tx_dir" || _warn "创建事务已恢复，但快照目录清理失败: $tx_dir"; else _error "主节点创建失败且回滚不完整，请立即检查配置、凭据与 nftables。"; _error "为便于人工恢复，事务快照已保留: $tx_dir"; tx_exit_rc=1; fi; fi; exit "$tx_exit_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    "$@"
    target_rc=$?
    if [ "$target_rc" -ne 0 ]; then
        _error "节点生成步骤失败，正在回滚本次创建事务。"
        return "$target_rc"
    fi

    _ensure_relay_config || return 1
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新节点未通过 config.json + relay.json 组合校验："
        echo "$check_result"
        return 1
    fi

    restart_attempted=1
    if ! _manage_service restart; then
        _error "新节点配置重启失败，正在恢复创建前运行状态。"
        return 1
    fi

    committed=1
    trap - EXIT INT TERM
    rm -rf -- "$tx_dir"
    unset MAIN_CREATE_TX_ACTIVE MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE
    _success "主节点创建事务已通过组合校验并提交。"
    return 0
)

_run_main_create_transaction() {
    _with_state_lock _run_main_create_transaction_locked "$@"
}

# 批量创建节点 (v11.3 深度向导版)
_batch_create_nodes() {
    local input_str="$1"
    if [ -z "$input_str" ]; then
        _info "请输入协议编号 (空格或逗号分隔，如: 1,2,3)"
        _warn "注：批量部署不支持过 CDN 协议 (5/6/7)，过 CDN 请单节点创建以填域名。"
        read -r -p "协议列表: " input_str
    fi
    [ -z "$input_str" ] && return 1

    # 1. 解析协议列表
    local proto_ids
    proto_ids=$(printf '%s' "$input_str" | tr ',' ' ' | xargs)
    local proto_count=0
    local has_complex=false 
    local has_sni_req=false 
    local has_hy2=false     
    local has_ss=false      
    local ss_occurences=0

    for pid in $proto_ids; do
        if [[ ! "$pid" =~ ^(1|2|3|4|8|9)$ ]]; then
            _error "协议 ID $pid 无效或不支持批量（可用: 1 直连 Reality, 2 Reality+XHTTP, 3 HY2, 4 TUIC, 8 落地 ENC, 9 SS；5/6/7 过 CDN 请单节点创建）。"
            return 1
        fi
        ((proto_count++))
        if [[ "$pid" == "9" ]]; then
            has_ss=true
            ((ss_occurences++))
        fi
        [[ "$pid" =~ ^(3|9)$ ]] && has_complex=true
        [[ "$pid" =~ ^(1|2)$ ]] && has_sni_req=true
        [[ "$pid" == "3" ]] && has_hy2=true
    done

    [ $proto_count -eq 0 ] && { _error "未选择任何协议"; return 1; }

    # 2. 引导向导
    _info "--- 批量部署引导向导 ---"

    # [修复] 强制初始化服务器 IP，防止各协议函数因变量未定义生成空配置
    [ -z "$server_ip" ] && server_ip=$(_get_ip)
    local batch_ip="${server_ip}"
    read -r -p "请输入批量节点绑定的IP地址 (回车默认: ${server_ip}): " custom_batch_ip
    batch_ip=${custom_batch_ip:-$server_ip}
    batch_ip=$(_normalize_client_server "$batch_ip")
    export BATCH_IP="$batch_ip"

    # 2.1 SNI 收集 (强制净化处理)
    export BATCH_SNI="$(_pick_random_default_sni)"
    if [ "$has_sni_req" = true ]; then
        read -r -p "请输入统一伪装域名 (SNI) [默认: $BATCH_SNI]: " input_sni
        input_sni=$(echo "$input_sni" | xargs)
        [ -n "$input_sni" ] && BATCH_SNI="$input_sni"
    fi

    # 2.2 Hy2 专项
    local hy2_obfs="none"
    local hy2_hop="false"
    local hy2_hop_range=""
    if [ "$has_hy2" = true ]; then
        read -r -p "是否开启 Hysteria2 QUIC 混淆? (y/N): " hy2_q_choice
        [[ "$hy2_q_choice" =~ ^[Yy]$ ]] && hy2_obfs="salamander"
        read -r -p "是否开启 Hysteria2 端口跳跃? (y/N): " hy2_h_choice
        if [[ "$hy2_h_choice" =~ ^[Yy]$ ]]; then
            hy2_hop="true"
            read -r -p "请输入端口跳跃范围 (如 20000-30000): " hy2_hop_range
            if [[ ! "$hy2_hop_range" =~ ^([1-9][0-9]*)-([1-9][0-9]*)$ ]] || [ "${BASH_REMATCH[1]}" -lt 1 ] || [ "${BASH_REMATCH[2]}" -gt 65535 ] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
                _error "Hysteria2 端口跳跃范围无效，应为 1-65535 内的 起始-结束（如 20000-30000）。"
                return 1
            fi
        fi
    fi

    # 2.4 SS 专项 (支持多选)
    local ss_variant="1"
    if [ "$has_ss" = true ]; then
        echo "选择 Shadowsocks 批量加密方式 (支持多选，如 1,2,5,6):"
        echo " 1) aes-128-gcm"
        echo " 2) aes-256-gcm"
        echo " 3) chacha20-ietf-poly1305"
        echo " 4) xchacha20-ietf-poly1305"
        echo " 5) 2022-blake3-aes-128-gcm"
        echo " 6) 2022-blake3-aes-256-gcm"
        echo " 7) 2022-blake3-chacha20-poly1305"
        echo " 8) 2022-blake3-aes-256-gcm (带 Padding)"
        read -r -p "选择 [1-8] (默认1): " ss_choice
        ss_variant=${ss_choice:-1}
        local normalized_ss variant
        normalized_ss=$(printf '%s' "$ss_variant" | tr ',' ' ' | xargs)
        for variant in $normalized_ss; do
            [[ "$variant" =~ ^[1-8]$ ]] || { _error "Shadowsocks 加密方式无效，请选择 1-8。"; return 1; }
        done
        [ -n "$normalized_ss" ] || { _error "未选择 Shadowsocks 加密方式。"; return 1; }
        ss_variant=$(printf '%s' "$normalized_ss" | tr ' ' ',')
        # 计算 SS 实际需要的端口数
        local ss_needed
        ss_needed=$(printf '%s' "$normalized_ss" | wc -w)
        # 每个 Shadowsocks 协议 ID (9) 额外需要 (ss_needed - 1) 个端口
        proto_count=$((proto_count + (ss_needed - 1) * ss_occurences))
    fi

    # 与实际创建顺序一一对应，避免此前把 HY2/TUIC 误按 TCP 检查。
    local planned_protocols=()
    local planned_pid planned_variant
    for planned_pid in $proto_ids; do
        case "$planned_pid" in
            3|4) planned_protocols+=("udp") ;;
            9)
                for planned_variant in $(echo "$ss_variant" | tr ',' ' '); do
                    planned_protocols+=("tcp+udp")
                done
                ;;
            *) planned_protocols+=("tcp") ;;
        esac
    done

    # 3. 端口规划
    local ports_list=()
    _info "共需规划 $proto_count 个批量监听端口。"
    while true; do
        read -r -p "请输入端口号 (范围如 10001-10010 或空格分隔): " p_input
        local current_p_list=()
        local invalid_port=false
        local duplicate_port=false
        local occupied_port=false
        local seen_ports=" "
        p_input=$(printf '%s' "$p_input" | tr ',' ' ' | xargs)
        [ -z "$p_input" ] && { _error "端口不能为空，请重新输入。"; continue; }
        if [[ "$p_input" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            local start_p=$((10#${BASH_REMATCH[1]}))
            local end_p=$((10#${BASH_REMATCH[2]}))
            if [ "$start_p" -lt 1 ] || [ "$end_p" -gt 65535 ] || [ "$start_p" -gt "$end_p" ]; then
                _error "端口范围无效，应为 1-65535 内的 start-end。"
                continue
            fi
            for ((p=start_p; p<=end_p; p++)); do current_p_list+=("$p"); done
        elif [[ "$p_input" == *"-"* ]]; then
            _error "端口范围格式无效，应使用单一的 start-end。"
            continue
        else
            read -r -a current_p_list <<< "$p_input"
        fi

        local p port_index=0
        for p in "${current_p_list[@]}"; do
            if [[ ! "$p" =~ ^[1-9][0-9]*$ ]] || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
                _error "端口 ${p} 无效，应为 1-65535。"
                invalid_port=true
                break
            fi
            if [[ "$seen_ports" == *" $p "* ]]; then
                _error "端口 ${p} 重复，请重新输入。"
                duplicate_port=true
                break
            fi
            seen_ports="${seen_ports}${p} "
            # 多余端口不会被使用；仅按计划中的协议检查前 proto_count 个。
            if [ "$port_index" -ge "$proto_count" ]; then break; fi
            local planned_proto="${planned_protocols[$port_index]:-tcp}"
            if _check_port_conflict "$p" "$planned_proto" "true"; then
                _error "端口 ${p} 已被占用，请重新输入。"
                occupied_port=true
                break
            fi
            ((port_index++))
        done
        if [ "$invalid_port" = true ] || [ "$duplicate_port" = true ] || [ "$occupied_port" = true ]; then
            continue
        fi

        if [ "${#current_p_list[@]}" -lt "$proto_count" ]; then
            _error "输入端口数量不足（仅 ${#current_p_list[@]} 个），请重新输入。"
        else
            ports_list=("${current_p_list[@]}")
            break
        fi
    done

    # 4. 执行安装循环
    local bulk_idx=0
    local proto_array=()
    read -r -a proto_array <<< "$proto_ids"
    local batch_failed=false
    for i in "${!proto_array[@]}"; do
        local pid=${proto_array[$i]}

        if [ "$pid" == "9" ]; then
            local ss_variants=$(echo "$ss_variant" | tr ',' ' ')
            for v in $ss_variants; do
                local current_port=${ports_list[$bulk_idx]}
                _info "正在安装 Shadowsocks (变体 $v) 到端口 $current_port..."
                export BATCH_MODE="true"
                export BATCH_PORT="$current_port"
                export BATCH_SS_VARIANT="$v"
                if ! _add_shadowsocks_menu; then
                    batch_failed=true
                    break
                fi
                ((bulk_idx++))
            done
            [ "$batch_failed" = false ] || break
        else
            local current_port=${ports_list[$bulk_idx]}
            _info "正在安装协议 [$pid] 到端口 $current_port..."

            export BATCH_MODE="true"
            export BATCH_PORT="$current_port"
            export BATCH_HY2_OBFS="$hy2_obfs"
            export BATCH_HY2_HOP="$hy2_hop_range"

            case $pid in
                1) _add_vless_reality || batch_failed=true ;;
                2) _add_vless_xhttp_reality_enc || batch_failed=true ;;
                3) _add_hysteria2 || batch_failed=true ;;
                4) _add_tuic || batch_failed=true ;;
                8) _add_vless_enc_tcp || batch_failed=true ;;
            esac
            [ "$batch_failed" = false ] || break
            ((bulk_idx++))
        fi
    done

    unset BATCH_MODE BATCH_PORT BATCH_SNI BATCH_HY2_OBFS BATCH_HY2_HOP BATCH_SS_VARIANT BATCH_ANYTLS_MODE BATCH_IP BATCH_GRPC_TLS_DOMAIN BATCH_GRPC_SERVICE_NAME

    if [ "$batch_failed" != false ]; then
        _error "批量创建在第 $((bulk_idx + 1)) 个节点失败，整批操作将回滚。"
        return 1
    fi

    echo ""
    echo -e "${YELLOW}══════════════════ 批量创建完成提示 ══════════════════${NC}"
    _success "所有节点已按直连模式部署完毕。"
    _info "所有批量节点已就绪，您可以运行 sb 查看具体配置。"
    echo -e "${YELLOW}══════════════════════════════════════════════════════${NC}"

    _success "批量创建任务已全部完成。"
    return 0
}

_show_add_node_menu() {
    [ -z "$server_ip" ] && _init_server_ip
    _sync_argo_early_data
    clear
    echo -e "${CYAN}"
    echo '  ╔═══════════════════════════════════════╗'
    echo '  ║          sing-box 添加节点            ║'
    echo '  ╚═══════════════════════════════════════╝'
    echo -e "${NC}"
    echo ""

    echo -e "  ${CYAN}【直连】${NC}"
    echo -e "    ${GREEN}[1]${NC} VLESS + TCP + Reality + Vision"
    echo -e "    ${GREEN}[2]${NC} VLESS + XHTTP + Reality + ENC + Vision"
    echo -e "    ${GREEN}[3]${NC} Hysteria2"
    echo -e "    ${GREEN}[4]${NC} TUICv5"
    echo -e "  ${CYAN}【过 CDN】${NC}"
    echo -e "    ${GREEN}[5]${NC} VLESS + XHTTP + TLS + ENC + Vision (CDN回源)"
    echo -e "    ${GREEN}[6]${NC} VLESS + XHTTP + TLS + ENC + Vision (Argo隧道)"
    echo -e "    ${GREEN}[7]${NC} VLESS + Websocket + TLS + ENC + Vision (Argo隧道)"
    echo -e "  ${CYAN}【落地】${NC}"
    echo -e "    ${GREEN}[8]${NC} VLESS + TCP + ENC + Vision (无 TLS)"
    echo -e "    ${GREEN}[9]${NC} Shadowsocks"
    echo ""
    echo -e "  ${CYAN}【快捷功能】${NC}"
    echo -e "   ${GREEN}[10]${NC} 批量创建节点 (不支持过 CDN 协议 5/6/7)"
    echo ""
    echo -e "  ─────────────────────────────────────────"
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    read -r -p "  请输入选项 [0-10]: " choice
    if [[ "$choice" == *","* ]] || [[ "$choice" == *" "* ]]; then
        _run_main_create_transaction _batch_create_nodes "$choice"
        return $?
    fi

    case $choice in
        1) _run_main_create_transaction _add_vless_reality ;;
        2) _run_main_create_transaction _add_vless_xhttp_reality_enc ;;
        3) _run_main_create_transaction _add_hysteria2 ;;
        4) _run_main_create_transaction _add_tuic ;;
        5) _run_main_create_transaction _add_vless_xhttp_enc_tls ;;
        6) _run_main_create_transaction _add_argo_vless_xhttp_enc ;;
        7) _run_main_create_transaction _add_argo_vless_ws_enc ;;
        8) _run_main_create_transaction _add_vless_enc_tcp ;;
        9) _run_main_create_transaction _add_shadowsocks_menu ;;
        10) _run_main_create_transaction _batch_create_nodes ;;
        0) return ;;
        *) _error "无效输入，请重试。"; return 1 ;;
    esac
}

# --- 脚本入口 ---

main() {
    _check_root
    _detect_init_system
    [ "$SELF_SCRIPT_PATH" != "/usr/local/bin/sb" ] && ln -sf "$SELF_SCRIPT_PATH" /usr/local/bin/sb 2>/dev/null || true

    # 强制预创建目录，防止后续 cp/mv 因路径不存在报错 (保底机制)
    mkdir -p "${SINGBOX_DIR}" 2>/dev/null
    chmod 700 "${SINGBOX_DIR}" 2>/dev/null || true

    # 1. 首次安装或依赖状态失效时才完整检查，避免每次 sb 进入菜单都触发包管理器
    _install_dependencies

    # 2. 根据核心安装状态决定初始化路径
    if [ -f "${SINGBOX_BIN}" ]; then
        # --- sing-box 已安装：执行完整的初始化与自愈检测 ---

        # 3. 检查配置文件
        if [ ! -f "${CONFIG_FILE}" ] || [ ! -f "${CLASH_YAML_FILE}" ]; then
             _info "检测到主配置文件缺失，正在初始化..."
             _initialize_config_files
        fi

        # 3.1 初始化中转配置 (配置隔离)
        _init_relay_config
        _ensure_relay_config || { _error "无法初始化 relay.json。"; return 1; }

        local config_updated=false

        # 3.2 [热修复] 检测并补充 DNS 模块
        if _check_and_fix_dns; then
            config_updated=true
        fi

        # 新旧配置均按能力探测选择核心 NTP，不按 Podman/LXC 名称禁用。
        local ntp_before ntp_after
        ntp_before=$(jq -cS '.ntp // null' "$CONFIG_FILE")
        _time_prepare_ntp_config || { _error "时间补偿配置准备失败"; return 1; }
        ntp_after=$(jq -cS '.ntp // null' "$CONFIG_FILE")
        [ "$ntp_before" = "$ntp_after" ] || config_updated=true

        if [ "$config_updated" = true ]; then
            _manage_service restart
        fi


        # 4. 首次安装或服务文件缺失时才创建，避免每次进入菜单都重写服务文件
        if [ -n "$SERVICE_FILE" ] && [ ! -f "$SERVICE_FILE" ]; then
            _create_service_files
        elif [ "$INIT_SYSTEM" == "direct" ] && [ ! -f "$LOG_FILE" ]; then
            touch "$LOG_FILE"
        fi
        _setup_log_cleanup
        _enable_memwatch >/dev/null 2>&1 || true
        _secure_state_permissions
    else
        # --- sing-box 未安装：仅显示提示，不自动安装 ---
        _warn "sing-box 核心未安装。请通过主菜单【核心管理】进行安装。"
    fi

    _main_menu
}

# 解析命令行参数
while [[ $# -gt 0 ]]; do
    case "$1" in
        memwatch)
            _memwatch
            exit 0
            ;;
        memwatch-enable)
            _enable_memwatch
            exit $?
            ;;
        memwatch-disable)
            _disable_memwatch
            exit 0
            ;;
        cleanup-logs)
            _cleanup_runtime_logs
            exit $?
            ;;
        *)
            shift
            ;;
    esac
done

main
