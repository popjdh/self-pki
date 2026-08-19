#!/bin/bash

set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"

# 根 CA 有效期, 默认 20 年
ROOT_DAYS="${ROOT_DAYS:-7300}"
# 根 CA 密钥强度, 默认 4096
ROOT_KEY_BITS="${ROOT_KEY_BITS:-4096}"

# 中间 CA 有效期, 默认 20 年
INTERMEDIATE_DAYS="${INTERMEDIATE_DAYS:-7300}"
INTERMEDIATE_KEY_BITS="${INTERMEDIATE_KEY_BITS:-2048}"

# 服务器/客户端证书有效期, Apple 要求不得超过 825 天
SERVER_DAYS="${SERVER_DAYS:-825}"
SERVER_KEY_BITS="${SERVER_KEY_BITS:-2048}"

CERT_SUBJ_PREFIX='/C=CN/ST=Hubei/L=Wuhan/O=Unknown/OU=Unknown/CN='

# 辅助函数: 生成安全的 128 位随机序列号
# 抛弃容易冲突和被预测的自增 .srl 文件, 改用 RFC 5280 推荐的随机序列号.
function rand_serial() {
	openssl rand -hex 16 | sed 's/^/0x/'
}

# 辅助函数: 解析并追加 SAN
function append_san() {
	local san_str="$1"
	local default_cn="$2"
	local ext_file="$3"

	# 记录各类型的自增序号
	declare -A san_idx
	san_idx[DNS]=1
	san_idx[IP]=1
	san_idx[URI]=1
	san_idx[email]=1

	# 如果用户没有提供 SAN 字符串, 强制把 CN 作为 DNS SAN 写入. 现代浏览器只认 SAN.
	if [[ -z "$san_str" ]]; then
		echo "DNS.1 = $default_cn" >>"$ext_file"
		return
	fi

	# 解析 DNS:example.com,IP:1.1.1.1 格式
	IFS=',' read -ra SAN_ARR <<<"$san_str"
	for san in "${SAN_ARR[@]}"; do
		typ="${san%%:*}"
		val="${san#*:}"

		if [[ "$typ" == "$val" || -z "$typ" || -z "$val" ]]; then
			echo "SAN 格式错误: $san, 期望的格式为 DNS:name 或 IP:addr" >&2
			exit 1
		fi

		case "$typ" in
			DNS|IP|URI|email)
				idx="${san_idx[$typ]}"
				echo "$typ.$idx = $val" >>"$ext_file"
				san_idx[$typ]=$((idx + 1))
				;;
			*)
				echo "不支持的 SAN 类型: $typ" >&2
				exit 1
				;;
		esac
	done
}

# 生成根证书 (Root CA)
function create_root_ca() {
	local cn="$1"
	mkdir -p "$BASE_DIR/$cn" && cd "$BASE_DIR/$cn"

	# 1. 生成私钥 (4096 bits)
	openssl genrsa -out root.key "$ROOT_KEY_BITS"

	# 2. 生成证书签名请求 (CSR)
	openssl req -new -sha256 -subj "${CERT_SUBJ_PREFIX}$cn" -key root.key -out root.csr

	# 3. 编写根证书特有的 v3 扩展配置
	sed '/^[[:space:]]*#/d' >root.ext <<EOF
[v3_root_ca]
# SKI (hash): 为当前公钥生成唯一指纹, 方便子证书快速找到签发者.
subjectKeyIdentifier = hash
# AKI (keyid:always,issuer): 因为是自签根, 签发者就是自己.
authorityKeyIdentifier = keyid:always,issuer
# critical: 关键指令, 客户端必须严格遵守以下规则.
# CA:true: 声明这是一个 CA 证书.
# pathlen:1: 最大签发深度为 1, 即只能签发"中间 CA", 不能让中间 CA 无限嵌套签发下级 CA.
basicConstraints = critical, CA:true, pathlen:1
# 密钥用途限制: 仅允许签发下级证书 (keyCertSign) 和 吊销列表 (cRLSign). 不允许用于其他加密.
keyUsage = critical, keyCertSign, cRLSign
EOF

	# 4. 签发根证书
	openssl x509 -req -sha256 -days "$ROOT_DAYS" \
		-signkey root.key \
		-set_serial "$(rand_serial)" \
		-extfile root.ext -extensions v3_root_ca \
		-in root.csr -out root.crt

	echo "[+] Root CA 生成完毕: $cn/root.crt"
}

# 生成中间证书 (Intermediate CA)
function create_intermediate_ca() {
	local cn="$1"
	local root_cn="$2"
	mkdir -p "$BASE_DIR/$root_cn/$cn" && cd "$BASE_DIR/$root_cn/$cn"

	openssl genrsa -out intermediate.key "$INTERMEDIATE_KEY_BITS"
	openssl req -new -sha256 -subj "${CERT_SUBJ_PREFIX}$cn" -key intermediate.key -out intermediate.csr

	sed '/^[[:space:]]*#/d' >intermediate.ext <<EOF
[v3_intermediate_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
# CA:true 允许签发证书, pathlen:0 表示它是最后一级 CA, 只能签发叶子证书 (Server/Client), 不能再签发孙子 CA.
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
# EKU: 限制该中间 CA 只能签发 TLS 服务端和客户端证书. 限制爆炸半径, 增加安全性.
extendedKeyUsage = serverAuth, clientAuth
EOF

	openssl x509 -req -sha256 -days "$INTERMEDIATE_DAYS" \
		-CA ../root.crt -CAkey ../root.key \
		-set_serial "$(rand_serial)" \
		-extfile intermediate.ext -extensions v3_intermediate_ca \
		-in intermediate.csr -out intermediate.crt

	echo "[+] Intermediate CA 生成完毕: $root_cn/$cn/intermediate.crt"
}

# 生成服务端证书 (Server Certificate)
function create_server() {
	local cn="$1"
	local int_cn="$2"
	local root_cn="$3"
	local san_str="$4"
	
	mkdir -p "$BASE_DIR/$root_cn/$int_cn/$cn" && cd "$BASE_DIR/$root_cn/$int_cn/$cn"

	if (( SERVER_DAYS > 825 )); then
		echo "[!] 警告: SERVER_DAYS=$SERVER_DAYS 过长. 苹果设备拒绝接受有效期超过 825 天的 TLS 证书." >&2
		exit 1
	fi

	openssl genrsa -out server.key "$SERVER_KEY_BITS"
	openssl req -new -sha256 -subj "${CERT_SUBJ_PREFIX}$cn" -key server.key -out server.csr

	sed '/^[[:space:]]*#/d' >server.ext <<EOF
[v3_server]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
# CA:false 明确表示这是叶子证书, 绝对不能用来伪造签发下级证书.
basicConstraints = critical, CA:false
# digitalSignature: 允许用于 TLS 握手中的签名认证.
# keyEncipherment: 允许用于传统 RSA 握手中的密钥加密 (ECDSA 可省略此项).
keyUsage = critical, digitalSignature, keyEncipherment
# serverAuth: TLS Web 服务端身份验证. 浏览器和 VPN 客户端强制要求服务端提供此标记.
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
EOF

	# 将 SAN 写入配置文件
	append_san "$san_str" "$cn" server.ext

	openssl x509 -req -sha256 -days "$SERVER_DAYS" \
		-CA ../intermediate.crt -CAkey ../intermediate.key \
		-set_serial "$(rand_serial)" \
		-extfile server.ext -extensions v3_server \
		-in server.csr -out server.crt

	# 生成 fullchain
	cat server.crt ../intermediate.crt >server.fullchain.crt

	echo "[+] Server Certificate 生成完毕: $root_cn/$int_cn/$cn/server.crt"
}

# 生成客户端证书 (Client Certificate) - 留作 VPN/mTLS 扩展使用
function create_client() {
	local cn="$1"
	local int_cn="$2"
	local root_cn="$3"
	local user_email="$4" # 可选, 作为 SAN 邮箱
	mkdir -p "$BASE_DIR/$root_cn/$int_cn/clients/$cn" && cd "$BASE_DIR/$root_cn/$int_cn/clients/$cn"
	openssl genrsa -out client.key "$SERVER_KEY_BITS"
	openssl req -new -sha256 -subj "${CERT_SUBJ_PREFIX}$cn" -key client.key -out client.csr
	cat >client.ext <<EOF
[v3_client]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:false
# 客户端只做身份验证签名, 不需要 keyEncipherment.
keyUsage = critical, digitalSignature
# 注意: EKU 是 clientAuth (TLS Web 客户端认证), 而不是 serverAuth. 这是 VPN/mTLS 双向认证的核心.
extendedKeyUsage = clientAuth
EOF
	if [[ -n "$user_email" ]]; then
		echo "subjectAltName = email:$user_email" >> client.ext
	fi
	openssl x509 -req -sha256 -days "$SERVER_DAYS" \
		-CA ../../intermediate.crt -CAkey ../../intermediate.key \
		-set_serial "$(rand_serial)" \
		-extfile client.ext -extensions v3_client \
		-in client.csr -out client.crt
	echo "[+] Client Certificate 生成完毕: $root_cn/$int_cn/clients/$cn/client.crt"
}

# 命令行入口解析
if [[ $# -lt 1 ]]; then
	echo "用法: $0 ROOT_CA_CN [INTERMEDIATE_CA_CN] [SERVER_CN] [SAN_STR]"
	echo "示例: $0 'MyRootCA' 'MyIntCA' 'example.com' 'DNS:example.com,IP:192.168.1.1'"
	exit 1
fi

root_ca_cn="$1"
intermediate_ca_cn="${2:-}"
server_cn="${3:-}"
san_str="${4:-}"

# 1. 如果 Root 不存在, 则生成
if [ ! -f "$BASE_DIR/$root_ca_cn/root.crt" ]; then
	create_root_ca "$root_ca_cn"
fi

[ -z "$intermediate_ca_cn" ] && exit 0

# 2. 如果 Intermediate 不存在, 则生成
if [ ! -f "$BASE_DIR/$root_ca_cn/$intermediate_ca_cn/intermediate.crt" ]; then
	create_intermediate_ca "$intermediate_ca_cn" "$root_ca_cn"
fi

[ -z "$server_cn" ] && exit 0

# 3. 如果 Server 不存在, 则生成
if [ ! -f "$BASE_DIR/$root_ca_cn/$intermediate_ca_cn/$server_cn/server.crt" ]; then
	create_server "$server_cn" "$intermediate_ca_cn" "$root_ca_cn" "$san_str"
fi
