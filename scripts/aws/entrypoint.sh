#!/bin/bash -eufx

# This is the entrypoint for the Enclave. It is executed in all enclaves - EC2 and EKS

LOG_FILE="/home/start.txt"

set -x
exec &> >(tee -a "$LOG_FILE")

set -o pipefail
ulimit -n 65536

# -- setup loopback device
echo "Setting up loopback device..."
ifconfig lo 127.0.0.1
/usr/sbin/syslog-ng --verbose

# -- start vsock proxy
echo "Starting vsock proxy..."
/app/vsockpx --config /app/proxies.nitro.yaml --daemon --workers $(( ( $(nproc) + 3 ) / 4 )) --log-level 3

TIME_SYNC_URL="http://127.0.0.1:27015/getCurrentTime"
TIME_SYNC_PROXY="socks5h://127.0.0.1:3305"

install_time_sync_cron() {
  mkdir -p /etc/cron.d
  cat > /etc/cron.d/uid-time-sync <<EOF
0 0 * * * root current_time=\$(curl -sSf -x "${TIME_SYNC_PROXY}" "${TIME_SYNC_URL}") && date -u -s "\${current_time}" && echo "Time sync: updated enclave time to \${current_time}" >>/home/start.txt 2>&1
EOF
  chmod 0644 /etc/cron.d/uid-time-sync
  cron
}

install_time_sync_cron

# Keep the secret out of the startup log.
set +x
config=$(curl -sf -x socks5h://127.0.0.1:3305 http://127.0.0.1:27015/getConfig)

has_key() {
  jq -e --arg key "$1" 'has($key)' <<< "$config" > /dev/null
}

REQUIRED_KEYS=(environment operator_key uid_instance_id_prefix)
for key in "${REQUIRED_KEYS[@]}"; do
  if ! has_key "$key"; then
    echo "Error: Key '$key' is missing. Please add it to flask config server"
    exit 1
  fi
done

config_value() {
  jq -r --arg key "$1" '.[$key] // empty' <<< "$config"
}

DEPLOYMENT_ENVIRONMENT=$(config_value environment)
operator_key=$(config_value operator_key)
uid_instance_id_prefix=$(config_value uid_instance_id_prefix)
if [[ -z "$uid_instance_id_prefix" ]]; then
  echo "Error: uid_instance_id_prefix must not be empty"
  exit 1
fi
export DEPLOYMENT_ENVIRONMENT operator_key uid_instance_id_prefix

export_optional_url() {
  local value
  if has_key "$1"; then
    value=$(config_value "$1")
    export "$2=$value"
  fi
}

export_optional_url core_base_url CORE_BASE_URL
export_optional_url optout_base_url OPTOUT_BASE_URL

DEBUG_MODE=$(config_value debug_mode)
LOGBACK_CONF="./conf/logback.xml"

if [[ "$DEBUG_MODE" == "true" ]]; then
  LOGBACK_CONF="./conf/logback-debug.xml"
fi

# -- set pwd to /app so we can find default configs
cd /app

# -- start operator
echo "Starting Java application..."

exec java \
  -XX:MaxRAMPercentage=95 -XX:-UseCompressedOops -XX:+PrintFlagsFinal \
  -Djava.security.egd=file:/dev/./urandom \
  -Djava.library.path=/app/lib \
  -Dvertx.logger-delegate-factory-class-name=io.vertx.core.logging.SLF4JLogDelegateFactory \
  -Dlogback.configurationFile="${LOGBACK_CONF}" \
  -Dhttp_proxy=socks5://127.0.0.1:3305 \
  -jar /app/"${JAR_NAME}"-"${JAR_VERSION}".jar

