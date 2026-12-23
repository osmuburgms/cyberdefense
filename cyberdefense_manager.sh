#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
DOCKER_DIR="$PROJECT_DIR/docker"
STATE_DIR="${IPS_RUNTIME_DIR:-$DOCKER_DIR/.runtime}"
BASE_SCENARIO="$PROJECT_DIR/scenarios/datacenter_sdn.xml"
SCENARIO="$STATE_DIR/datacenter_sdn.xml"
HOST_AGENT="$PROJECT_DIR/backend/host_agent.py"
HOST_AGENT_SOCKET="$STATE_DIR/host-agent.sock"
SWITCH="SDN_Net"
OPENFLOW_TARGET="tcp:127.0.0.1:6653"
MITIGATION_COOKIE="0x4359444546450001/0xffffffffffffffff"

usage() {
    cat <<'TEXT'
Uso: ./cyberdefense_manager.sh {init-config|build|config|start|start-core|start-sensor|configure-gateway|stop|stop-sdn|status}
     ./cyberdefense_manager.sh {create-users|setup-audit [clave.json]|clean-switch|restart-backend|restart-ia}
     ./cyberdefense_manager.sh {logs-backend|logs-ryu|logs-ia|logs-firewall|logs-dns|logs-sensor}
TEXT
}

fail() {
    echo "Error: $*" >&2
    exit 1
}

command_exists() {
    command -v "$1" >/dev/null 2>&1 || fail "Falta '$1'. Revisa ./install.sh --docker."
}

create_env_file() {
    local env_file="$1"
    if [[ -e "$env_file" ]]; then
        echo "Ya existe $env_file; no se modificó."
        cat >/dev/null
        return 0
    fi

    if ! (
        umask 077
        set -o noclobber
        cat > "$env_file"
    ); then
        fail "No se pudo crear $env_file. Comprueba los permisos y vuelve a intentarlo."
    fi
    echo "Configuración inicial creada en $env_file."
}

init_config() {
    create_env_file "$DOCKER_DIR/.env" <<'ENV'
# Dashboard local. Para acceso remoto, publicar mediante el proxy de gestión.
IPS_DASHBOARD_LISTEN=127.0.0.1
IPS_DASHBOARD_PORT=5173
IPS_BACKEND_PORT=8001
IPS_RYU_API_PORT=8080

# Interfaces y mitigación del escenario VNX.
IPS_INTERFACES=attacker-e1,attacker-e2,attacker-e3
IPS_MITIGATION_ENABLED=true

# Auditoría local con Solana.
SOLANA_ENABLED=true
COMPOSE_PROFILES=audit
# SOLANA_LEDGER_SHREDS=100000000
ENV

    create_env_file "$PROJECT_DIR/backend/.env" <<'ENV'
# Configuración opcional de correo. Completa solo con datos de un relay SMTP autorizado.
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=
SMTP_FROM_NAME=CyberDefense AI
SMTP_USE_SSL=false
SMTP_STARTTLS=true
SMTP_TIMEOUT=15

# Destinatarios separados por comas. Vacío usa las cuentas activas con correo.
EMAIL_RECIPIENTS=osmuburg@gmail.com
# BAJA, MEDIA, ALTA o CRÍTICA.
EMAIL_MIN_SEVERITY=BAJA
# Segundos sin nuevas detecciones del mismo tipo para abrir otro grupo.
EMAIL_DEDUP_SECONDS=60
EMAIL_SUBJECT_PREFIX=[CyberDefense AI]
ENV

    echo "Revisa docker/.env antes de iniciar. Completa backend/.env solo si configurarás correo."
}

initialize_state() {
    [[ "$STATE_DIR" = /* ]] || fail "IPS_RUNTIME_DIR debe ser una ruta absoluta."
    [[ "$EUID" -ne 0 ]] || fail "Ejecuta el gestor con tu usuario habitual y acceso a Docker."
    command_exists docker
    command_exists openssl
    command_exists flock
    docker compose version >/dev/null
    docker info --format '{{.ServerVersion}}' >/dev/null

    (
        umask 077
        mkdir -p -- "$STATE_DIR/signer"
        exec 9>"$STATE_DIR/credentials.lock"
        flock 9
        for secret in mongo-root-password mongo-app-password engine-key jwt-secret; do
            if [[ ! -s "$STATE_DIR/$secret" ]]; then
                openssl rand -hex 32 > "$STATE_DIR/.$secret.new"
                mv -f -- "$STATE_DIR/.$secret.new" "$STATE_DIR/$secret"
            fi
        done
    )

    export IPS_RUNTIME_DIR="$STATE_DIR"
    export IPS_HOST_AGENT_SOCKET="$HOST_AGENT_SOCKET"
    export IPS_UID="$(id -u)" IPS_GID="$(id -g)"
    export IPS_MONGO_ROOT_PASSWORD="$(<"$STATE_DIR/mongo-root-password")"
    export IPS_MONGO_PASSWORD="$(<"$STATE_DIR/mongo-app-password")"
    export IPS_API_KEY="$(<"$STATE_DIR/engine-key")"
    export IPS_JWT_SECRET="$(<"$STATE_DIR/jwt-secret")"
    export IPS_SOLANA_IMAGE="${IPS_SOLANA_IMAGE:-cyberdefense-solana:3.1.10}"
}

compose() {
    local env_file="$DOCKER_DIR/.env"
    [[ -f "$env_file" ]] || fail "No existe $env_file. Ejecuta ./cyberdefense_manager.sh init-config y revisa la configuración."
    docker compose --project-directory "$DOCKER_DIR" --env-file "$env_file" -f "$DOCKER_DIR/compose.yml" "$@"
}

check_sdn() {
    local tool
    for tool in sudo vnx ovs-vsctl ovs-ofctl ip; do
        command_exists "$tool"
    done
    sudo -v
    sudo vnx -V >/dev/null || fail "VNX no funciona en este Ubuntu. Revisa sus dependencias con ./install.sh --docker."
    sudo ovs-vsctl --timeout=5 show >/dev/null || fail "Open vSwitch no responde en el anfitrión."
}

start_sdn() {
    local configured_controller status stopped
    local compat=/usr/share/lxc/config/ubuntu.common.conf

    status="$(sudo vnx -f "$SCENARIO" --show-status)"
    if sudo ovs-vsctl --timeout=5 br-exists "$SWITCH"; then
        [[ "$status" == *"Scenario datacenter_sdn (running)"* ]] || fail "$SWITCH existe sin un escenario VNX activo."
        configured_controller="$(sudo ovs-vsctl --timeout=5 get-controller "$SWITCH")"
        if [[ -n "$configured_controller" && "$configured_controller" != "$OPENFLOW_TARGET" ]]; then
            fail "$SWITCH ya tiene otro controlador: $configured_controller"
        fi
    fi

    if [[ ! -e "$compat" && -f /usr/share/lxc/config/common.conf ]]; then
        echo "lxc.include = /usr/share/lxc/config/common.conf" | sudo tee "$compat" >/dev/null
    fi
    if command -v virsh >/dev/null && ! ip link show dev virbr0 >/dev/null 2>&1; then
        sudo virsh --connect qemu:///system net-start default
    fi
    ip link show dev virbr0 >/dev/null || fail "Falta la red libvirt virbr0 del escenario VNX."
    sudo ip link set dev virbr0 up

    case "$status" in
        *"Scenario datacenter_sdn not started"*)
            sudo vnx -f "$SCENARIO" --create --no-console
            ;;
        *"Scenario datacenter_sdn (running)"*)
            stopped="$(awk '$2 == "lxc" && $3 == "defined" {print $1}' <<< "$status" | paste -sd, -)"
            if [[ -n "$stopped" ]]; then
                sudo vnx -f "$SCENARIO" --start --no-console -M "$stopped"
            fi
            ;;
        *)
            fail "No se pudo determinar el estado de datacenter_sdn desde VNX."
            ;;
    esac

    configured_controller="$(sudo ovs-vsctl --timeout=5 get-controller "$SWITCH")"
    if [[ -z "$configured_controller" ]]; then
        sudo ovs-vsctl --timeout=5 set-controller "$SWITCH" "$OPENFLOW_TARGET"
    elif [[ "$configured_controller" != "$OPENFLOW_TARGET" ]]; then
        fail "$SWITCH ya tiene otro controlador: $configured_controller"
    fi
    sudo ovs-vsctl --timeout=5 \
        -- set bridge "$SWITCH" protocols=OpenFlow13 \
        -- set-fail-mode "$SWITCH" secure

    local attempt controller
    controller="$(sudo ovs-vsctl --timeout=5 get bridge "$SWITCH" controller | tr -d '[]')"
    for ((attempt = 1; attempt <= 20; attempt++)); do
        if [[ "$(sudo ovs-vsctl --timeout=5 get controller "$controller" is_connected)" == true ]]; then
            return
        fi
        sleep 1
    done
    fail "$SWITCH no estableció OpenFlow con Ryu. Revisa ./cyberdefense_manager.sh logs-ryu."
}

configure_gateway() {
    local address dns_listen dns_port
    ensure_gateway_started
    dns_listen="$(sed -n 's/^IPS_DNS_LISTEN=//p' "$DOCKER_DIR/.env" | tail -n 1)"
    dns_port="$(sed -n 's/^IPS_DNS_PORT=//p' "$DOCKER_DIR/.env" | tail -n 1)"
    sudo lxc-attach -n gateway -- env \
        IPS_DNS_LISTEN="${dns_listen:-192.168.122.1}" IPS_DNS_PORT="${dns_port:-5300}" \
        bash -c "$(<"$PROJECT_DIR/scripts/configure_gateway.sh")" ||
        fail "No se pudo configurar el nodo gateway."
    address="$(sudo lxc-attach -n gateway -- ip -o -4 addr show |
        awk '$4 ~ /^192[.]168[.]122[.]/ {sub("/.*", "", $4); print $4; exit}')"
    [[ -n "$address" ]] || fail "El nodo gateway no tiene dirección en virbr0."
    # Camino de vuelta de las respuestas DNS hacia los equipos del laboratorio.
    sudo ip route replace 10.66.0.0/16 via "$address" dev virbr0
}

ensure_gateway_started() {
    local status vm_state
    status="$(sudo vnx -f "$SCENARIO" --show-status)" ||
        fail "No se pudo consultar el estado de gateway en VNX."
    vm_state="$(awk '$1 == "gateway" && $2 == "lxc" {print $3; exit}' <<< "$status")"

    case "$vm_state" in
        running)
            return
            ;;
        defined)
            sudo vnx -f "$SCENARIO" --start --no-console -M gateway ||
                fail "No se pudo iniciar el nodo gateway."
            ;;
        undefined)
            sudo vnx -f "$SCENARIO" --define -M gateway ||
                fail "No se pudo definir el nodo gateway."
            sudo vnx -f "$SCENARIO" --start --no-console -M gateway ||
                fail "No se pudo iniciar el nodo gateway."
            ;;
        *)
            fail "VNX no reporta un estado válido para gateway (estado: ${vm_state:-ausente})."
            ;;
    esac

    status="$(sudo vnx -f "$SCENARIO" --show-status)" ||
        fail "No se pudo verificar el estado del nodo gateway."
    vm_state="$(awk '$1 == "gateway" && $2 == "lxc" {print $3; exit}' <<< "$status")"
    [[ "$vm_state" == running ]] ||
        fail "El nodo gateway no quedó iniciado (estado: ${vm_state:-ausente})."
}

start_host_agent() {
    local ryu_api_port="${IPS_RYU_API_PORT:-}"
    command_exists python3
    mkdir -p -- "$PROJECT_DIR/logs"
    if [[ -z "$ryu_api_port" && -f "$DOCKER_DIR/.env" ]]; then
        ryu_api_port="$(sed -n 's/^IPS_RYU_API_PORT=//p' "$DOCKER_DIR/.env" | tail -n 1)"
    fi
    ryu_api_port="${ryu_api_port:-8080}"
    [[ "$ryu_api_port" =~ ^[0-9]{1,5}$ ]] || fail "IPS_RYU_API_PORT debe ser un puerto TCP válido."
    (( ryu_api_port >= 1 && ryu_api_port <= 65535 )) || fail "IPS_RYU_API_PORT debe estar entre 1 y 65535."
    if python3 "$HOST_AGENT" --socket "$HOST_AGENT_SOCKET" --check; then
        python3 "$HOST_AGENT" \
            --socket "$HOST_AGENT_SOCKET" \
            --api-key-file "$STATE_DIR/engine-key" \
            --stop || fail "No se pudo reiniciar el agente del anfitrión."
    fi

    sudo -v
    sudo -n nohup python3 "$HOST_AGENT" \
        --socket "$HOST_AGENT_SOCKET" \
        --runtime-dir "$STATE_DIR" \
        --base-scenario "$BASE_SCENARIO" \
        --api-key-file "$STATE_DIR/engine-key" \
        --ryu-api-port "$ryu_api_port" \
        --socket-uid "$IPS_UID" \
        --socket-gid "$IPS_GID" \
        >> "$PROJECT_DIR/logs/host-agent.log" 2>&1 < /dev/null &

    local attempt
    for ((attempt = 1; attempt <= 30; attempt++)); do
        if python3 "$HOST_AGENT" --socket "$HOST_AGENT_SOCKET" --check; then
            return
        fi
        sleep 0.2
    done
    fail "No se pudo iniciar el agente de aprovisionamiento. Revisa logs/host-agent.log."
}

stop_host_agent() {
    python3 "$HOST_AGENT" \
        --socket "$HOST_AGENT_SOCKET" \
        --api-key-file "$STATE_DIR/engine-key" \
        --stop
}

check_audit_balance() {
    local LC_ALL=C address balance warning
    if ! address="$(<"$STATE_DIR/signer-address")" || [[ ! "$address" =~ ^[1-9A-HJ-NP-Za-km-z]{32,44}$ ]]; then
        warning="La dirección pública del firmante de Solana no es válida."
    elif ! balance="$(compose exec -T -e NO_DNA=1 solana timeout 5 solana balance \
        --url http://127.0.0.1:8899 --commitment confirmed --lamports "$address")" ||
        [[ ! "$balance" =~ ^[0-9]+[[:space:]]lamports?$ ]]; then
        warning="No se pudo verificar el saldo del firmante en el validador local de Solana."
    elif [[ "$balance" == "0 lamports" ]]; then
        warning="El firmante de Solana tiene saldo cero. Las alertas no podrán registrarse en el ledger local."
    else
        return 0
    fi
    echo "Aviso: $warning Consulta «Auditoría local con Solana» en README.md." >&2
}

start_core() {
    local services
    services="$(compose config --services)"
    if grep -Fxq solana <<< "$services" &&
        [[ ! -s "$STATE_DIR/signer/id.json" || ! -s "$STATE_DIR/signer-address" ]]; then
        setup_audit
    fi
    compose up -d --build --wait --wait-timeout 150
    # The host agent replaces its Unix socket on restart; refresh the file bind mount.
    compose up -d --force-recreate --no-deps --wait --wait-timeout 60 backend
    if grep -Fxq solana <<< "$services"; then
        check_audit_balance
    fi
}

start_sensor() {
    compose --profile sensor up -d --build --wait --wait-timeout 90 detector
}

setup_audit() {
    local source="${1:-}"
    local key="$STATE_DIR/signer/id.json"
    local staging="$STATE_DIR/signer/.id.new"
    local -a keygen=(
        docker run --rm --network none --user "$IPS_UID:$IPS_GID" --env NO_DNA=1
        --mount "type=bind,source=$STATE_DIR/signer,target=/key"
        --entrypoint solana-keygen "$IPS_SOLANA_IMAGE"
    )

    if [[ -n "$source" ]]; then
        [[ -f "$source" ]] || fail "No existe la clave indicada."
    fi

    compose --profile audit build solana
    (
        umask 077
        flock 9
        if [[ -n "$source" && -e "$key" ]]; then
            fail "Ya existe una clave de auditoría. Consérvala junto con su ledger."
        fi
        if [[ ! -s "$key" ]]; then
            if [[ -n "$source" ]]; then
                install -m 600 -- "$source" "$staging"
            else
                "${keygen[@]}" new --silent --no-bip39-passphrase --force --outfile /key/.id.new
            fi
            "${keygen[@]}" pubkey /key/.id.new > "$STATE_DIR/.signer-address.new"
            mv -f -- "$staging" "$key"
        else
            "${keygen[@]}" pubkey /key/id.json > "$STATE_DIR/.signer-address.new"
        fi
        chmod 644 "$STATE_DIR/.signer-address.new"
        mv -f -- "$STATE_DIR/.signer-address.new" "$STATE_DIR/signer-address"
    ) 9>"$STATE_DIR/audit.lock"
    echo "Firmante de auditoría local preparado."
}

clean_switch() {
    local sensor_active
    command_exists sudo
    command_exists ovs-ofctl
    sudo -v
    sensor_active="$(compose --profile sensor ps -q --status running detector)"
    if [[ -n "$sensor_active" ]]; then
        compose --profile sensor stop detector
        trap 'compose --profile sensor start detector' EXIT
    fi
    sudo ovs-ofctl -O OpenFlow13 del-flows "$SWITCH" "cookie=$MITIGATION_COOKIE"
    compose exec -T backend python - <<'PY'
import os
from urllib.request import Request, urlopen

request = Request(
    "http://127.0.0.1:8001/api/switch-status/clear",
    headers={"X-API-Key": os.environ["IPS_API_KEY"]},
    method="POST",
)
with urlopen(request, timeout=5):
    print("Reglas del IPS retiradas del switch.")
PY
}

case "${1:-}" in
    init-config)
        [[ $# -eq 1 ]] || fail "Uso: ./cyberdefense_manager.sh init-config"
        init_config
        exit
        ;;
    build|config|start|start-core|start-sensor|configure-gateway|stop|stop-sdn|status|create-users|setup-audit|clean-switch|restart-ia|restart-backend|logs-ia|logs-backend|logs-ryu|logs-firewall|logs-dns|logs-sensor)
        initialize_state
        ;;
    -h|--help)
        usage
        exit
        ;;
    *)
        usage >&2
        exit 1
        ;;
esac

case "$1" in
    build)
        compose --profile sensor build
        ;;
    config)
        compose --profile '*' config --quiet
        ;;
    start)
        check_sdn
        start_host_agent
        start_core
        start_sdn
        configure_gateway
        start_sensor
        ;;
    start-core)
        start_host_agent
        start_core
        ;;
    start-sensor)
        start_sensor
        ;;
    configure-gateway)
        sudo -v
        configure_gateway
        ;;
    stop)
        compose --profile '*' down
        stop_host_agent
        ;;
    stop-sdn)
        check_sdn
        start_host_agent
        compose --profile sensor stop detector
        sudo vnx -f "$SCENARIO" --shutdown
        ;;
    status)
        compose --profile '*' ps -a
        ;;
    create-users)
        compose exec backend python crear_usuarios_iniciales.py
        ;;
    setup-audit)
        [[ $# -le 2 ]] || fail "Uso: ./cyberdefense_manager.sh setup-audit [clave.json]"
        setup_audit "${2:-}"
        ;;
    clean-switch)
        clean_switch
        ;;
    restart-ia)
        compose --profile sensor up -d --force-recreate --no-deps --wait --wait-timeout 90 detector
        ;;
    restart-backend)
        compose up -d --force-recreate --no-deps --wait --wait-timeout 60 backend
        ;;
    logs-ia)
        compose --profile sensor logs -f detector
        ;;
    logs-backend)
        compose logs -f backend
        ;;
    logs-ryu)
        compose logs -f ryu
        ;;
    logs-firewall)
        compose logs -f firewall
        ;;
    logs-dns)
        compose logs -f dns
        ;;
    logs-sensor)
        compose logs -f sensor
        ;;
esac
