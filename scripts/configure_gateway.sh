#!/usr/bin/env bash
# Convierte el nodo gateway en la salida a Internet de las VLAN del laboratorio.
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "Ejecuta este script como root dentro del contenedor gateway." >&2
  exit 1
fi

LIBVIRT_GATEWAY=192.168.122.1
DNS_SERVER="${IPS_DNS_LISTEN:-192.168.122.1}"
DNS_PORT="${IPS_DNS_PORT:-5300}"

interface_for() {
  ip -o -4 addr show | awk -v prefix="$1" 'index($4, prefix) == 1 {print $2; exit}'
}

EXTERNAL_IF=""
for attempt in $(seq 1 30); do
  EXTERNAL_IF="$(interface_for 192.168.122.)"
  [[ -n "$EXTERNAL_IF" ]] && break
  sleep 2
done
if [[ -z "$EXTERNAL_IF" ]]; then
  echo "No se recibió una dirección DHCP de virbr0 en gateway." >&2
  exit 1
fi

SDN_IFS=()
for prefix in 192.168.1. 192.168.20. 192.168.30.; do
  interface="$(interface_for "${prefix}1/")"
  if [[ -z "$interface" ]]; then
    echo "Falta la interfaz con la dirección ${prefix}1." >&2
    exit 1
  fi
  SDN_IFS+=("$interface")
done

ip link set dev "$EXTERNAL_IF" up
ip route replace default via "$LIBVIRT_GATEWAY" dev "$EXTERNAL_IF" metric 100
if [[ -L /etc/resolv.conf ]]; then
  unlink /etc/resolv.conf
fi
printf 'nameserver %s\nnameserver 1.1.1.1\n' "$LIBVIRT_GATEWAY" > /etc/resolv.conf

if ! command -v iptables >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y iptables
fi

# Cadenas propias: repetir el script las rehace sin duplicar reglas.
prepare_chain() {
  local table="$1" parent="$2" chain="$3"
  iptables -t "$table" -N "$chain" 2>/dev/null || iptables -t "$table" -F "$chain"
  iptables -t "$table" -C "$parent" -j "$chain" 2>/dev/null || iptables -t "$table" -I "$parent" -j "$chain"
}

# Las VLAN salen a Internet, pero siguen aisladas entre sí.
iptables -P FORWARD DROP
prepare_chain filter FORWARD CYBERDEFENSE_FWD
iptables -A CYBERDEFENSE_FWD -i "$EXTERNAL_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
prepare_chain nat POSTROUTING CYBERDEFENSE_NAT
prepare_chain nat PREROUTING CYBERDEFENSE_DNS
# El DNS del firewall debe ver qué equipo pregunta. Se usa 10.66.x.y porque
# 192.168.1.0/24 suele coincidir con la red física del anfitrión.
for vlan in 1 20 30; do
  iptables -t nat -A CYBERDEFENSE_NAT -s "192.168.$vlan.0/24" -d "$DNS_SERVER" -j NETMAP --to "10.66.$vlan.0/24"
done
iptables -t nat -A CYBERDEFENSE_NAT -o "$EXTERNAL_IF" -j MASQUERADE
for interface in "${SDN_IFS[@]}"; do
  for protocol in udp tcp; do
    # Toda consulta va al DNS del firewall, aunque el equipo configure otro.
    iptables -t nat -A CYBERDEFENSE_DNS -i "$interface" -p "$protocol" --dport 53 \
      -j DNAT --to-destination "$DNS_SERVER:$DNS_PORT"
    # DNS cifrado (DoT y DoQ).
    iptables -A CYBERDEFENSE_FWD -i "$interface" -p "$protocol" --dport 853 -j REJECT
  done
  iptables -A CYBERDEFENSE_FWD -i "$interface" -o "$EXTERNAL_IF" -j ACCEPT
done
sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "Gateway listo: ${SDN_IFS[*]} salen a Internet por $EXTERNAL_IF."
