# Pruebas de alertas y mitigación desde el dashboard

Estas pruebas se ejecutan en el servidor, desde la raíz del proyecto (`~/cyberdefense`), con Docker Compose y el escenario SDN levantados. El dashboard puede seguir abierto en `http://localhost:5173/` mediante el túnel SSH.

> **Importante:** ambas pruebas crean alertas sintéticas por la API; no generan tráfico de ataque ni validan la clasificación del modelo. La segunda prueba sí solicita a Ryu reglas DROP reales para las IP del nodo atacante y comprueba la confirmación de OVS. No ejecutes estas pruebas en una red compartida o fuera del laboratorio.

## Preparación

Comprueba que los servicios estén arriba y que OVS tenga el controlador conectado:

```bash
cd ~/cyberdefense
./ips_manager.sh status
sudo ovs-vsctl --columns=target,is_connected list Controller
```

La API solo debe crear alertas de prueba si SMTP no está configurado; si SMTP está activo, el backend podría enviar notificaciones. Compruébalo antes de cada prueba:

```bash
docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado. No ejecutes la prueba con destinatarios reales.")
print("SMTP desactivado; se puede continuar.")
PY
```

## Prueba 1: alertas sintéticas sin mitigación

Esta prueba crea una alerta por cada categoría en **Eventos y análisis**. Usa direcciones reservadas para documentación y `DETECTED`, por lo que no instala reglas de bloqueo en el switch.

```bash
docker exec -i cyberdefense-backend-1 python -B - <<'PY'
import json
import os
from urllib.request import Request, urlopen

from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")

solana_enabled = os.environ.get("SOLANA_ENABLED", "false").lower() in {"true", "1"}
if solana_enabled and os.environ.get("SOLANA_URL") != "http://solana:8899":
    raise SystemExit("La prueba requiere el validador Solana privado de Compose.")

categories = ("DoS", "BruteForce", "PortScan", "ARP_Spoofing", "UDP_Spoofing")

for category in categories:
    alert = {
        "attack_type": f"PRUEBA LOCAL - {category}",
        "confidence": 1,
        "attacker_ip": "192.0.2.10",
        "victim_ip": "192.0.2.20",
        "victim_port": 0,
        "action_taken": "DETECTED",
    }
    request = Request(
        "http://127.0.0.1:8001/api/alerts",
        data=json.dumps(alert).encode(),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": os.environ["IPS_API_KEY"],
        },
    )
    with urlopen(request, timeout=10) as response:
        result = json.load(response)
        print(f"{alert['attack_type']}: {result['status']}")
PY
```

En el dashboard busca `PRUEBA LOCAL`. Las cinco alertas deben mostrar `DETECTED`. Esta prueba valida la recepción, persistencia y visualización de eventos, no la detección del modelo.

## Prueba 2: alertas sintéticas y reglas DROP confirmadas por OVS

El controlador aplica reglas por **IP de origen**, no por categoría de ataque. El nodo `attacker` tiene una dirección en cada VLAN; el siguiente comando bloquea sus tres direcciones y después crea una alerta por cada categoría con la acción `DROP`.

Ejecuta el comando desde la raíz del repositorio en el servidor. Lee la clave desde el archivo local y no la imprime:

```bash
python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post_json(url, payload):
    request = Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ips = ("192.168.1.50", "192.168.20.50", "192.168.30.50")

# No registrar eventos DROP si Ryu no confirmó primero las reglas en OVS.
for ip in attacker_ips:
    result = post_json("http://127.0.0.1:8080/ips/block", {"ip": ip})
    if (
        result.get("status") != "applied"
        or result.get("ip") != ip
        or not result.get("switches")
    ):
        raise SystemExit(f"Ryu no confirmó el bloqueo de {ip}: {result}")
    print(f"DROP confirmado para {ip}: {result['switches']}")

categories = ("DoS", "BruteForce", "PortScan", "ARP_Spoofing", "UDP_Spoofing")

for category in categories:
    alert = {
        "attack_type": f"PRUEBA LOCAL - {category}",
        "confidence": 100,
        "attacker_ip": "192.168.1.50",
        "victim_ip": "192.168.1.10",
        "victim_port": 80,
        "action_taken": "DROP (mitigación OVS confirmada)",
    }
    result = post_json("http://127.0.0.1:8001/api/alerts", alert)
    print(f"{alert['attack_type']}: {result['status']} — DROP confirmado")
PY
```

En el dashboard, busca `PRUEBA LOCAL`. Cada categoría debe aparecer con acción `DROP`. Para revisar las reglas instaladas:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows SDN_Net
```

Busca las reglas de prioridad `100` con origen `192.168.1.50`, `192.168.20.50` y `192.168.30.50` y sin acciones de salida. Si Ryu falla después de aplicar alguna regla, o si quieres recuperar la conectividad al terminar, limpia el switch desde la raíz del proyecto:

```bash
./ips_manager.sh clean-switch
```

Para liberar una sola IP, ve en el dashboard a **Servicios y blockchain → Mantenimiento del switch**, localiza la IP en **Bloqueos activos por host** y pulsa **Desbloquear**. Esa acción retira solo su regla DROP y conserva las demás. `clean-switch` sigue disponible para retirar todas las reglas del IPS y restablecer el estado global.

## Alcance de las categorías

`UDP_Spoofing` se incluye como etiqueta de prueba para revisar su presentación en el dashboard. Al igual que las otras etiquetas enviadas directamente a la API, no demuestra que el modelo actual detecte ese ataque. Para validar detección automática se requiere una prueba separada con tráfico o capturas de laboratorio autorizadas y verificar los registros del detector.
