# Pruebas de alertas y mitigación desde el dashboard

Estas pruebas se ejecutan en el servidor, desde la raíz del proyecto (`~/cyberdefense`), con Docker Compose y el escenario SDN levantados.

> **Importante:** la primera prueba y cada prueba de mitigación crean alertas sintéticas por la API; no generan tráfico de ataque ni validan la clasificación del modelo. Las pruebas de mitigación solicitan a Ryu una regla DROP real y comprueban su confirmación en OVS. No ejecutes estas pruebas en una red compartida o fuera del laboratorio.

## Acceso al dashboard desde el PC local

En una terminal de tu PC local, inicia el túnel SSH y déjalo abierto mientras uses el dashboard:

```bash
ssh -N -L 127.0.0.1:5174:127.0.0.1:5173 <user_server>@<ip_server>
```

Después abre `http://localhost:5174/` en el navegador local. El primer puerto es el de tu PC; si está ocupado, cámbialo por otro libre y usa ese mismo en el navegador. El último puerto debe coincidir con `IPS_DASHBOARD_PORT` del servidor.

## Preparación

Comprueba que los servicios estén arriba y que OVS tenga el controlador conectado:

```bash
cd ~/cyberdefense
./cyberdefense_manager.sh status
sudo ovs-vsctl --columns=target,is_connected list Controller
```

Las pruebas de alertas de las secciones siguientes incluyen una protección: solo se ejecutan si SMTP no está configurado. Si SMTP está activo, esos comandos se detienen para evitar enviar notificaciones reales a los destinatarios configurados. Para probar SMTP, sigue primero la prueba simulada del dashboard. Para probar también el envío que se activa al registrar una alerta, usa la prueba opcional con confirmación explícita.

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado. No ejecutes la prueba con destinatarios reales.")
print("SMTP desactivado; se puede continuar.")
PY
```

## Prueba de SMTP desde el dashboard

Esta comprobación usa el mensaje **PRUEBA SIMULADA** del backend. Valida el relay SMTP, la plantilla y los destinatarios, pero no crea alertas ni modifica OVS.

1. Inicia sesión en el dashboard como administrador.
2. Abre **Usuarios** y ejecuta la prueba de correo de grupo.
3. Comprueba que llegue el mensaje **PRUEBA SIMULADA** a los destinatarios configurados. La aceptación del relay se informa en el dashboard; revisa también la bandeja de entrada y spam.

## Prueba opcional del envío al registrar una alerta

Este comando registra una alerta sintética `DETECTED`, sin bloquear hosts ni generar tráfico, y **envía un correo real** a `EMAIL_RECIPIENTS`. Ejecútalo solo si quieres comprobar el flujo de notificación de alertas y tienes autorización para enviar ese mensaje. Requiere que SMTP esté configurado y `EMAIL_MIN_SEVERITY=BAJA`.

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if not load_smtp_settings().configured:
    raise SystemExit("SMTP no está configurado; revisa backend/.env y reinicia el backend.")
print("SMTP configurado.")
PY

read -r -p "Se registrará una alerta sintética y se intentará enviar un correo real. ¿Continuar? (s/N) " confirm
if [[ "$confirm" != "s" && "$confirm" != "S" ]]; then
    echo "Prueba cancelada."
    exit 0
fi

python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()
alert = {
    "attack_type": "PRUEBA CORREO - flujo de alerta",
    "confidence": 1,
    "attacker_ip": "192.0.2.10",
    "victim_ip": "192.0.2.20",
    "victim_port": 0,
    "action_taken": "DETECTED",
}
request = Request(
    "http://127.0.0.1:8001/api/alerts",
    data=json.dumps(alert).encode(),
    headers={"Content-Type": "application/json", "X-API-Key": key},
    method="POST",
)
with urlopen(request, timeout=10) as response:
    print(json.load(response))
PY
```

La notificación se dirige a `EMAIL_RECIPIENTS` o, si esa variable está vacía, a los correos de las cuentas activas. La respuesta confirma que el backend aceptó la alerta, no que el correo haya llegado. Revisa **Eventos y análisis** para el estado `email_notification`, los logs con `./cyberdefense_manager.sh logs-backend` y la bandeja de correo. El mismo tipo se agrupa durante `EMAIL_DEDUP_SECONDS` (60 segundos por defecto); al repetir la prueba dentro de ese intervalo, el correo se omite aunque la alerta quede registrada.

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

## Prueba 2: mitigación individual por categoría

Cada comando de esta sección instala y verifica una regla DROP real en OVS para `192.168.1.50` (el nodo `attacker`) y después registra **una alerta sintética** de la categoría indicada. No genera tráfico ARP, DoS, fuerza bruta, escaneo ni UDP. La categoría se usa como etiqueta para revisar el dashboard; no demuestra que el detector haya reconocido el ataque.

Ejecuta **una prueba a la vez** desde `~/cyberdefense` en el servidor. Después de cada prueba, desbloquea el host desde **Servicios y blockchain → Mantenimiento del switch** antes de ejecutar la siguiente; así cada comando instala una regla nueva para la misma IP. Comprueba primero que OVS esté conectado a Ryu:

```bash
sudo ovs-vsctl --columns=target,is_connected list Controller
```

### DoS

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")
print("SMTP desactivado; continuando.")
PY

ATTACK_TYPE="PRUEBA LOCAL - DoS" python3 - <<'PY'
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post(url, data):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ip = "192.168.1.50"
block = post("http://127.0.0.1:8080/ips/block", {"ip": attacker_ip})
if block.get("status") != "applied" or not block.get("switches"):
    raise SystemExit(f"OVS no confirmó el bloqueo: {block}")
print(f"Bloqueo confirmado para {attacker_ip}: {block['switches']}")

alert = {
    "attack_type": os.environ["ATTACK_TYPE"],
    "confidence": 100,
    "attacker_ip": attacker_ip,
    "victim_ip": "192.168.1.10",
    "victim_port": 80,
    "action_taken": "DROP (mitigación OVS confirmada)",
}
result = post("http://127.0.0.1:8001/api/alerts", alert)
print(f"Alerta registrada: {result['status']}")
PY
```

### BruteForce

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")
print("SMTP desactivado; continuando.")
PY

ATTACK_TYPE="PRUEBA LOCAL - BruteForce" python3 - <<'PY'
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post(url, data):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ip = "192.168.1.50"
block = post("http://127.0.0.1:8080/ips/block", {"ip": attacker_ip})
if block.get("status") != "applied" or not block.get("switches"):
    raise SystemExit(f"OVS no confirmó el bloqueo: {block}")
print(f"Bloqueo confirmado para {attacker_ip}: {block['switches']}")

alert = {
    "attack_type": os.environ["ATTACK_TYPE"],
    "confidence": 100,
    "attacker_ip": attacker_ip,
    "victim_ip": "192.168.1.10",
    "victim_port": 22,
    "action_taken": "DROP (mitigación OVS confirmada)",
}
result = post("http://127.0.0.1:8001/api/alerts", alert)
print(f"Alerta registrada: {result['status']}")
PY
```

### PortScan

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")
print("SMTP desactivado; continuando.")
PY

ATTACK_TYPE="PRUEBA LOCAL - PortScan" python3 - <<'PY'
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post(url, data):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ip = "192.168.1.50"
block = post("http://127.0.0.1:8080/ips/block", {"ip": attacker_ip})
if block.get("status") != "applied" or not block.get("switches"):
    raise SystemExit(f"OVS no confirmó el bloqueo: {block}")
print(f"Bloqueo confirmado para {attacker_ip}: {block['switches']}")

alert = {
    "attack_type": os.environ["ATTACK_TYPE"],
    "confidence": 100,
    "attacker_ip": attacker_ip,
    "victim_ip": "192.168.1.10",
    "victim_port": 0,
    "action_taken": "DROP (mitigación OVS confirmada)",
}
result = post("http://127.0.0.1:8001/api/alerts", alert)
print(f"Alerta registrada: {result['status']}")
PY
```

### ARP_Spoofing

```bash
set -e

# Evita enviar notificaciones reales durante la prueba.
docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")
print("SMTP desactivado; continuando.")
PY

python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post(url, data):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ip = "192.168.1.50"

# Instala y verifica primero la regla DROP en OVS.
block = post("http://127.0.0.1:8080/ips/block", {"ip": attacker_ip})
if block.get("status") != "applied" or not block.get("switches"):
    raise SystemExit(f"OVS no confirmó el bloqueo: {block}")
print(f"Bloqueo confirmado para {attacker_ip}: {block['switches']}")

# Registra una alerta de prueba; no envía tráfico ARP.
alert = {
    "attack_type": "PRUEBA LOCAL - ARP_Spoofing",
    "confidence": 100,
    "attacker_ip": attacker_ip,
    "victim_ip": "192.168.1.10",
    "victim_port": 0,
    "action_taken": "DROP (mitigación OVS confirmada)",
}
result = post("http://127.0.0.1:8001/api/alerts", alert)
print(f"Alerta registrada: {result['status']}")
PY
```

### UDP_Spoofing

```bash
set -e

docker exec -i cyberdefense-backend-1 python - <<'PY'
from notifications import load_smtp_settings

if load_smtp_settings().configured:
    raise SystemExit("SMTP está configurado; prueba detenida para evitar notificaciones.")
print("SMTP desactivado; continuando.")
PY

ATTACK_TYPE="PRUEBA LOCAL - UDP_Spoofing" python3 - <<'PY'
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

key = Path("docker/.runtime/engine-key").read_text(encoding="utf-8").strip()

def post(url, data):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)

attacker_ip = "192.168.1.50"
block = post("http://127.0.0.1:8080/ips/block", {"ip": attacker_ip})
if block.get("status") != "applied" or not block.get("switches"):
    raise SystemExit(f"OVS no confirmó el bloqueo: {block}")
print(f"Bloqueo confirmado para {attacker_ip}: {block['switches']}")

alert = {
    "attack_type": os.environ["ATTACK_TYPE"],
    "confidence": 100,
    "attacker_ip": attacker_ip,
    "victim_ip": "192.168.1.10",
    "victim_port": 53,
    "action_taken": "DROP (mitigación OVS confirmada)",
}
result = post("http://127.0.0.1:8001/api/alerts", alert)
print(f"Alerta registrada: {result['status']}")
PY
```

Tras cada comando, busca la alerta de esa categoría y la regla activa en **Mantenimiento del switch**. Para revisar los flujos instalados:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows SDN_Net
```

Busca la regla de prioridad `100` con origen `192.168.1.50` y sin acciones de salida. Desbloquea el host en el dashboard antes de la siguiente prueba para volver a comprobar la instalación del DROP. Si necesitas retirar todas las reglas de una vez:

```bash
./cyberdefense_manager.sh clean-switch
```

Para liberar solo el host probado, ve en el dashboard a **Servicios y blockchain → Mantenimiento del switch**, localízalo en **Bloqueos activos por host** y pulsa **Desbloquear host**. Esa acción retira sus reglas DROP y conserva las de otros hosts. `clean-switch` sigue disponible para retirar todas las reglas del IPS y restablecer el estado global.

## Alcance de las categorías

Las cinco etiquetas de mitigación se registran sintéticamente después de confirmar el DROP en OVS. No demuestran que el modelo actual detecte esos ataques; para validar detección automática se requiere una prueba separada y autorizada con tráfico de laboratorio o capturas, y revisar los registros del detector.
