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

## Pruebas funcionales del firewall en VNX

Estas pruebas generan únicamente consultas DNS y conexiones HTTP entre equipos de la topología SDN local. Mantén abierto el dashboard como administrador. Los comandos de consola usan `con1`, que es la consola LXC que muestra VNX para este escenario.

Desde el host, abre las consolas que necesites:

```bash
cd ~/cyberdefense
sudo vnx -f docker/.runtime/datacenter_sdn.xml --console-info -M lab1pc1
sudo vnx -f docker/.runtime/datacenter_sdn.xml --console con1 -M lab1pc1
```

Inicia otra consola con `-M lab1pc2` cuando la prueba lo indique. En cada equipo, inicia sesión como `root` (contraseña inicial `root`). Para un equipo de Lab 1, deja su ruta y DNS apuntando al gateway:

```bash
ip route replace default via 192.168.20.1 dev eth1
printf 'nameserver 192.168.20.1\noptions timeout:2 attempts:2\n' > /etc/resolv.conf
ip route get 1.1.1.1
```

Debe aparecer `via 192.168.20.1 dev eth1`. Antes de probar un bloqueo de sitios, confirma que un dominio de control resuelve:

```bash
getent ahostsv4 example.org
```

Si el dominio de control no resuelve, detén la prueba y revisa gateway/DNS; una falla general de resolución no demuestra que una regla esté bloqueando.

### Sitios y servicios: bloqueo por dominio

Antes de crear la regla, confirma también que la página carga:

```bash
python3 -c "from urllib.request import urlopen; print(urlopen('https://example.com', timeout=10).status)"
```

Debe devolver `200`.

En **Firewall → Sitios y servicios → Nueva regla**, crea:

- Nombre: `Prueba bloqueo example`
- Acción: **Bloquear**
- Otros sitios: `example.com`
- Alcance: red **Laboratorio 1 (`192.168.20.0/24`)**
- Sin categorías, servicios, horario ni caducidad

Espera a que el estado muestre **Activa**. En `lab1pc1`, compara el dominio de control con el bloqueado:

```bash
for n in 1 2 3; do
  echo "Control example.org, intento $n:"
  getent ahostsv4 example.org || echo "SIN RESPUESTA"
  sleep 2
done

echo "Bloqueado example.com:"
getent ahostsv4 example.com || echo "SIN RESPUESTA (esperado)"

python3 -c "from urllib.request import urlopen; print(urlopen('https://example.com', timeout=8).status)" ||
  echo "El sitio no carga por el bloqueo DNS (esperado)"
```

Resultado esperado: `example.org` muestra direcciones en los tres intentos y `example.com` no devuelve direcciones ni carga. La prueba realizada en este laboratorio obtuvo ese resultado con la regla activa para Lab 1. En **Estadísticas** puede aparecer el intento DNS; varias consultas al mismo sitio se agrupan. Desactiva o elimina la regla al terminar y confirma que `example.com` vuelva a resolver y cargar.

### IP y puertos: bloquear un puerto TCP concreto

Esta prueba crea un servicio HTTP de prueba en `lab1pc2` y bloquea solo TCP/8080 desde `lab1pc1`. En la consola de `lab1pc2`, prepara dos puertos de prueba:

```bash
mkdir -p /tmp/fw-test
printf 'prueba local del firewall\n' > /tmp/fw-test/index.html
nohup python3 -m http.server 8080 --bind 0.0.0.0 --directory /tmp/fw-test >/tmp/fw-test-8080.log 2>&1 </dev/null &
echo $! > /tmp/fw-test-8080.pid
nohup python3 -m http.server 8081 --bind 0.0.0.0 --directory /tmp/fw-test >/tmp/fw-test-8081.log 2>&1 </dev/null &
echo $! > /tmp/fw-test-8081.pid
```

En la consola de `lab1pc1`, comprueba primero que ambos puertos responden:

```bash
for port in 8080 8081; do
  python3 -c "from urllib.request import urlopen; print(urlopen('http://192.168.20.12:${port}/', timeout=3).status)"
done
```

Ambos deben devolver `200`. En el dashboard, ve a **IP y puertos → Nueva regla** y configura:

- Nombre: `Prueba TCP 8080 Lab 1`
- Acción: **Bloquear**
- Origen: `192.168.20.11/32`
- Destino: `192.168.20.12`
- Protocolo: **TCP**
- Puertos: `8080`

Espera a que la regla figure como **Activa** y repite la petición a los dos puertos:

```bash
for port in 8080 8081; do
  echo "Puerto $port:"
  python3 -c "from urllib.request import urlopen; print(urlopen('http://192.168.20.12:${port}/', timeout=3).status)"
done
```

TCP/8080 debe fallar por timeout; TCP/8081 debe seguir devolviendo `200`. Eso comprueba que la regla alcanza el flujo indicado y no bloquea todo el equipo. Si necesitas inspeccionar OVS:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows SDN_Net
```

Busca una entrada de prioridad `50` que coincida con `192.168.20.11`, `192.168.20.12` y `tcp_dst=8080`. Al terminar, elimina la regla y comprueba que 8080 vuelva a devolver `200`. Detén únicamente los dos servidores de prueba en `lab1pc2`:

```bash
kill "$(cat /tmp/fw-test-8080.pid)" "$(cat /tmp/fw-test-8081.pid)"
```

### Grupos y personas: alcance de una regla por IP

Un **grupo** reúne equipos; una **persona** es un nombre responsable al que se asocian IP o redes. Ambos se usan como alcance de las reglas. No identifican al usuario que inició sesión: para que el alcance sea fiable, las direcciones de los equipos deben ser fijas o estar reservadas.

Para comprobar un grupo con una regla de sitios:

1. En **Grupos y personas → Nuevo grupo o persona**, elige **Grupo de equipos**, pon `Prueba firewall Lab 1` y añade `192.168.20.11/32`.
2. Confirma primero que `example.org` resuelve desde `lab1pc1` y `lab1pc2`. Ambos deben tener la ruta y el DNS de Lab 1 configurados.
3. En **Sitios y servicios**, crea una regla para bloquear solo `example.org` y selecciona `Prueba firewall Lab 1` como alcance.
4. Cuando la regla esté **Activa**, `example.org` no debe resolver en `lab1pc1`, pero sí en `lab1pc2` (`192.168.20.12`), que no es miembro.
5. Edita el grupo y cambia temporalmente el miembro a `192.168.20.12/32`. Cuando la regla vuelva a estar **Activa**, el resultado debe invertirse: `lab1pc1` resuelve y `lab1pc2` no.
6. Elimina primero la regla y luego el grupo. El backend no permite borrar un grupo que todavía tenga reglas asociadas.

Para probar el tipo **Persona**, repite la prueba de sitios usando **Persona responsable** en lugar de **Grupo de equipos**: crea `Persona prueba` con `192.168.20.11/32`, asígnala como alcance de una regla para `example.org` y verifica que bloquee `lab1pc1` pero no `lab1pc2`. Elimina primero la regla y luego la persona.

### Protección: malware, phishing, VPN y proxys

Los interruptores de **Protección** están apagados inicialmente. Al activarlos, sus políticas se aplican a **todos los equipos**, a diferencia de una regla con alcance limitado:

- **Malware y phishing** descarga una lista pública de dominios asociados con malware, phishing y suplantación. El DNS del firewall niega esos nombres. La lista se actualiza cada 12 horas; si falla una descarga, se conserva la última copia y se reintenta cada 5 minutos.
- **VPN y proxys** usa una lista de dominios y agrega bloqueos de red en el switch para protocolos y puertos comunes de VPN: UDP `500, 1194, 1701, 4500, 51820`; TCP `1194, 1723`; además de GRE y ESP. El sensor puede registrar intentos de evasión. No detecta una VPN que se disfraza de HTTPS.

Para comprobar **Malware y phishing**, activa el interruptor y espera el estado **Activa**; revisa que la tarjeta muestre una cantidad de dominios y una fecha de actualización. No visites dominios reales de malware/phishing como prueba.

Para comprobar el bloqueo de puertos de **VPN y proxys** sin iniciar un túnel VPN, usa el servicio HTTP local de prueba. En `lab1pc2`, inicia un servidor de prueba en TCP/1194:

```bash
mkdir -p /tmp/fw-test
printf 'prueba local del firewall\n' > /tmp/fw-test/index.html
nohup python3 -m http.server 1194 --bind 0.0.0.0 --directory /tmp/fw-test >/tmp/fw-test-1194.log 2>&1 </dev/null &
echo $! > /tmp/fw-test-1194.pid
```

Desde `lab1pc1`, confirma primero que responde:

```bash
python3 -c "from urllib.request import urlopen; print(urlopen('http://192.168.20.12:1194/', timeout=3).status)"
```

Debe devolver `200`. Activa **VPN y proxys** y espera hasta que muestre **Activa**; vuelve a ejecutar la petición. TCP/1194 debe expirar, mientras los otros puertos de prueba que no tengan regla deben seguir respondiendo. Desactiva la protección y comprueba que TCP/1194 vuelva a devolver `200`. Detén el servidor de prueba:

```bash
kill "$(cat /tmp/fw-test-1194.pid)"
```

Desactiva las protecciones al terminar las comprobaciones; la protección VPN puede impedir conexiones VPN legítimas de todos los equipos. Para permitir una VPN corporativa autorizada o corregir un falso positivo, crea una regla **Permitir** específica y limitada en **IP y puertos** o **Sitios y servicios**.
