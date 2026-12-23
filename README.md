# CyberDefense SDN

**Ciberdefensa inteligente y adaptativa para la detección de amenazas y mitigación automática en redes programables mediante IA y SDN**

Plataforma de ciberseguridad para centros de datos que integra **detección de intrusiones con aprendizaje automático** y **mitigación automatizada sobre redes programables**, con visualización en tiempo real desde una interfaz web.

Desarrollado como Proyecto Integrador de la Facultad de Ingeniería en Electricidad y Computación (FIEC) — ESPOL.

---

## Arquitectura

![Diagrama de arquitectura de CyberDefense SDN](latex/recursos/CyberDefense_despues_diagrama.svg)

| Capa | Tecnología | Ubicación |
|------|-----------|-----------|
| Percepción | Scapy (sniffer en el borde) | `ai/scripts/realtime_detector.py` |
| Análisis | LightGBM (gradient boosting) | `ai/scripts/`, `ai/models/` |
| Control | Ryu + Open vSwitch + VNX + agente restringido de hosts | `controller/`, `scenarios/datacenter_sdn.xml`, `backend/host_agent.py` |
| Backend | FastAPI + MongoDB + Solana | `backend/main.py` |
| Presentación | React + Vite + Tailwind + xterm.js | `frontend/` |

---

## Instalación con Docker Compose

En un mismo servidor Debian, Ubuntu o una distribución derivada basada en Debian que use APT (por ejemplo, Linux Mint o Pop!_OS), Docker ejecuta React/Nginx, FastAPI, MongoDB, Ryu y un validador local de Solana. El detector comparte el espacio de red del anfitrión para leer las interfaces de captura. VNX, LXC, libvirt y Open vSwitch se instalan en el anfitrión. El instalador detecta la base Ubuntu o Debian desde `/etc/os-release` y configura el repositorio de Docker correspondiente.

### Primera instalación (clon nuevo)

Clona el repositorio y entra al directorio del proyecto:

```bash
git clone https://github.com/osmuburgms/cyberdefense.git
cd cyberdefense
```

Instala los requisitos del anfitrión y prepara la configuración local:

```bash
./install.sh --docker
./cyberdefense_manager.sh init-config
```

`init-config` crea `docker/.env` y `backend/.env` con valores iniciales editables y no sobrescribe archivos existentes. Abre `docker/.env` con tu editor preferido y revisa las interfaces de captura, puertos, modo de mitigación y opciones de auditoría antes de arrancar. La auditoría local con Solana queda habilitada por defecto. `backend/.env` contiene campos SMTP vacíos; complétalos solo si tienes un relay autorizado. Ambos archivos están excluidos de Git; no los compartas ni subas tampoco `docker/.runtime/`.

El arranque completo construye las imágenes que hagan falta, levanta la aplicación y el validador Solana, e inicia el escenario VNX y el detector:

```bash
./cyberdefense_manager.sh config
./cyberdefense_manager.sh start
./cyberdefense_manager.sh create-users
```

`create-users` se ejecuta una vez para crear las cuentas iniciales y solicita sus contraseñas. Si las imágenes ya están construidas, no es necesario ejecutar `build` antes de `start`; `start` construye o actualiza los servicios. `./cyberdefense_manager.sh build` está disponible para construir imágenes por separado.

Ejecuta el gestor con tu usuario habitual y acceso a Docker, no como `root`. El gestor solicita `sudo` cuando necesita operar VNX u Open vSwitch. El escenario requiere el rootfs indicado en [datacenter_sdn.xml](scenarios/datacenter_sdn.xml); el instalador indica cómo obtenerlo si falta.

El aprovisionamiento desde la topología usa un agente pequeño en el anfitrión, porque VNX/LXC y OVS no están dentro de Docker. `cyberdefense_manager.sh start` inicia el agente con privilegios del anfitrión y conecta el backend mediante un socket Unix privado en `docker/.runtime`. El backend sigue ejecutándose sin capacidades Linux adicionales y no recibe el socket de Docker ni acceso a una shell del anfitrión. `cyberdefense_manager.sh stop` detiene el agente después de bajar los servicios Docker; el escenario SDN se detiene por separado con `cyberdefense_manager.sh stop-sdn`.

### Arranques posteriores

Después de haberlo detenido con los comandos de apagado de abajo, vuelve a la carpeta del repositorio y ejecuta:

```bash
./cyberdefense_manager.sh start
```

Esto levanta el stack completo usando la configuración, las credenciales, el firmante de Solana y los volúmenes persistentes que ya existen. No vuelvas a ejecutar `install.sh` ni `create-users` en cada arranque. Conserva `docker/.runtime/` y los volúmenes de Docker: contienen credenciales, la clave de auditoría y los datos de MongoDB y Solana.

Si quieres levantar solamente los servicios Docker (sin iniciar VNX ni el detector), usa:

```bash
./cyberdefense_manager.sh start-core
```

`start-core` también deja disponible el agente del anfitrión, pero no inicia VNX; por eso todavía no se pueden crear equipos desde el dashboard hasta que el escenario SDN esté activo. `start-sensor` inicia solo el detector; úsalo cuando VNX ya esté activo y existan las interfaces configuradas en `IPS_INTERFACES`. `start` equivale a preparar el núcleo, iniciar VNX y después iniciar el detector.

### Verificación rápida

```bash
./cyberdefense_manager.sh status
```

Abre `http://127.0.0.1:5173` e inicia sesión. En **Servicios y blockchain**, MongoDB y Solana deben aparecer como conectados. Para comprobar una alerta, abre un evento y revisa que su registro de Solana tenga firma y estado confirmado. Una alerta sintética valida el recorrido de API, MongoDB, Solana y dashboard, pero no prueba por sí sola la detección de IA ni la mitigación SDN.

### Añadir equipos a la topología

Con el escenario VNX activo y una sesión de administrador, pulsa **Añadir equipo** en el panel de topología. El formulario permite definir el nombre, IPv4, segmento, tipo de equipo y sistema operativo (Ubuntu, el único rootfs disponible). Los segmentos actuales son **Servidores** (VLAN 10, `192.168.1.0/24`), **Lab 1** (VLAN 20, `192.168.20.0/24`) y **Lab 2** (VLAN 30, `192.168.30.0/24`). El backend y el agente rechazan nombres/IP duplicados y direcciones que no pertenezcan al segmento elegido.

Al confirmar, VNX crea y conecta únicamente el nuevo LXC sin reiniciar los demás nodos. El inventario se guarda en `docker/.runtime/hosts.json` y el escenario generado en `docker/.runtime/datacenter_sdn.xml`; estos archivos son estado local, no se deben subir al repositorio. La topología vuelve a consultar el inventario y muestra el host en su segmento. Si el agente aparece desconectado, ejecuta `./cyberdefense_manager.sh start`; si el escenario no está iniciado, primero levanta VNX con el mismo comando.

El navegador usa la API por el mismo origen a través de Nginx. MongoDB queda en la red privada de Compose y OpenFlow y las API locales escuchan en loopback del anfitrión. Para usar el dashboard desde otras PC, publícalo mediante un proxy HTTPS de la red de gestión. Los ajustes locales del despliegue están en `docker/.env`; se crea con `./cyberdefense_manager.sh init-config`.

### Acceso al host `attacker` y pruebas seguras

Con el escenario VNX en ejecución (`./cyberdefense_manager.sh start`), abre una terminal del anfitrión y entra al contenedor:

```bash
sudo lxc-attach -n attacker -- /bin/bash -l
```

Dentro del contenedor puedes inspeccionar su estado de red con comandos no destructivos:

```bash
hostname
ip -br addr
ip route
```

Para comprobar conectividad básica hacia un servidor del laboratorio, usa solo una prueba breve y autorizada:

```bash
ping -c 3 -W 1 192.168.1.10
```

Sal de la consola con `exit`. El nodo `attacker` también tiene una interfaz conectada a `virbr0`; no asumas que el tráfico que origine puede alcanzar únicamente los nodos de laboratorio. Verifica el aislamiento y las rutas antes de hacer cualquier prueba de red.

No ejecutes desde este nodo PortScan, ARP spoofing, DoS ni intentos de fuerza bruta. Pueden afectar servicios o equipos ajenos, y el escenario incluye conectividad externa potencial. Para comprobar que una alerta recorre API → MongoDB → Solana → dashboard, envía un evento sintético desde el anfitrión (no genera tráfico de ataque). Si el correo está habilitado, configura primero destinatarios de prueba en el [módulo de notificaciones](#notificaciones-por-correo).

```bash
curl -fsS \
  -H "X-API-Key: $(cat docker/.runtime/engine-key)" \
  --json '{"attack_type":"Prueba sintética (sin tráfico)","confidence":1,"attacker_ip":"192.168.1.50","victim_ip":"192.168.1.10","victim_port":80,"action_taken":"DETECTED"}' \
  http://127.0.0.1:8001/api/alerts
```

La respuesta confirma que el backend aceptó el evento. Luego revisa en el dashboard que se haya guardado y, si la auditoría está habilitada, que su estado de Solana llegue a **CONFIRMADA**. Esta prueba **no verifica la detección del modelo** ni que el tráfico se haya clasificado como ataque: solo valida el procesamiento de una alerta ya formada. Para evaluar el detector, usa capturas de tráfico autorizadas o un entorno de ciberseguridad aislado y aprobado; no lances tráfico ofensivo contra redes públicas o sistemas de terceros.

### Apagado completo y conservación de datos

Si iniciaste todo con `./cyberdefense_manager.sh start`, detén primero el escenario de red y luego los contenedores:

```bash
./cyberdefense_manager.sh stop-sdn
./cyberdefense_manager.sh stop
```

`stop-sdn` detiene el detector y apaga el escenario VNX; puede solicitar la contraseña de `sudo`. `stop` detiene y elimina los contenedores y redes de Compose, pero **conserva los volúmenes** de MongoDB y Solana y los archivos de `docker/.runtime/`. Comprueba el apagado con:

```bash
./cyberdefense_manager.sh status
docker ps --filter name=cyberdefense
```

Si solo habías ejecutado `start-core` y no iniciaste VNX, basta con `./cyberdefense_manager.sh stop`. No uses `docker compose down -v` ni borres `docker/.runtime/` para liberar recursos: podrías perder los datos, el ledger o el firmante. `stop-sdn` y `stop` no detienen el servicio Docker del anfitrión ni Open vSwitch, que pueden ser compartidos con otros proyectos.

### Comandos del gestor

Ejecuta `./cyberdefense_manager.sh --help` para ver la lista en el sistema. Los comandos principales son:

| Comando | Función |
| --- | --- |
| `./cyberdefense_manager.sh init-config` | Genera `docker/.env` y `backend/.env` si no existen; conserva archivos existentes. |
| `./cyberdefense_manager.sh build` | Construye las imágenes de los servicios. |
| `./cyberdefense_manager.sh config` | Valida la configuración de Compose sin imprimir sus valores. |
| `./cyberdefense_manager.sh start` | Arranque completo: núcleo, VNX y detector. |
| `./cyberdefense_manager.sh start-core` | Arranca los servicios Docker sin VNX ni detector. |
| `./cyberdefense_manager.sh start-sensor` | Arranca el detector cuando la red y sus interfaces ya están disponibles. |
| `./cyberdefense_manager.sh status` | Muestra estado y salud de los servicios, incluidos los perfiles. |
| `./cyberdefense_manager.sh create-users` | Crea las cuentas iniciales; normalmente solo se usa en la primera instalación. |
| `./cyberdefense_manager.sh setup-audit [clave.json]` | Prepara el firmante local de auditoría; opcionalmente, importa una clave existente. |
| `./cyberdefense_manager.sh stop-sdn` | Detiene el detector y apaga el escenario VNX. |
| `./cyberdefense_manager.sh stop` | Detiene Compose y conserva los volúmenes. |
| `./cyberdefense_manager.sh clean-switch` | Retira del switch las reglas de mitigación identificadas con la cookie del IPS. |
| `./cyberdefense_manager.sh restart-backend` / `restart-ia` | Reinicia el servicio indicado. |
| `./cyberdefense_manager.sh logs-backend` / `logs-ia` / `logs-ryu` / `logs-firewall` / `logs-dns` / `logs-sensor` | Sigue el registro del servicio indicado; `Ctrl+C` cierra la vista, no detiene el servicio. |

El perfil Docker de FastAPI ofrece el dashboard, autenticación, alertas y estado. Las operaciones que requieren acceso a LXC u OVS se administran desde el anfitrión. La configuración inicial de VNX activa la mitigación IPv4 para las direcciones del nodo de pruebas. El detector registra `DROP` cuando Ryu verifica la regla en OVS y `MITIGATION_FAILED` si la confirmación falla. Para una captura en la red física, usa `IPS_MITIGATION_ENABLED=false` hasta ajustar el inventario y aprobar la política de mitigación.

En **Servicios y blockchain → Mantenimiento del switch**, el dashboard muestra las reglas DROP activas del IPS y permite desbloquear un host sin retirar las reglas de los demás. `./cyberdefense_manager.sh clean-switch` se conserva para retirar todas las reglas del IPS de una vez. Consulta la [guía de pruebas de alertas y mitigación](docs/pruebas-dashboard-y-mitigacion.md).

Si ya tenías una configuración local para VNX, ajusta `IPS_MITIGATION_ENABLED=true` en `docker/.env` y ejecuta `./cyberdefense_manager.sh start` para usar las imágenes actualizadas.

### Auditoría local con Solana

El perfil `audit` está habilitado por defecto en la configuración inicial que crea `./cyberdefense_manager.sh init-config`. Construye el validador Agave 3.1.10 para `linux/amd64` con RPC privado, ledger persistente y un [perfil seccomp específico](docker/solana/NOTICE.seccomp) para las llamadas `io_uring` que necesita esa versión. El primer `start` o `start-core` prepara un firmante de pruebas si hace falta. Si vas a reutilizar un firmante de laboratorio, prepara su ruta antes del primer arranque con `./cyberdefense_manager.sh setup-audit /ruta/a/clave.json`. Conserva el firmante y su ledger juntos.

Para activar la auditoría en una instalación previa, establece `SOLANA_ENABLED=true` y `COMPOSE_PROFILES=audit` en `docker/.env` y ejecuta `./cyberdefense_manager.sh start-core`. Para operar con la auditoría desactivada, usa `SOLANA_ENABLED=false` y retira `audit` de `COMPOSE_PROFILES`.

### Topología SDN de VNX

`scenarios/datacenter_sdn.xml` define el switch OVS `SDN_Net` y los segmentos virtuales. El gestor conecta el switch al controlador OpenFlow que publica Compose.

| Segmento | VLAN | Subred | Equipos |
| --- | --- | --- | --- |
| Servidores | 10 | `192.168.1.0/24` | `server1`–`server5` |
| Laboratorio 1 | 20 | `192.168.20.0/24` | `lab1pc1`, `lab1pc2` |
| Laboratorio 2 | 30 | `192.168.30.0/24` | `lab2pc1`, `lab2pc2` |

La topología física necesita un puerto espejo o TAP para entregar tráfico al detector y un switch controlable en la ruta del tráfico que se quiera mitigar. Los nombres de interfaz iniciales de `docker/.env` corresponden a VNX y se pueden ajustar para cada instalación.

---

## Autenticación y roles

El dashboard requiere autenticación. Las cuentas viven en **MongoDB** (`cyberdefense`, colección `users`) con **hash bcrypt**; las contraseñas en claro no se guardan ni se devuelven por la API.

| Rol | Permisos |
|-----|----------|
| `operator` | Lectura del sistema, búsqueda y fijación de amenazas. Acceso a la consola y desbloqueo selectivo de IP; limpieza global del switch en ejecución nativa. |
| `admin` | Permisos de operador, gestión de usuarios y roles, parámetros globales y borrado de registros. |

Roles implementados:

- **JWT HS256** con vigencia de 12 h. Docker Compose usa el secreto persistente `IPS_JWT_SECRET` que recibe del gestor.
- **Clave de motor (`X-API-Key`)** que comparte el detector con el backend y Ryu. Docker Compose la recibe del gestor.
- `POST /api/alerts` y `POST /api/switch-status/clear` aceptan JWT **o** `X-API-Key`.
- En ejecución nativa, la consola WebSocket (`/ws/terminal/{host}`) recibe el token por query `?token=`.
- Gestión de usuarios y configuración global protegidas en el backend (`403`), no solo ocultas en la interfaz.

> Cambia la contraseña del administrador en el primer ingreso: *Configuración → Mi cuenta*.

### Notificaciones por correo

FastAPI guarda cada detección en MongoDB y envía en segundo plano un mensaje a `osmuburg@gmail.com` a través del relay SMTP. El mensaje describe la detección que abrió el grupo e incluye hora, severidad, confianza, IP de origen, equipo e IP de destino, subred y VLAN si se conocen, puerto, acción reportada e ID de la alerta.

Las detecciones se agrupan por tipo de ataque aunque varíen el equipo, el puerto o la acción. Tras `EMAIL_DEDUP_SECONDS` segundos sin nuevas detecciones de ese tipo, la siguiente genera otro aviso. El valor predeterminado es 60 segundos. Todas las detecciones quedan en **Eventos y análisis**, donde se puede revisar el estado de correo de cada evento. El estado de envío refleja la aceptación por el relay SMTP. La recepción se comprueba en las bandejas de correo.

1. Ejecuta `./cyberdefense_manager.sh init-config` si aún no existe `backend/.env`. Para Gmail, activa la verificación en dos pasos y genera una contraseña de aplicación. Configura `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USERNAME=osmuburg@gmail.com`, `SMTP_PASSWORD` con la contraseña de aplicación y `SMTP_FROM_EMAIL=osmuburg@gmail.com`. Usa `SMTP_USE_SSL=false` y `SMTP_STARTTLS=true`. También puedes guardar la clave fuera del archivo de entorno y configurar `SMTP_PASSWORD_FILE` con la ruta del secreto disponible dentro del contenedor. No pegues la clave en el código ni la compartas; `backend/.env` se excluye de Git y se crea con permisos restringidos.
2. Para comprobar el correo, escribe las direcciones de prueba acordadas en `EMAIL_RECIPIENTS`, separadas por comas. Conserva `EMAIL_MIN_SEVERITY=BAJA` para incluir el evento sintético del README. Ejecuta `./cyberdefense_manager.sh start-core` para construir y desplegar la versión actualizada. Para cambios posteriores en `backend/.env`, ejecuta `./cyberdefense_manager.sh restart-backend`.
3. Entra como administrador y usa la prueba de correo de grupo en **Usuarios**. Comprueba en las bandejas de prueba la llegada del mensaje **PRUEBA SIMULADA**. La prueba de una cuenta sigue disponible desde la fila de ese usuario. Ambas pruebas usan datos sintéticos sin registrar una alerta ni modificar la red.
4. Con el grupo de prueba activo, ejecuta dos veces en menos de 60 segundos el [envío de evento sintético](#acceso-al-host-attacker-y-pruebas-seguras), o ajusta el plazo al valor de `EMAIL_DEDUP_SECONDS`. Comprueba que aparezcan dos alertas en el panel y llegue un solo aviso a cada bandeja. Puedes consultar `./cyberdefense_manager.sh logs-backend` para ver el resultado del envío y la detección repetida.
5. Restablece `EMAIL_RECIPIENTS=osmuburg@gmail.com` y ejecuta `./cyberdefense_manager.sh restart-backend`. Si omites la variable se usa esa misma dirección. Para obtener los destinatarios desde MongoDB, define `EMAIL_RECIPIENTS=` y asigna el correo a las cuentas activas con rol `operator` o `admin` en **Usuarios**.

---

## Firewall del administrador

El administrador bloquea o permite tráfico por origen, destino, protocolo y puerto. Todo se administra en la sección **Firewall** del dashboard; el operador solo puede consultar las reglas.

El backend guarda las reglas en MongoDB y decide cuáles están vigentes (`backend/firewall_policy.py`). El servicio `firewall/` las lleva a `controller/firewall_rules.py`, que las instala en el switch. La API acepta lo mismo que la pantalla:

```json
{"name": "Laboratorio 1 sin acceso web al sitio", "action": "block",
 "source": "192.168.20.0/24", "destination": "203.0.113.10",
 "protocol": "tcp", "ports": [80, 443], "expires_at": null}
```

- `block` es la lista negra y `allow` la lista blanca. Orden de prioridad: bloqueo del IPS, lista blanca, lista negra, tráfico normal.
- `expires_at` (fecha con zona horaria) retira la regla sola al llegar la hora.
- `schedule` limita la regla a unos días y horas: `{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "17:00"}`, con `0` para el lunes. Si `end` no es posterior a `start`, termina al día siguiente. Usa la zona `America/Guayaquil`; se cambia con `IPS_TIMEZONE` en `docker/.env`.
- `source_group` aplica la regla a un grupo o a los equipos de una persona, en lugar de `source`. Un grupo sin equipos no afecta a nadie.
- `state` indica lo que confirmó el switch: `applied`, `pending`, `scheduled` (fuera de horario), `disabled`, `expired` o `unknown` si el motor no responde. Al guardar un cambio, solo queda en `pending` la regla modificada (o las que usan el grupo editado).
- Un bloqueo corta los paquetes en el sentido origen → destino. Sin protocolo ni puerto también impide las respuestas a conexiones iniciadas por el destino.
- Solo cubre IPv4 y tráfico que cruza `SDN_Net`. Si Ryu o el motor se detienen, el switch conserva las reglas.

### Bloqueo de sitios

El servicio `dns` responde que el sitio no existe cuando una regla lo bloquea y reenvía el resto. El gateway le entrega todas las consultas de las VLAN, aunque el equipo configure otro servidor.

```json
{"name": "Laboratorio 1 sin videos", "action": "block", "source": "192.168.20.0/24",
 "categories": ["videos"], "services": ["Facebook"], "domains": ["ejemplo.com"]}
```

- Basta con uno de los tres: `domains` incluye sus subdominios; `services` y `categories` salen de `backend/firewall_catalog.json`. Sin `source` se aplica a todos.
- `allow` prevalece sobre `block`. `schedule`, `source_group` y `expires_at` funcionan igual que en las reglas de red.
- Un cambio llega al DNS en unos 3 segundos. Un equipo puede recordar la respuesta anterior hasta 60 segundos y las conexiones ya abiertas no se cortan.
- Las reglas por persona siguen a la IP de sus equipos: deben ser fijas o reservadas. No identifican a quien inicia sesión.
- Las consultas repetidas de un equipo al mismo sitio en 5 minutos cuentan como un intento. El registro se borra a los 90 días y no genera alertas. Las estadísticas solo cubren sitios, no las reglas por IP o puerto, y solo las ve el administrador.
- No cubre VPN, DNS sobre HTTPS fuera del catálogo ni aplicaciones que usan direcciones IP fijas. Usa la categoría `dns-cifrado` para los proveedores conocidos.
- Si el servicio `dns` se detiene, los equipos del laboratorio no resuelven nombres.

### Protección contra amenazas y VPN

Dos interruptores, apagados al instalar, que se aplican a todos los equipos:

| Protección | Qué bloquea |
|------------|-------------|
| Malware y phishing | Dominios de la lista *Threat Intelligence Feeds* (medium) de [HaGeZi](https://github.com/hagezi/dns-blocklists) |
| VPN y proxys | Dominios de VPN, proxys, Tor y DNS cifrado (HaGeZi) y, en el switch, UDP 500, 1194, 1701, 4500 y 51820, TCP 1194 y 1723, GRE y ESP |

- El servicio `dns` descarga las listas cada 12 horas, solo si están activas, y guarda una copia en el volumen `firewall_lists`. Si la descarga falla, sigue con la última copia y reintenta cada 5 minutos.
- Las reglas `allow` prevalecen: una de sitios corrige un falso positivo y una de red permite la VPN de la empresa.
- No detecta VPN disfrazadas de HTTPS ni servidores ausentes de la lista.
- Las listas tienen licencia GPL-3.0 y no se incluyen en este repositorio.

### Sensor de evasión

El servicio `sensor` escucha los puertos del switch y registra los intentos de saltarse el filtro. No bloquea ni envía alertas: aparecen en **Estadísticas** junto a los demás intentos.

| Intento | Cuándo se registra |
|---------|--------------------|
| DNS externo | El equipo consulta un DNS distinto del gateway de su VLAN. La consulta se desvía igual al DNS del firewall |
| DNS cifrado | Conexión al puerto 853 (DoT y DoQ), que el gateway rechaza |
| VPN | Puertos y protocolos de la protección *VPN y proxys*, solo si está activa y ninguna regla `allow` de red lo permite |

- Descubre solo los puertos de Open vSwitch: no hay que configurarlo al agregar un equipo a las VLAN existentes. Las redes y los DNS permitidos se cambian con `IPS_SENSOR_NETWORKS` e `IPS_SENSOR_DNS` en `docker/.env`.
- Los equipos preparados con una versión anterior de `scripts/configure_target.sh` usan `1.1.1.1` y contarían como DNS externo: vuelve a ejecutarlo en ellos.
- Solo mira cabeceras IPv4, no el contenido. No detecta DNS ni VPN disfrazados de HTTPS.

### Historial de cambios

Cada cambio de reglas, grupos y protecciones guarda quién lo hizo, cuándo y el contenido anterior y nuevo. Cada entrada incluye la huella SHA-256 de la anterior. Con la auditoría activa, la huella se publica en Solana; las reglas y los nombres no salen de MongoDB.

**Verificar integridad** recalcula la cadena y compara la última huella sellada con la transacción. No detecta el borrado de los cambios más recientes si no queda ninguno posterior.

### Otras redes

Fuera del laboratorio VNX, define `IPS_DNS_LISTEN`, `IPS_DNS_PORT` y `IPS_DNS_CLIENT_MAP=` en `docker/.env` y entrega esa dirección como DNS a los equipos.

### MongoDB

Con Linux 6.19 o posterior, `mongo:8.0` no arranca. Añade `IPS_MONGO_IMAGE=mongo:7.0` a `docker/.env` en una instalación nueva o en una que ya use 7.0; no abras con 7.0 datos creados con 8.0.

---

## API principal

| Método | Ruta | Acceso |
|--------|------|--------|
| POST | `/api/auth/login` | público |
| GET | `/api/auth/me` | JWT |
| POST | `/api/auth/change-password` | JWT |
| GET / POST | `/api/users` | GET: admin · POST: admin |
| PATCH / DELETE | `/api/users/{username}` | admin |
| GET | `/api/notifications/email/status` | admin |
| POST | `/api/notifications/email/test` | admin · `{}` para el grupo, `{"username":"..."}` para una cuenta |
| GET / PUT | `/api/config` | GET: todos · PUT: admin |
| GET | `/api/alerts`, `/api/alerts/count` | JWT |
| POST | `/api/alerts` | JWT o `X-API-Key` |
| DELETE | `/api/alerts`, `/api/alerts/{id}` | admin |
| GET | `/api/hosts`, `/api/hosts/{host}/ping` | JWT |
| POST | `/api/hosts/exec` | JWT |
| GET | `/api/switch-status` | JWT |
| POST | `/api/switch/clean` | JWT, ejecución nativa |
| POST | `/api/switch-status/clear` | JWT o `X-API-Key` |
| GET / POST | `/api/firewall/rules` | GET: todos · POST: admin |
| PUT / PATCH / DELETE | `/api/firewall/rules/{id}` | admin · PATCH solo activa o desactiva |
| GET / POST | `/api/firewall/sites` | GET: todos · POST: admin |
| PUT / PATCH / DELETE | `/api/firewall/sites/{id}` | admin · PATCH solo activa o desactiva |
| GET | `/api/firewall/catalog` | JWT · servicios y categorías disponibles |
| GET / POST | `/api/firewall/groups` | GET: todos · POST: admin |
| PUT / DELETE | `/api/firewall/groups/{id}` | admin · no se borra un grupo en uso |
| GET | `/api/firewall/protections` | JWT · estado de las listas y del bloqueo de VPN |
| PATCH | `/api/firewall/protections/{id}` | admin · `threats` o `vpn` |
| GET | `/api/firewall/history`, `/api/firewall/history/verify` | admin · cambios e integridad |
| GET | `/api/firewall/attempts`, `/api/firewall/stats` | admin · intentos bloqueados; filtros `start`, `end` y `client` |
| GET | `/api/blockchain/diag`, `/api/blockchain/tx/{sig}` | JWT |
| GET | `/api/health` | JWT |
| GET | `/health/live`, `/health/ready` | comprobaciones locales de proceso y MongoDB |
| WS | `/ws/terminal/{host}?token=<JWT>` | JWT |

---

## Frontend

`frontend/` es una SPA de React (Vite + Tailwind) con navegación por estado (sin router), para no depender de reglas de reescritura en el servidor web.

| Página | Contenido |
|--------|-----------|
| Panel principal | KPIs, topología de la red interactiva, registro de eventos |
| Eventos y análisis | Panel de amenazas, panel de IA, línea de tiempo, gráficas, registro completo |
| Servicios y blockchain | Estado de servicios, auditoría en Solana, mantenimiento del switch |
| Usuarios | Gestión de cuentas y roles (solo admin) |
| Configuración | Mi cuenta, cambio de contraseña, parámetros globales (solo admin), preferencias personales |

La consola de hosts es **xterm.js** conectado por WebSocket a una PTY real del contenedor LXC (`lxc-attach`), por lo que ejecuta comandos reales dentro del rootfs Ubuntu del host.

---

## Motor de IA

| Script | Función |
|--------|---------|
| `realtime_detector.py` | Sniffer en vivo, extrae características, clasifica con el modelo y notifica al backend |
| `train_ram_model.py` | Entrena el modelo LightGBM balanceado (modelo por defecto: `lightgbm_ram_optimizado`) |
| `entrenar_lightgbm_final.py` | Entrenamiento del modelo grande experimental (`lightgbm_1_2M_final`) |
| `validar_modelo_1_2M.py` | Valida el detector sin red con el modelo configurado. Por defecto usa el modelo RAM. |
| `monitor_flujos.py` | Monitoreo y conteo de flujos |
| `generate_dataset.py` | Generación de dataset sintético |
| `infer_lightgbm.py`, `infer_if.py` | Inferencia puntual sobre capturas |

El modelo en uso se puede cambiar con las variables `IPS_MODEL` e `IPS_ENCODER`.

### Prueba del detector sin red

Desde la raíz del repositorio, usa la imagen del detector ya construida. Este comando ejecuta el validador en un contenedor temporal sin acceso a la red del laboratorio, sin descargar paquetes y sin modificar el detector activo.

```bash
docker run --rm -i --pull never --network none --read-only --cap-drop ALL \
  -w /app/scripts cyberdefense-detector python - < ai/scripts/validar_modelo_1_2M.py
```

El modelo de la imagen clasifica tres flujos sintéticos en memoria. Las etiquetas son informativas. En la última parte se simulan la predicción y las respuestas HTTP para comprobar qué enviaría el detector ante un bloqueo confirmado, una confirmación incompleta y el modo de solo observación. Los mensajes marcados con `[SIMULACIÓN]` no generan alertas en el panel ni reglas en el switch. Una ejecución satisfactoria comprueba que la inferencia funciona, pero no mide la precisión del modelo ni prueba la captura en vivo.

---

## Reporte en LaTeX

La carpeta `latex/` contiene el reporte del proyecto con la plantilla oficial de la Facultad (Arial, A4, interlineado 1.5), compilable **localmente con el mismo resultado que Overleaf** (XeLaTeX + Biber).

```bash
cd latex
make            # genera ReportePI.pdf
make clean      # borra los auxiliares
```

Desde VS Code, con la extensión *LaTeX Workshop*: `Ctrl+Alt+B` → **"latexmk (xelatex + biber)"**.

| Archivo | Contenido |
|---------|-----------|
| `title.tex` | Portada (título, autores, carrera) |
| `resumen.tex` | Resumen y Abstract con palabras clave |
| `adicionales.tex` | Dedicatoria, agradecimientos, declaración, evaluadores |
| `abreviaturas.tex` / `simbologia.tex` | Siglas y símbolos |
| `cap01.tex` | Capítulo 1 — Introducción (redactado) |
| `cap02.tex` … `cap05.tex` | Capítulos pendientes, con indicativos comentados |
| `referencias.bib` | Bibliografía (Biber, estilo APA) |

---

## Base de datos en Compose

`docker/compose.yml` usa MongoDB 8.0, un usuario de aplicación y el volumen `cyberdefense_mongo_data` con el nombre de proyecto predeterminado. Un primer arranque crea una base nueva. La instalación anterior se conserva aparte en `docker/docker-compose.yml`. Para trasladar cuentas y alertas, haz un respaldo lógico de la base anterior, ensaya la restauración en la nueva versión y valida los datos antes del corte. Conserva el volumen antiguo y las credenciales originales hasta comprobar la restauración.

---

## Estructura del proyecto

```
cyberdefense/
├── ai/                    # Motor de IA: scripts, modelos y datasets
├── backend/               # FastAPI: auth, alertas, hosts, configuración
├── controller/            # Ryu y su imagen con el parche WSGI
├── frontend/              # Dashboard React (login + páginas por rol)
├── latex/                 # Reporte del PI en LaTeX
├── scenarios/             # Escenarios de red (datacenter_sdn.xml, datacenter.xml)
├── contracts/             # Documentación contractual (carta de compromiso)
├── docker/                # Stack Compose y configuración de servicios
├── docs/                  # Guías y manuales (instalación, pasos IPS, VNX host)
├── scripts/               # Aprovisionamiento de attacker/objetivos y helper de laboratorio
├── cyberdefense_manager.sh         # Orquestador del sistema
├── install.sh             # Instalador automático
├── all_versions.sh        # Verificación de versiones
└── structure.sh           # Muestra el árbol del proyecto
```

---

## Solución de problemas

| Síntoma | Qué verificar |
| --- | --- |
| `Can't locate Readonly.pm` al ejecutar VNX | `./install.sh --docker` instala `libreadonly-perl` y comprueba VNX. |
| VNX indica que faltan `qemu-img` o `wmctrl` | Instala `qemu-utils` y `wmctrl` con `sudo apt install -y qemu-utils wmctrl`, y vuelve a ejecutar `./install.sh --docker`. Las versiones nuevas del instalador incluyen estas dependencias. |
| Error de LXC con `ubuntu.common.conf` | El gestor crea la referencia a `common.conf` si el archivo de compatibilidad falta. Si sigue fallando, revisa el rootfs y el error de VNX en Ubuntu. |
| Dashboard sin API o MongoDB no disponible | Revisa `./cyberdefense_manager.sh status` y `./cyberdefense_manager.sh logs-backend`. |
| El detector no está saludable | Comprueba `IPS_INTERFACES` y `./cyberdefense_manager.sh logs-ia`. Las interfaces deben existir en Ubuntu antes de iniciar el detector. |
| OVS no se conecta a Ryu | Verifica que el puerto local `6653` esté libre antes de arrancar y consulta `./cyberdefense_manager.sh logs-ryu`. |

---

## Seguridad del repositorio

Nunca se versionan secretos. Están en `.gitignore`:

```
.engine_key            # clave compartida backend <-> motor IA
backend/.jwt_secret    # secreto de firma de los JWT
backend/venv/          # entornos virtuales
ai/iaenv/
test-ledger/           # ledger de Solana de pruebas
*.csv                  # datasets
```

Las contraseñas de los usuarios nunca se escriben en el código: se solicitan de forma interactiva y solo se almacenan hashes bcrypt.

---

Proyecto de investigación aplicada en ciberseguridad y redes programables — ESPOL, FIEC.
