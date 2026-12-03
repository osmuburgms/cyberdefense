# CyberDefense SDN

**Ciberdefensa inteligente y adaptativa para la detección de amenazas y mitigación automática en redes programables mediante IA y SDN**

Plataforma de ciberseguridad para centros de datos que integra **detección de intrusiones con aprendizaje automático** y **mitigación automatizada sobre redes programables**, con visualización en tiempo real desde una interfaz web.

Desarrollado como Proyecto Integrador de la Facultad de Ingeniería en Electricidad y Computación (FIEC) — ESPOL.

---

## Arquitectura

```
        Red física / virtual (LXC + Open vSwitch + VNX)
                          │
                 ┌────────▼─────────┐
                 │  Ryu Controller   │  OpenFlow 1.3  (plano de control)
                 └────────┬─────────┘
                          │ reglas de flujo dinámicas
                 ┌────────▼─────────┐
                 │   Open vSwitch   │  (plano de datos)
                 └────────┬─────────┘
                          │
        ┌─────────────────┼─────────────────┐
        │                 │                 │
  ┌─────▼─────┐   ┌───────▼────────┐  ┌─────▼──────┐
  │ Percepción │   │    Análisis    │  │  Control   │
  │  (Scapy)   │──▶│   (LightGBM)   │─▶│ (mitigación)│
  └───────────┘   └───────┬────────┘  └────────────┘
                           │ eventos
                 ┌─────────▼──────────┐
                 │ Backend (FastAPI)  │──▶ MongoDB (alertas, usuarios, config)
                 │      :8001         │──▶ Solana  (registro auditable)
                 └─────────┬──────────┘
                           │  REST + WebSocket
                 ┌─────────▼──────────┐
                 │ Frontend (React)   │  :5173
                 │  dashboard web     │
                 └────────────────────┘
```

| Capa | Tecnología | Ubicación |
|------|-----------|-----------|
| Percepción | Scapy (sniffer en el borde) | `ai/scripts/realtime_detector.py` |
| Análisis | LightGBM (gradient boosting) | `ai/scripts/`, `ai/models/` |
| Control | Ryu + Open vSwitch + VNX | `controller/`, `scenarios/datacenter_sdn.xml` |
| Backend | FastAPI + MongoDB + Solana | `backend/main.py` |
| Presentación | React + Vite + Tailwind + xterm.js | `frontend/` |

---

## Instalación con Docker Compose

En un mismo servidor Ubuntu 26.04, Docker ejecuta React/Nginx, FastAPI, MongoDB, Ryu y un validador local de Solana. El detector comparte el espacio de red del anfitrión para leer las interfaces de captura. VNX, LXC, libvirt y Open vSwitch se instalan en Ubuntu.

```bash
./install.sh --docker
cp -n docker/.env.example docker/.env
./ips_manager.sh build
./ips_manager.sh start
./ips_manager.sh create-users
```

Ejecuta el gestor como tu usuario con acceso a Docker. El gestor pide `sudo` para operar VNX y OVS. El escenario requiere el rootfs indicado en [datacenter_sdn.xml](scenarios/datacenter_sdn.xml). El instalador muestra cómo obtenerlo al final. Si necesitas mantener separada la preparación de la red, `./ips_manager.sh start-core` arranca la aplicación sin VNX y `./ips_manager.sh start-sensor` inicia el detector cuando exista la interfaz de captura configurada.

Abre `http://127.0.0.1:5173`. El navegador usa la API por el mismo origen a través de Nginx. MongoDB queda en la red privada de Compose y OpenFlow y las API locales escuchan en loopback del anfitrión. Para usar el dashboard desde otras PC, publícalo mediante un proxy HTTPS de la red de gestión. Los ajustes del despliegue están en [docker/.env.example](docker/.env.example). Las credenciales se generan una vez en `docker/.runtime/`, con permisos privados. Guarda ese directorio junto con los respaldos de los volúmenes.

### Operación

| Comando | Función |
| --- | --- |
| `./ips_manager.sh config` | Valida la configuración de Compose sin imprimir sus valores. |
| `./ips_manager.sh status` | Muestra estado y salud de los servicios. |
| `./ips_manager.sh stop` | Detiene Compose y conserva los volúmenes. |
| `./ips_manager.sh stop-sdn` | Detiene el detector y apaga el escenario VNX, conservando sus definiciones. |
| `./ips_manager.sh clean-switch` | Retira las reglas de mitigación identificadas con la cookie del IPS. |
| `./ips_manager.sh restart-backend` / `restart-ia` | Reinicia el servicio indicado. |
| `./ips_manager.sh logs-backend` / `logs-ia` / `logs-ryu` | Sigue el registro del servicio indicado. |

El perfil Docker de FastAPI ofrece el dashboard, autenticación, alertas y estado. Las operaciones que requieren acceso a LXC u OVS se administran desde el anfitrión. El detector arranca en modo de observación. En el escenario VNX aislado, `IPS_MITIGATION_ENABLED=true` permite solicitar mitigación a Ryu. El resultado queda registrado como solicitado o fallido según la respuesta del controlador. Para la red física, ajusta la captura y el inventario antes de pasar de observación a mitigación.

### Auditoría local con Solana

El perfil `audit` está activo en la configuración de ejemplo. Construye el validador Agave 3.1.10 para `linux/amd64` con RPC privado, ledger persistente y un [perfil seccomp específico](docker/solana/NOTICE.seccomp) para las llamadas `io_uring` que necesita esa versión. El primer `start` o `start-core` prepara un firmante de pruebas. Si vas a reutilizar un firmante de laboratorio, prepara su ruta antes del primer arranque con `./ips_manager.sh setup-audit /ruta/a/clave.json`. Conserva el firmante y su ledger juntos.

Para activar la auditoría en una instalación previa, establece `SOLANA_ENABLED=true` y `COMPOSE_PROFILES=audit` en `docker/.env` y ejecuta `./ips_manager.sh start-core`. Para operar con la auditoría desactivada, usa `SOLANA_ENABLED=false` y retira `audit` de `COMPOSE_PROFILES`.

### Topología SDN de VNX

`scenarios/datacenter_sdn.xml` define el switch OVS `SDN_Net` y los segmentos virtuales. El gestor conecta el switch al controlador OpenFlow que publica Compose.

| Segmento | VLAN | Subred | Equipos |
| --- | --- | --- | --- |
| Servidores | 10 | `192.168.1.0/24` | `server1`–`server5` |
| Laboratorio 1 | 20 | `192.168.20.0/24` | `lab1pc1`, `lab1pc2` |
| Laboratorio 2 | 30 | `192.168.30.0/24` | `lab2pc1`, `lab2pc2` |

La topología física necesita un puerto espejo o TAP para entregar tráfico al detector y un switch controlable en la ruta del tráfico que se quiera mitigar. Los nombres de interfaz de `docker/.env.example` corresponden a VNX.

---

## Autenticación y roles

El dashboard requiere autenticación. Las cuentas viven en **MongoDB** (`cyberdefense`, colección `users`) con **hash bcrypt**; las contraseñas en claro no se guardan ni se devuelven por la API.

| Rol | Permisos |
|-----|----------|
| `operator` | Lectura del sistema, búsqueda y fijación de amenazas. Acceso a la consola y limpieza del switch en ejecución nativa. |
| `admin` | Permisos de operador, gestión de usuarios y roles, parámetros globales y borrado de registros. |

Roles implementados:

- **JWT HS256** con vigencia de 12 h. Docker Compose usa el secreto persistente `IPS_JWT_SECRET` que recibe del gestor.
- **Clave de motor (`X-API-Key`)** que comparte el detector con el backend y Ryu. Docker Compose la recibe del gestor.
- `POST /api/alerts` y `POST /api/switch-status/clear` aceptan JWT **o** `X-API-Key`.
- En ejecución nativa, la consola WebSocket (`/ws/terminal/{host}`) recibe el token por query `?token=`.
- Gestión de usuarios y configuración global protegidas en el backend (`403`), no solo ocultas en la interfaz.

> Cambia la contraseña del administrador en el primer ingreso: *Configuración → Mi cuenta*.

### Notificaciones por correo

El backend envía alertas al correo registrado de cada cuenta **activa** con rol `operator` o `admin`. El administrador asigna las direcciones en *Usuarios*; los correos duplicados se deduplican y se puede definir un umbral mínimo de severidad.

El relay SMTP y sus credenciales se configuran localmente en `backend/.env` a partir de `backend/.env.example`. La carta de compromiso asigna al cliente la provisión del relay y de sus destinatarios autorizados. No guardes estas credenciales en MongoDB ni en el frontend. Tras completar la configuración, reinicia el backend.

Desde *Usuarios* se puede enviar una prueba a una cuenta seleccionada. La prueba usa datos sintéticos identificados como **PRUEBA SIMULADA**; no inserta una alerta, no genera tráfico y no modifica la red.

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
| POST | `/api/notifications/email/test` | admin · cuerpo: `{"username":"..."}` |
| GET / PUT | `/api/config` | GET: todos · PUT: admin |
| GET | `/api/alerts`, `/api/alerts/count` | JWT |
| POST | `/api/alerts` | JWT o `X-API-Key` |
| DELETE | `/api/alerts`, `/api/alerts/{id}` | admin |
| GET | `/api/hosts`, `/api/hosts/{host}/ping` | JWT |
| POST | `/api/hosts/exec` | JWT |
| GET | `/api/switch-status` | JWT |
| POST | `/api/switch/clean` | JWT, ejecución nativa |
| POST | `/api/switch-status/clear` | JWT o `X-API-Key` |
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
| `validar_modelo_1_2M.py` | Verificación del modelo experimental (⚠️ clasifica todo como benigno) |
| `monitor_flujos.py` | Monitoreo y conteo de flujos |
| `generate_dataset.py` | Generación de dataset sintético |
| `infer_lightgbm.py`, `infer_if.py` | Inferencia puntual sobre capturas |

El modelo en uso se puede cambiar con las variables `IPS_MODEL` e `IPS_ENCODER`.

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
├── ips_manager.sh         # Orquestador del sistema
├── install.sh             # Instalador automático
├── all_versions.sh        # Verificación de versiones
└── structure.sh           # Muestra el árbol del proyecto
```

---

## Solución de problemas

| Síntoma | Qué verificar |
| --- | --- |
| `Can't locate Readonly.pm` al ejecutar VNX | `./install.sh --docker` instala `libreadonly-perl` y comprueba VNX. |
| Error de LXC con `ubuntu.common.conf` | El gestor crea la referencia a `common.conf` si el archivo de compatibilidad falta. Si sigue fallando, revisa el rootfs y el error de VNX en Ubuntu. |
| Dashboard sin API o MongoDB no disponible | Revisa `./ips_manager.sh status` y `./ips_manager.sh logs-backend`. |
| El detector no está saludable | Comprueba `IPS_INTERFACES` y `./ips_manager.sh logs-ia`. Las interfaces deben existir en Ubuntu antes de iniciar el detector. |
| OVS no se conecta a Ryu | Verifica que el puerto local `6653` esté libre antes de arrancar y consulta `./ips_manager.sh logs-ryu`. |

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
