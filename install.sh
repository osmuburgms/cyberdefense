#!/bin/bash

set -e

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

case "${1:-}" in
    ""|--docker) ;;
    -h|--help)
        echo "Uso: ./install.sh [--docker]"
        echo "Con --docker prepara distribuciones Debian/Ubuntu y derivadas con APT para Docker Compose y VNX/LXC/OVS."
        echo "Sin opciones realiza la instalación local original."
        exit 0
        ;;
    *)
        echo "Uso: ./install.sh [--docker]" >&2
        exit 2
        ;;
esac
if [ "$#" -gt 1 ]; then
    echo "Uso: ./install.sh [--docker]" >&2
    exit 2
fi

# =========================
# VALIDACIÓN DEL PROYECTO
# =========================
echo "========== VALIDANDO PROYECTO =========="

if [ ! -d "$PROJECT_DIR" ]; then
    echo "ERROR: No existe el directorio $PROJECT_DIR"
    echo "Clona el repositorio primero:"
    echo "git clone <repo_url> $PROJECT_DIR"
    exit 1
fi

if [ ! -f "$PROJECT_DIR/structure.sh" ]; then
    echo "ERROR: No parece ser el repositorio correcto"
    exit 1
fi

echo "Directorio del proyecto OK ✅"

# =========================
# FUNCIONES ÚTILES
# =========================
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

detect_debian_family() {
    local ID ID_LIKE UBUNTU_CODENAME VERSION_CODENAME
    local os_id os_like
    . /etc/os-release
    os_id="${ID,,}"
    os_like="${ID_LIKE,,}"

    if [ "$os_id" = ubuntu ] || [ -n "${UBUNTU_CODENAME:-}" ] || [[ " $os_like " == *" ubuntu "* ]]; then
        printf 'ubuntu\n'
    elif [ "$os_id" = debian ] || [[ " $os_like " == *" debian "* ]]; then
        printf 'debian\n'
    else
        return 1
    fi
}

install_if_missing() {
    if ! dpkg -s "$1" >/dev/null 2>&1; then
        echo "Instalando $1..."
        sudo apt install -y "$1"
    else
        echo "$1 ya está instalado"
    fi
}

VNX_CORE_PACKAGES=(
    bridge-utils expect genisoimage graphviz
    libappconfig-perl libdbi-perl liberror-perl libexception-class-perl
    libfile-homedir-perl libio-pty-perl libmath-round-perl libnetaddr-ip-perl
    libnet-ip-perl libnet-ipv6addr-perl libnet-pcap-perl libnet-telnet-perl
    libreadonly-perl libswitch-perl libsys-virt-perl libterm-readline-perl-perl
    libxml-checker-perl libxml-dom-perl libxml-libxml-perl libxml-parser-perl
    libxml-tidy-perl lxc lxc-templates openvswitch-switch pv qemu-utils wmctrl
    uml-utilities vlan lsof libvirt-clients libvirt-daemon-system
)

install_vnx() (
    if sudo vnx -V >/dev/null 2>&1; then
        echo "VNX ya está instalado"
        exit 0
    fi

    local download_dir archive_file
    local -a source_dirs
    download_dir="$(mktemp -d)"
    trap 'rm -r -- "$download_dir"' EXIT

    echo "Instalando VNX..."
    archive_file="${VNX_ARCHIVE:-$download_dir/vnx.tar.gz}"
    if [ -z "${VNX_ARCHIVE:-}" ]; then
        if ! curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --retry-all-errors \
            --connect-timeout 15 --max-time 120 \
            https://vnx.dit.upm.es/vnx/vnx-latest.tgz -o "$archive_file"; then
            echo "No se pudo descargar VNX de la UPM. Puedes indicar un archivo local con VNX_ARCHIVE." >&2
            exit 1
        fi
    fi
    tar -xzf "$archive_file" --no-same-owner -C "$download_dir"
    shopt -s nullglob
    source_dirs=("$download_dir"/vnx-*-*)
    if [ "${#source_dirs[@]}" -ne 1 ] || [ ! -x "${source_dirs[0]}/install_vnx" ]; then
        echo "No se encontró install_vnx en el archivo descargado de la UPM." >&2
        exit 1
    fi

    cd "${source_dirs[0]}"
    sudo ./install_vnx
    sudo vnx -V
)

configure_vnx() {
    if [ ! -f /etc/vnx.conf ]; then
        sudo cp /usr/share/vnx/etc/vnx.conf.sample /etc/vnx.conf
    fi
    sudo sed -i -E \
        -e "s/^( *overlayfs_workdir_option *= *)'no'/\1'yes'/" \
        -e "s/^( *union_type *= *)'aufs'/\1'overlayfs'/" \
        -e "s/^( *lxc_console_cmd *= *).*/\1lxc-attach/" \
        /etc/vnx.conf
}

install_docker_from_repository() {
    local suite architecture repo_family
    repo_family="$(detect_debian_family)" || {
        echo "No se pudo determinar si la distribución usa la base de Ubuntu o Debian." >&2
        return 1
    }
    local ID ID_LIKE UBUNTU_CODENAME DEBIAN_CODENAME VERSION_CODENAME
    . /etc/os-release
    if [ "$repo_family" = ubuntu ]; then
        suite="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
    else
        suite="${DEBIAN_CODENAME:-$VERSION_CODENAME}"
    fi
    if [ -z "$suite" ]; then
        echo "No se pudo determinar la versión base de Debian/Ubuntu para configurar Docker." >&2
        return 1
    fi
    architecture="$(dpkg --print-architecture)"
    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL "https://download.docker.com/linux/$repo_family/gpg" -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc
    sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/$repo_family
Suites: $suite
Components: stable
Architectures: $architecture
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    sudo apt-get update
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker_host() {
    local os_family
    if ! os_family="$(detect_debian_family)"; then
        echo "La preparación con --docker requiere Debian, Ubuntu o una distribución derivada basada en Debian que use APT." >&2
        return 1
    fi
    echo "Distribución basada en $os_family detectada."

    echo "========== DEPENDENCIAS DEL ANFITRIÓN =========="
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends \
        ca-certificates curl wget openssl util-linux iproute2 net-tools \
        tar xz-utils apparmor lxcfs rsync uidmap qemu-system-x86 "${VNX_CORE_PACKAGES[@]}"

    echo "========== DOCKER ENGINE Y COMPOSE =========="
    if ! command_exists docker || ! docker compose version >/dev/null 2>&1 || ! docker buildx version >/dev/null 2>&1; then
        if [ "$(dpkg-query -W -f='${db:Status-Status}' docker.io 2>/dev/null)" = installed ]; then
            sudo apt-get install -y docker-compose-v2 docker-buildx
        else
            install_docker_from_repository
        fi
    fi
    sudo systemctl enable --now docker openvswitch-switch
    docker compose version
    docker buildx version
    if ! docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
        sudo docker info --format '{{.ServerVersion}}' >/dev/null
        echo "El usuario que ejecute cyberdefense_manager.sh necesita acceso al daemon de Docker." >&2
        echo "Si está autorizado para administrar Docker, agrégalo al grupo docker y vuelve a iniciar sesión." >&2
    fi

    echo "========== VNX, LXC Y OPEN VSWITCH =========="
    install_vnx
    configure_vnx
    sudo systemctl enable --now libvirtd.socket
    if ! sudo virsh -c qemu:///system net-info default >/dev/null 2>&1; then
        sudo virsh -c qemu:///system net-define /usr/share/libvirt/networks/default.xml
    fi
    sudo virsh -c qemu:///system net-autostart default
    sudo ovs-vsctl --timeout=5 show >/dev/null

    if ! sudo test -d /usr/share/vnx/filesystems/rootfs_lxc_ubuntu64; then
        echo "El escenario VNX requiere /usr/share/vnx/filesystems/rootfs_lxc_ubuntu64."
        echo "Descarga el rootfs LXC Ubuntu de 64 bits con sudo vnx_download_rootfs"
        echo "desde /usr/share/vnx/filesystems y enlázalo como rootfs_lxc_ubuntu64."
    fi

    echo "Preparación del anfitrión completada."
    echo "Genera la configuración local con ./cyberdefense_manager.sh init-config y revisa docker/.env."
    echo "Construye y levanta los servicios con ./cyberdefense_manager.sh build y ./cyberdefense_manager.sh start."
}

if [ "${1:-}" = "--docker" ]; then
    install_docker_host
    exit 0
fi

echo "========== ACTUALIZANDO SISTEMA =========="
sudo apt update && sudo apt upgrade -y

venv_is_usable() {
    local venv_dir="$1"
    local import_check="$2"
    local actual_path
    [ -x "$venv_dir/bin/python" ] || return 1
    [ -f "$venv_dir/bin/activate" ] || return 1
    actual_path="$(cd "$venv_dir" 2>/dev/null && pwd -P)" || return 1
    grep -Fq "$actual_path" "$venv_dir/bin/activate" || return 1
    "$venv_dir/bin/python" -c "$import_check" >/dev/null 2>&1
}

archive_unusable_venv() {
    local venv_dir="$1"
    local import_check="$2"
    if [ -d "$venv_dir" ] && ! venv_is_usable "$venv_dir" "$import_check"; then
        local backup_path="${venv_dir}.old-home-$(date +%Y%m%d%H%M%S)"
        echo "El entorno $venv_dir no es usable en esta ruta; se conserva en $backup_path"
        mv "$venv_dir" "$backup_path"
    fi
}

# =========================
# DEPENDENCIAS BASE
# =========================
echo "========== DEPENDENCIAS BASE =========="

BASE_PACKAGES=(
    curl wget git unzip software-properties-common
    python3 python3-pip python3-venv
    build-essential net-tools openssh-server
    libssl-dev zlib1g-dev libbz2-dev libreadline-dev
    libsqlite3-dev libffi-dev liblzma-dev libncursesw5-dev
    xz-utils tk-dev nginx tree
)

for pkg in "${BASE_PACKAGES[@]}"; do
    install_if_missing "$pkg"
done

VNX_PACKAGES=(
    "${VNX_CORE_PACKAGES[@]}"
    bash-completion picocom screen tree virt-manager virt-viewer w3m
    qemu-kvm xdotool xfce4-terminal xterm
)

echo "========== VNX DEPENDENCIES =========="

for pkg in "${VNX_PACKAGES[@]}"; do
    install_if_missing "$pkg"
done

# =========================
# OPEN VSWITCH (SDN)
# =========================
echo "========== OPEN VSWITCH =========="
sudo systemctl enable openvswitch-switch || true
sudo systemctl start openvswitch-switch || true

# =========================
# VNX
# =========================
echo "========== VNX =========="

install_vnx

sudo sed -i 's|^#\?security_driver.*|security_driver = "none"|' /etc/libvirt/qemu.conf
sudo sed -i 's|^#\?user.*|user = "root"|' /etc/libvirt/qemu.conf
sudo sed -i 's|^#\?group.*|group = "root"|' /etc/libvirt/qemu.conf

sudo systemctl restart libvirtd 2>/dev/null || sudo systemctl restart libvirt-bin

configure_vnx

if [ ! -L /etc/libvirt/qemu/networks/autostart/default.xml ]; then
    sudo ln -s /etc/libvirt/qemu/networks/default.xml /etc/libvirt/qemu/networks/autostart/
fi

# =========================
# DOCKER
# =========================
echo "========== DOCKER =========="

if ! command_exists docker; then
    echo "Instalando Docker..."
    install_docker_from_repository
else
    echo "Docker ya está instalado"
fi

sudo systemctl enable docker || true
sudo systemctl start docker || true

# =========================
# MONGODB (VIA DOCKER)
# =========================
echo "========== MONGODB =========="
if ! sudo docker ps -a | grep -q mongodb-cyberdefense; then
    echo "Descargando e iniciando contenedor de MongoDB..."
    if sudo docker compose version > /dev/null 2>&1 && [ -f "$PROJECT_DIR/docker/docker-compose.yml" ]; then
        echo "Usando docker/docker-compose.yml"
        sudo docker compose -f "$PROJECT_DIR/docker/docker-compose.yml" up -d
    else
        sudo docker run -d --name mongodb-cyberdefense -p 27017:27017 -v mongo_data:/data/db mongo:latest
        sudo docker update --restart unless-stopped mongodb-cyberdefense
    fi
else
    echo "Contenedor de MongoDB ya existe. Asegurando que esté en ejecución..."
    sudo docker start mongodb-cyberdefense
fi

# =========================
# CAPTURA DE TRÁFICO
# =========================
echo "========== CAPTURA =========="
install_if_missing tcpdump
install_if_missing tshark
install_if_missing wireshark

# =========================
# NODE (NVM)
# =========================
echo "========== NODE =========="

if [ ! -d "$HOME/.nvm" ]; then
    echo "Instalando NVM..."
    curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
fi

export NVM_DIR="$HOME/.nvm"
source "$NVM_DIR/nvm.sh"

if ! command_exists node; then
    nvm install 24
else
    echo "Node ya está instalado: $(node -v)"
fi

# =========================
# SOLANA
# =========================
echo "========== SOLANA =========="

# Forzar la inclusión de la ruta por si se instaló pero no se reconoció en la sesión actual
export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"

if ! command_exists solana; then
    echo "Instalando dependencias base de Solana..."
    sudo apt-get update
    sudo apt-get install -y build-essential pkg-config libudev-dev llvm libclang-dev protobuf-compiler libssl-dev
    
    echo "Instalando Solana CLI Oficial..."
    sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
    
    # Exportar inmediatamente al PATH
    export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"
    
    # Asegurar que esté en el bashrc
    if ! grep -q "solana/install/active_release/bin" ~/.bashrc; then
        echo 'export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"' >> ~/.bashrc
    fi
else
    echo "Solana ya está instalado: $(solana --version)"
fi

# =========================
# PYENV
# =========================
echo "========== PYENV =========="

if [ ! -d "$HOME/.pyenv" ]; then
    echo "Instalando pyenv..."
    curl https://pyenv.run | bash

    echo 'export PYENV_ROOT="$HOME/.pyenv"' >> ~/.bashrc
    echo 'export PATH="$PYENV_ROOT/bin:$PATH"' >> ~/.bashrc
    echo 'eval "$(pyenv init --path)"' >> ~/.bashrc
    echo 'eval "$(pyenv init -)"' >> ~/.bashrc
fi

export PYENV_ROOT="$HOME/.pyenv"
export PATH="$PYENV_ROOT/bin:$PATH"
eval "$(pyenv init --path)"
eval "$(pyenv init -)"

if ! pyenv versions | grep -q "3.10.14"; then
    pyenv install 3.10.14
else
    echo "Python 3.10.14 ya instalado en pyenv"
fi

# =========================
# ESTRUCTURA
# =========================
echo "========== ESTRUCTURA =========="

DIRECTORIES=(backend ai controller frontend contracts docker docs scenarios)

for dir in "${DIRECTORIES[@]}"; do
    if [ ! -d "$PROJECT_DIR/$dir" ]; then
        echo "Creando carpeta: $dir"
        mkdir -p "$PROJECT_DIR/$dir"
    fi
done

# =========================
# RYU
# =========================
echo "========== RYU =========="
cd "$PROJECT_DIR/controller"

export PYENV_ROOT="$HOME/.pyenv"
export PATH="$PYENV_ROOT/bin:$PATH"
PYTHON310_LIB="$PYENV_ROOT/versions/3.10.14/lib"
if [ -d "$PYTHON310_LIB" ]; then
    export LD_LIBRARY_PATH="$PYTHON310_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

archive_unusable_venv "$PROJECT_DIR/controller/venv" 'import ryu'

if [ ! -d "venv" ]; then
    pyenv local 3.10.14
    python -m venv venv
    source venv/bin/activate

    python -m pip install pip==24.0 setuptools==65.5.0 wheel==0.41.2
    python -m pip install ryu --no-build-isolation

    python -m pip uninstall eventlet dnspython -y
    python -m pip install eventlet==0.33.3 dnspython==2.2.1

    echo "Aplicando parche a Ryu..."

    SITE_PACKAGES=$(python -c "import site; print(site.getsitepackages()[0])")
    RYU_WSGI_PATH="$SITE_PACKAGES/ryu/app/wsgi.py"
    PATCH_FILE="$PROJECT_DIR/controller/patch/wsgi.py"

    if [ -f "$PATCH_FILE" ]; then
        if [ -f "$RYU_WSGI_PATH" ]; then
            cp "$RYU_WSGI_PATH" "$RYU_WSGI_PATH.bak"
            rm "$RYU_WSGI_PATH"
        fi
        cp "$PATCH_FILE" "$RYU_WSGI_PATH"
        echo "Parche aplicado correctamente ✅"
    else
        echo "ERROR: No se encontró el parche en $PATCH_FILE"
        exit 1
    fi

    deactivate
else
    echo "Entorno Ryu ya existe"
fi

# =========================
# BACKEND
# =========================
echo "========== BACKEND =========="
cd "$PROJECT_DIR/backend"

archive_unusable_venv "$PROJECT_DIR/backend/venv" 'import fastapi, motor, solana, solders, uvicorn'

if [ ! -d "venv" ]; then
    /usr/bin/python3 -m venv venv
    source venv/bin/activate

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

    deactivate
else
    echo "Backend ya existe"
fi

# =========================
# AI
# =========================
echo "========== AI =========="
cd "$PROJECT_DIR/ai"

archive_unusable_venv "$PROJECT_DIR/ai/iaenv" 'import lightgbm, pandas, scapy'

if [ ! -d "iaenv" ]; then
    /usr/bin/python3 -m venv iaenv
    source iaenv/bin/activate

    python -m pip install -r requirements.txt

    deactivate
else
    echo "Entorno AI ya existe"
fi

# =========================
# FRONTEND
# =========================
echo "========== FRONTEND =========="
cd $PROJECT_DIR/frontend

if [ ! -d "node_modules" ]; then
    npm install
    echo "Dependencias de React instaladas correctamente ✅"
else
    echo "El Frontend ya está inicializado."
fi

# =========================
# ACTUALIZACIONES FINALES
# =========================
echo "========== ACTUALIZACIONES Y LIMPIEZA =========="
echo "Optimizando dependencias del Frontend..."
cd $PROJECT_DIR/frontend
npm audit fix --no-fund --no-audit > /dev/null 2>&1 || true

echo "Limpiando paquetes innecesarios del sistema..."
sudo apt autoremove -y > /dev/null 2>&1

# =========================
# GUÍA POST-INSTALACIÓN (VNX)
# =========================
echo ""
echo "=================================================================="
echo "✅ INSTALACIÓN BASE FINALIZADA CORRECTAMENTE"
echo "=================================================================="
echo "⚠️  ACCIÓN REQUERIDA: INSTALACIÓN MANUAL DE ROOTFS PARA VNX"
echo "Para evitar errores en Pop!_OS 24.04 u otras distribuciones, el "
echo "sistema de archivos (RootFS) debe descargarse de forma manual."
echo ""
echo "Paso 1: Ejecuta la herramienta de descarga de VNX:"
echo "   cd /usr/share/vnx/filesystems"
echo "   sudo vnx_download_rootfs"
echo ""
echo "Paso 2: Selecciona el RootFS que necesites (ej. rootfs_lxc_ubuntu64)"
echo ""
echo "Paso 3: Crea el enlace simbólico para que tu red lo reconozca:"
echo "   sudo ln -snf /usr/share/vnx/filesystems/rootfs_lxc_ubuntu64 /usr/share/vnx/filesystems/rootfs_lxc"
echo "=================================================================="
