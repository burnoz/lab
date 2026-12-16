#!/bin/bash
# ==============================================================================
# lab-config.sh - Configuración central del laboratorio
# ==============================================================================
# Este archivo centraliza las IPs, hostnames y credenciales del lab.
# EDITEN estos valores con los datos reales antes de usar los runbooks.
#
# Uso: source lab-config.sh
# ==============================================================================

# ---------- DISPOSITIVOS DE RED ----------
# Reemplazar <IP_X> con las IPs reales cuando el laboratorio esté entregado

export LAB_SWITCH_IP=""          # Ej: 10.10.1.2    - cybersw1001
export LAB_ROUTER_IP=""          # Ej: 10.10.1.1    - cyberrt1001
export LAB_FIREWALL_IP=""      # Ej: 10.10.0.1    - cyberfw1001
export LAB_DEBIAN_SERVERS=(
	"debian:"
	)
export LAB_SWITCH_HOSTNAME="cybersw1001"
export LAB_ROUTER_HOSTNAME="cyberrt1001"
export LAB_FIREWALL_HOSTNAME="cyberfw1001"

# ---------- REDES ----------
# Rango de la red interna del laboratorio (en notación CIDR)
export LAB_NETWORK="10.10.30.0/24"          # Ej: 10.10.1.0/24
export LAB_GATEWAY="10.10.30.1"              # Normalmente es la IP del router

# Interfaz de red de la máquina de prueba (Linux o Mac)
# En Linux suele ser eth0, ens33, enp0s3. En Mac suele ser en0.
export LAB_INTERFACE="eth0"           # Ej: eth0  o  en0

# ---------- CREDENCIALES DE PRUEBA ----------
# Estas credenciales las DEFINIRÁN ustedes al implementar los servicios
# de autenticación. Los ataques de fuerza bruta las usarán como objetivo.

export LAB_TEST_USER="admin"                # Usuario de prueba a atacar
export LAB_SNMP_COMMUNITY="public"          # Community string SNMP inicial

# ---------- DIRECTORIOS ----------
export LAB_LOG_DIR="./logs"
export LAB_LOOT_DIR="./loot"                # Salida de capturas, hashes, etc.

mkdir -p "$LAB_LOG_DIR" "$LAB_LOOT_DIR" 2>/dev/null

# ---------- FUNCIONES AUXILIARES (utilizadas por todos los scripts) ----------

# Detecta el sistema operativo
detect_os() {
    if [[ "$OSTYPE" == "darwin"* ]]; then
        echo "macos"
    elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
        echo "linux"
    else
        echo "unknown"
    fi
}

# Imprime mensaje informativo (azul)
info() { echo -e "\033[1;34m[i]\033[0m $1"; }

# Imprime mensaje de éxito (verde)
ok() { echo -e "\033[1;32m[+]\033[0m $1"; }

# Imprime advertencia (amarillo)
warn() { echo -e "\033[1;33m[!]\033[0m $1"; }

# Imprime error (rojo)
err() { echo -e "\033[1;31m[-]\033[0m $1"; }

# Imprime un encabezado de sección
section() {
    echo ""
    echo -e "\033[1;36m═══════════════════════════════════════════════════════════════\033[0m"
    echo -e "\033[1;36m  $1\033[0m"
    echo -e "\033[1;36m═══════════════════════════════════════════════════════════════\033[0m"
}

# Verifica si un comando existe, si no, intenta instalarlo
require_tool() {
    local tool="$1"
    local pkg="${2:-$1}"  # Si no se pasa paquete, usar mismo nombre del comando

    if command -v "$tool" &>/dev/null; then
        return 0
    fi

    warn "La herramienta '$tool' no está instalada. Intentando instalar..."

    local os
    os=$(detect_os)

    if [[ "$os" == "linux" ]]; then
        sudo apt-get update -qq && sudo apt-get install -y "$pkg"
    elif [[ "$os" == "macos" ]]; then
        if ! command -v brew &>/dev/null; then
            err "Homebrew no está instalado. Instálalo desde https://brew.sh"
            return 1
        fi
        brew install "$pkg"
    else
        err "Sistema operativo no soportado para instalación automática."
        return 1
    fi
}

# Valida que las variables críticas estén configuradas
validate_config() {
    local missing=0
    for var in LAB_SWITCH_IP LAB_ROUTER_IP LAB_FIREWALL_IP LAB_NETWORK LAB_INTERFACE; do
        if [[ "${!var}" == *"<"*">"* ]] || [[ -z "${!var}" ]]; then
            err "Variable $var no está configurada. Edita lab-config.sh"
            missing=1
        fi
    done
    if [[ $missing -eq 1 ]]; then
        err "Configuración incompleta. Abortando."
        return 1
    fi
    return 0
}

# Verifica si se está corriendo como root/sudo
require_root() {
    if [[ $EUID -ne 0 ]]; then
        err "Este script requiere privilegios de root. Ejecuta con: sudo $0"
        exit 1
    fi
}

ok "Configuración del laboratorio cargada."
info "Switch:   $LAB_SWITCH_HOSTNAME ($LAB_SWITCH_IP)"
info "Router:   $LAB_ROUTER_HOSTNAME ($LAB_ROUTER_IP)"
info "Firewall: $LAB_FIREWALL_HOSTNAME ($LAB_FIREWALL_IP)"
