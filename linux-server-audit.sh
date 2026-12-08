#!/bin/bash
# ==============================================================================
# linux-hardening-audit.sh — AUDITORÍA DE HARDENING (LINUX SERVER)
# ==============================================================================
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$SCRIPT_DIR/logs"
LOOT_DIR="$SCRIPT_DIR/loot"
mkdir -p "$LOG_DIR" "$LOOT_DIR"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
LOG_FILE="$LOG_DIR/linux-hardening-$TIMESTAMP.log"
exec > >(tee -a "$LOG_FILE") 2>&1

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

section() { echo -e "\n${BLUE}═════════════════════════════════════════════════════════════${NC}"; echo -e "${BLUE}$1${NC}"; echo -e "${BLUE}═════════════════════════════════════════════════════════════${NC}"; }
info()    { echo -e "${BLUE}[*]${NC} $1"; }
ok()      { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
err()     { echo -e "${RED}[-]${NC} $1"; }

# ------------------------------------------------------------------------------
# PASO 0: Verificar dependencias locales
# ------------------------------------------------------------------------------
section "Paso 0: Verificación de herramientas locales"
if ! command -v ssh &>/dev/null; then
    err "El cliente 'ssh' no está instalado."
    exit 1
fi
ok "Cliente SSH disponible."

# ------------------------------------------------------------------------------
# PASO 1: Datos de conexión del servidor
# ------------------------------------------------------------------------------
section "Paso 1: Configuración de conexión"

read -p "IP o Hostname del servidor Linux: " TARGET_HOST
read -p "Puerto SSH [22]: " SSH_PORT
SSH_PORT=${SSH_PORT:-22}
read -p "Usuario SSH: " SSH_USER
read -p "Ruta a llave privada SSH (deja vacío para usar password): " SSH_KEY

SSH_OPTS=(-p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)

if [[ -n "$SSH_KEY" ]]; then
    if [[ ! -f "$SSH_KEY" ]]; then
        err "No se encontró la llave privada en: $SSH_KEY"
        exit 1
    fi
    run_remote() {
        ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" "$SSH_USER@$TARGET_HOST" "$1" 2>/dev/null
    }
else
    if ! command -v sshpass &>/dev/null; then
        err "Se requiere 'sshpass' para autenticación con password (o usa una llave SSH)."
        exit 1
    fi
    read -sp "Password SSH: " SSH_PASS
    echo ""
    run_remote() {
        sshpass -p "$SSH_PASS" ssh "${SSH_OPTS[@]}" "$SSH_USER@$TARGET_HOST" "$1" 2>/dev/null
    }
fi

# ------------------------------------------------------------------------------
# PASO 2: Recolección de configuración (1 sola sesión SSH)
# ------------------------------------------------------------------------------
section "Paso 2: Ejecutando auditoría en $TARGET_HOST"

REPORT="$LOOT_DIR/hardening-linux-${TARGET_HOST//./_}.txt"
info "Conectando y recolectando estado de seguridad..."

SYS_DATA=$(run_remote '
    echo "===HOSTNAME==="
    hostname
    echo "===SSHD==="
    sudo -n sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
    echo "===FW==="
    sudo -n ufw status 2>/dev/null || firewall-cmd --state 2>/dev/null || sudo -n nft list ruleset 2>/dev/null | head -n 5
    echo "===F2B==="
    systemctl is-active fail2ban 2>/dev/null || systemctl is-active sshguard 2>/dev/null || echo "inactive"
    echo "===UID0==="
    awk -F: "(\$3 == 0) {print \$1}" /etc/passwd
    echo "===EMPTYPWD==="
    sudo -n awk -F: "(\$2 == \"\") {print \$1}" /etc/shadow 2>/dev/null || echo "NO_SUDO"
    echo "===NTP==="
    timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "unknown"
    echo "===UPDATES==="
    systemctl is-enabled unattended-upgrades 2>/dev/null || systemctl is-enabled dnf-automatic.timer 2>/dev/null || echo "disabled"
    echo "===LOG==="
    grep -rhE "^[^#].*@@?[0-9a-zA-Z]" /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
')

if [[ -z "$SYS_DATA" ]]; then
    err "No se pudo conectar o extraer datos de $TARGET_HOST. Verifica IP, puerto, credenciales o red."
    exit 1
fi

REMOTE_HOST=$(echo "$SYS_DATA" | sed -n '/===HOSTNAME===/,/===SSHD===/p' | grep -v "===" | tr -d '[:space:]')
REMOTE_HOST=${REMOTE_HOST:-$TARGET_HOST}

{
    echo "Auditoría de Servidor Linux: $REMOTE_HOST ($TARGET_HOST)"
    echo "Fecha: $(date)"
    echo "============================================================"
    echo ""
} > "$REPORT"

# ------------------------------------------------------------------------------
# PASO 3: Evaluación de controles (10 checks)
# ------------------------------------------------------------------------------
SSHD_BLOCK=$(echo "$SYS_DATA" | sed -n '/===SSHD===/,/===FW===/p')
FW_BLOCK=$(echo "$SYS_DATA" | sed -n '/===FW===/,/===F2B===/p')
F2B_BLOCK=$(echo "$SYS_DATA" | sed -n '/===F2B===/,/===UID0===/p')
UID0_BLOCK=$(echo "$SYS_DATA" | sed -n '/===UID0===/,/===EMPTYPWD===/p' | grep -v "===")
EMPTYPWD_BLOCK=$(echo "$SYS_DATA" | sed -n '/===EMPTYPWD===/,/===NTP===/p' | grep -v "===")
NTP_BLOCK=$(echo "$SYS_DATA" | sed -n '/===NTP===/,/===UPDATES===/p' | grep -v "===")
UPDATES_BLOCK=$(echo "$SYS_DATA" | sed -n '/===UPDATES===/,/===LOG===/p' | grep -v "===")
LOG_BLOCK=$(echo "$SYS_DATA" | sed -n '/===LOG===/,$p' | grep -v "===")

# [1] Root SSH Login
if echo "$SSHD_BLOCK" | grep -qiE "^\s*permitrootlogin\s+no"; then
    ok "[PASS] SSH: Login directo como root deshabilitado"
    echo "[PASS] SSH PermitRootLogin = no" >> "$REPORT"
else
    err "[FAIL] SSH: PermitRootLogin habilitado o en modo permisivo"
    echo "[FAIL] SSH PermitRootLogin no está en 'no'" >> "$REPORT"
fi

# [2] SSH Password Authentication
if echo "$SSHD_BLOCK" | grep -qiE "^\s*passwordauthentication\s+no"; then
    ok "[PASS] SSH: Autenticación por password deshabilitada (solo llaves)"
    echo "[PASS] SSH PasswordAuthentication = no" >> "$REPORT"
else
    warn "[WARN] SSH: Autenticación por password habilitada (recomendado: solo llaves SSH)"
    echo "[WARN] SSH PasswordAuthentication habilitado" >> "$REPORT"
fi

# [3] SSH Idle Timeout
if echo "$SSHD_BLOCK" | grep -qiE "^\s*clientaliveinterval\s+[1-9][0-9]*"; then
    ok "[PASS] SSH: Timeout de inactividad (ClientAliveInterval) configurado"
    echo "[PASS] SSH ClientAliveInterval configurado" >> "$REPORT"
else
    err "[FAIL] SSH: Sin timeout de sesión inactiva"
    echo "[FAIL] SSH sin ClientAliveInterval" >> "$REPORT"
fi

# [4] Host Firewall
if echo "$FW_BLOCK" | grep -qiE "Status: active|running|table inet|chain input"; then
    ok "[PASS] Firewall: Firewall local activo"
    echo "[PASS] Firewall host activo" >> "$REPORT"
else
    err "[FAIL] Firewall: Firewall local inactivo o sin reglas detectadas"
    echo "[FAIL] Firewall host inactivo" >> "$REPORT"
fi

# [5] Brute-Force Protection
if echo "$F2B_BLOCK" | grep -q "^active$"; then
    ok "[PASS] Intrusion Prevention: Fail2ban / SSHGuard activo"
    echo "[PASS] Protección brute-force (Fail2ban/SSHGuard) activa" >> "$REPORT"
else
    warn "[WARN] Intrusion Prevention: Fail2ban / SSHGuard no detectado"
    echo "[WARN] Sin Fail2ban/SSHGuard activo" >> "$REPORT"
fi

# [6] Extra UID 0 Accounts
UID0_CLEAN=$(echo "$UID0_BLOCK" | xargs)
if [[ "$UID0_CLEAN" == "root" ]]; then
    ok "[PASS] Cuentas: Únicamente 'root' posee UID 0"
    echo "[PASS] Solo root tiene UID 0" >> "$REPORT"
else
    err "[FAIL] Cuentas: Múltiples usuarios con privilegios UID 0 ($UID0_CLEAN)"
    echo "[FAIL] Múltiples cuentas con UID 0: $UID0_CLEAN" >> "$REPORT"
fi

# [7] Empty Passwords in /etc/shadow
if echo "$EMPTYPWD_BLOCK" | grep -q "NO_SUDO"; then
    warn "[WARN] Passwords: No se pudo leer /etc/shadow (requiere sudo sin password)"
    echo "[WARN] No se verificó /etc/shadow por falta de permisos sudo" >> "$REPORT"
elif [[ -z "$(echo "$EMPTYPWD_BLOCK" | xargs)" ]]; then
    ok "[PASS] Passwords: No existen cuentas con contraseña vacía"
    echo "[PASS] Sin contraseñas vacías en /etc/shadow" >> "$REPORT"
else
    err "[FAIL] Passwords: Cuentas con contraseña vacía detectadas ($EMPTYPWD_BLOCK)"
    echo "[FAIL] Cuentas sin password: $EMPTYPWD_BLOCK" >> "$REPORT"
fi

# [8] NTP Time Sync
if echo "$NTP_BLOCK" | grep -q "^yes$"; then
    ok "[PASS] Tiempo: Sincronización NTP activa"
    echo "[PASS] NTP sincronizado" >> "$REPORT"
else
    err "[FAIL] Tiempo: Reloj no sincronizado vía NTP"
    echo "[FAIL] NTP no sincronizado" >> "$REPORT"
fi

# [9] Unattended Security Updates
if echo "$UPDATES_BLOCK" | grep -q "^enabled$"; then
    ok "[PASS] Parches: Actualizaciones automáticas de seguridad habilitadas"
    echo "[PASS] Actualizaciones automáticas habilitadas" >> "$REPORT"
else
    warn "[WARN] Parches: Actualizaciones automáticas no habilitadas"
    echo "[WARN] Actualizaciones automáticas deshabilitadas" >> "$REPORT"
fi

# [10] Remote Syslog Forwarding
if [[ -n "$(echo "$LOG_BLOCK" | xargs)" ]]; then
    ok "[PASS] Logging: Reenvío de logs (rsyslog) configurado"
    echo "[PASS] Syslog remoto configurado" >> "$REPORT"
else
    warn "[WARN] Logging: Sin reenvío de logs a servidor remoto (normal en home lab)"
    echo "[WARN] Sin syslog remoto" >> "$REPORT"
fi

# ------------------------------------------------------------------------------
# PASO 4: Resumen Ejecutivo
# ------------------------------------------------------------------------------
section "Paso 4: Resumen Ejecutivo"

TOTAL_PASS=$(grep -c "\[PASS\]" "$REPORT" || true)
TOTAL_FAIL=$(grep -c "\[FAIL\]" "$REPORT" || true)
TOTAL_WARN=$(grep -c "\[WARN\]" "$REPORT" || true)

{
    echo ""
    echo "────────────────────────────────────────────────────────────"
    echo "RESUMEN EJECUTIVO ($REMOTE_HOST)"
    echo "  ✓ PASS:  $TOTAL_PASS"
    echo "  ✗ FAIL:  $TOTAL_FAIL"
    echo "  ⚠ WARN:  $TOTAL_WARN"
    echo "────────────────────────────────────────────────────────────"
} >> "$REPORT"

echo -e "  ${GREEN}✓ PASS:${NC}  $TOTAL_PASS"
echo -e "  ${RED}✗ FAIL:${NC}  $TOTAL_FAIL"
echo -e "  ${YELLOW}⚠ WARN:${NC}  $TOTAL_WARN"
echo ""
info "Reporte individual guardado en: $REPORT"
info "Log completo guardado en: $LOG_FILE"
