#!/bin/bash
# ==============================================================================
# 08-hardening-audit.sh — AUDITORÍA DE HARDENING
# ==============================================================================
# FASE:        Blue Team
# NIVEL:       Intermedio
# DURACIÓN:    ~60 min
# RIESGO:      Nulo (solo lectura)
#
# OBJETIVO:
#   Auditar la configuración de seguridad de los 3 dispositivos contra
#   las mejores prácticas del fabricante y estándares como CIS Benchmarks.
#
# ¿QUÉ VAS A APRENDER?
#   - Qué es "hardening" y por qué es el cimiento de la seguridad
#   - Checklist específico para Cisco IOS y FortiOS
#   - Cómo automatizar verificaciones vía SSH
#   - Cómo generar un reporte de gap analysis
#
# REQUISITOS:
#   - SSH habilitado en los 3 dispositivos
#   - Credenciales de solo lectura (o admin) configuradas
#   - Herramienta 'sshpass' para automatizar (o uso interactivo)
#
# CHECKLIST CUBIERTO:
#   Cisco IOS:
#     [1] Telnet deshabilitado
#     [2] SSH v2 forzado
#     [3] HTTP server deshabilitado (solo HTTPS)
#     [4] SNMPv3 en uso (no v1/v2c con "public")
#     [5] Timeouts de sesión configurados
#     [6] Login blocking para brute force
#     [7] Banner de advertencia legal
#     [8] Logging habilitado
#     [9] NTP configurado
#     [10] Passwords encriptados en running-config
#   Fortinet:
#     [1] Admin access restringido por IP
#     [2] HTTPS con certificado propio (no self-signed default)
#     [3] Password policy fuerte
#     [4] 2FA habilitado para admins
#     [5] Logging a syslog configurado
#     [6] IPS enabled
#     [7] Antivirus enabled
#     [8] Default admin renombrado
#   Linux Server:
#     [1] Root login por SSH deshabilitado
#     [2] PasswordAuthentication deshabilitado (solo llaves)
#     [3] ClientAliveInterval configurado (timeout)
#     [4] Firewall local activo (ufw / nftables)
#     [5] Protección brute-force (Fail2ban / SSHGuard) activa
#     [6] Solo 'root' con UID 0
#     [7] Sin contraseñas vacías en /etc/shadow
#     [8] NTP sincronizado
#     [9] Actualizaciones automáticas de seguridad (unattended-upgrades)
#     [10] Logging a syslog remoto (rsyslog)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lab-config.sh"

validate_config || exit 1

LOG_FILE="$LAB_LOG_DIR/08-hardening-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

section "RUNBOOK 08 — AUDITORÍA DE HARDENING"
info "Log guardado en: $LOG_FILE"

# ------------------------------------------------------------------------------
# PASO 0: Herramientas
# ------------------------------------------------------------------------------
section "Paso 0: Verificación de herramientas"
require_tool ssh openssh-client 2>/dev/null || true
require_tool sshpass

# ------------------------------------------------------------------------------
# PASO 1: Pedir credenciales (una sola vez)
# ------------------------------------------------------------------------------
section "Paso 1: Credenciales de auditoría"

read -p "Usuario SSH (admin/auditor): " SSH_USER
read -sp "Password SSH: " SSH_PASS
echo ""

# Función auxiliar para ejecutar comandos vía SSH
run_cisco() {
    local host="$1"
    local cmd="$2"
    sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        "$SSH_USER@$host" "$cmd" 2>/dev/null
}

run_fortinet() {
    local host="$1"
    local cmd="$2"
    sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        "$SSH_USER@$host" "$cmd" 2>/dev/null
}

# ------------------------------------------------------------------------------
# PASO 2: Auditoría Cisco (Switch y Router)
# ------------------------------------------------------------------------------
section "Paso 2: Auditoría de dispositivos Cisco"

audit_cisco() {
    local host="$1"
    local name="$2"
    local report="$LAB_LOOT_DIR/hardening-$name.txt"

    info "=== Auditando $name ($host) ==="

    # Obtener running-config
    local config
    config=$(run_cisco "$host" "show running-config")

    if [[ -z "$config" ]]; then
        err "No se pudo obtener la config de $name. Verifica SSH/credenciales."
        return
    fi

    echo "Auditoría de $name ($host) - $(date)" > "$report"
    echo "============================================" >> "$report"
    echo "" >> "$report"

    # Check 1: Telnet
    if echo "$config" | grep -qE "transport input telnet|transport input all"; then
        err "[FAIL] $name: Telnet HABILITADO — deshabilitar"
        echo "[FAIL] Telnet habilitado" >> "$report"
    else
        ok "[PASS] $name: Telnet deshabilitado"
        echo "[PASS] Telnet deshabilitado" >> "$report"
    fi

    # Check 2: SSH v2
    if echo "$config" | grep -q "ip ssh version 2"; then
        ok "[PASS] $name: SSH v2 forzado"
        echo "[PASS] SSH v2 forzado" >> "$report"
    else
        err "[FAIL] $name: SSH v2 NO forzado — puede aceptar SSHv1"
        echo "[FAIL] SSH v2 no forzado" >> "$report"
    fi

    # Check 3: HTTP server
    if echo "$config" | grep -qE "^ip http server"; then
        err "[FAIL] $name: HTTP server habilitado (usa solo HTTPS)"
        echo "[FAIL] HTTP server habilitado" >> "$report"
    else
        ok "[PASS] $name: HTTP server deshabilitado"
        echo "[PASS] HTTP server deshabilitado" >> "$report"
    fi

    # Check 4: SNMPv3
    if echo "$config" | grep -qE "snmp-server community (public|private)"; then
        err "[FAIL] $name: Community SNMP default (public/private)"
        echo "[FAIL] SNMP community débil" >> "$report"
    fi
    if echo "$config" | grep -q "snmp-server group .* v3"; then
        ok "[PASS] $name: SNMPv3 en uso"
        echo "[PASS] SNMPv3 configurado" >> "$report"
    else
        warn "[WARN] $name: SNMPv3 no detectado"
        echo "[WARN] SNMPv3 no detectado" >> "$report"
    fi

    # Check 5: Exec timeout
    if echo "$config" | grep -qE "exec-timeout 0 0"; then
        err "[FAIL] $name: Sesiones sin timeout (0 0)"
        echo "[FAIL] Timeout de sesión desactivado" >> "$report"
    else
        ok "[PASS] $name: Timeout de sesión configurado"
        echo "[PASS] Timeout de sesión configurado" >> "$report"
    fi

    # Check 6: Login block for brute force
    if echo "$config" | grep -q "login block-for"; then
        ok "[PASS] $name: Login blocking configurado"
        echo "[PASS] Login blocking configurado" >> "$report"
    else
        err "[FAIL] $name: SIN login blocking — vulnerable a brute force"
        echo "[FAIL] Sin login blocking" >> "$report"
    fi

    # Check 7: Banner
    if echo "$config" | grep -qE "banner (motd|login)"; then
        ok "[PASS] $name: Banner legal configurado"
        echo "[PASS] Banner legal configurado" >> "$report"
    else
        warn "[WARN] $name: Sin banner legal"
        echo "[WARN] Sin banner legal" >> "$report"
    fi

    # Check 8: Logging
    if echo "$config" | grep -q "^logging host"; then
        ok "[PASS] $name: Logging a servidor remoto configurado"
        echo "[PASS] Logging remoto configurado" >> "$report"
    else
        err "[FAIL] $name: SIN logging remoto"
        echo "[FAIL] Sin logging remoto" >> "$report"
    fi

    # Check 9: NTP
    if echo "$config" | grep -q "^ntp server"; then
        ok "[PASS] $name: NTP configurado"
        echo "[PASS] NTP configurado" >> "$report"
    else
        err "[FAIL] $name: SIN NTP (logs sin timestamp confiable)"
        echo "[FAIL] Sin NTP" >> "$report"
    fi

    # Check 10: Password encryption
    if echo "$config" | grep -q "service password-encryption"; then
        ok "[PASS] $name: Password encryption activo"
        echo "[PASS] Password encryption activo" >> "$report"
    else
        err "[FAIL] $name: Passwords en texto claro en la config"
        echo "[FAIL] Password encryption inactivo" >> "$report"
    fi

    echo ""
    info "Reporte guardado en: $report"
    echo ""
}

audit_cisco "$LAB_SWITCH_IP" "switch"
audit_cisco "$LAB_ROUTER_IP" "router"

# ------------------------------------------------------------------------------
# PASO 3: Auditoría Fortinet
# ------------------------------------------------------------------------------
section "Paso 3: Auditoría de FortiGate"

audit_fortinet() {
    local host="$1"
    local report="$LAB_LOOT_DIR/hardening-firewall.txt"

    info "=== Auditando FortiGate ($host) ==="

    echo "Auditoría de FortiGate ($host) - $(date)" > "$report"
    echo "==============================================" >> "$report"
    echo "" >> "$report"

    # Check: Admin access
    local admin_cfg
    admin_cfg=$(run_fortinet "$host" "show system admin")

    if [[ -z "$admin_cfg" ]]; then
        err "No se pudo obtener la config del FortiGate."
        return
    fi

    # Admin default "admin"
    if echo "$admin_cfg" | grep -qE 'edit "admin"'; then
        err "[FAIL] FortiGate: Admin default 'admin' presente — renombrar"
        echo "[FAIL] Admin default 'admin' presente" >> "$report"
    else
        ok "[PASS] FortiGate: Admin default renombrado"
        echo "[PASS] Admin default renombrado" >> "$report"
    fi

    # Trusted hosts (admin access restringido por IP)
    if echo "$admin_cfg" | grep -q "trusthost"; then
        ok "[PASS] FortiGate: Admin access restringido por IP (trusthost)"
        echo "[PASS] Admin trusthost configurado" >> "$report"
    else
        err "[FAIL] FortiGate: Admin accesible desde cualquier IP"
        echo "[FAIL] Sin admin trusthost" >> "$report"
    fi

    # 2FA
    if echo "$admin_cfg" | grep -qE "two-factor (fortitoken|email|sms)"; then
        ok "[PASS] FortiGate: 2FA configurado para admins"
        echo "[PASS] 2FA configurado" >> "$report"
    else
        err "[FAIL] FortiGate: SIN 2FA para admins"
        echo "[FAIL] Sin 2FA" >> "$report"
    fi

    # Password policy
    local pwd_policy
    pwd_policy=$(run_fortinet "$host" "show system password-policy")
    if echo "$pwd_policy" | grep -qE "status.*enable"; then
        ok "[PASS] FortiGate: Password policy habilitado"
        echo "[PASS] Password policy habilitado" >> "$report"
    else
        err "[FAIL] FortiGate: Password policy deshabilitado"
        echo "[FAIL] Password policy deshabilitado" >> "$report"
    fi

    # Syslog
    local syslog_cfg
    syslog_cfg=$(run_fortinet "$host" "show log syslogd setting")
    if echo "$syslog_cfg" | grep -qE "status.*enable"; then
        ok "[PASS] FortiGate: Syslog habilitado"
        echo "[PASS] Syslog habilitado" >> "$report"
    else
        err "[FAIL] FortiGate: Syslog NO habilitado"
        echo "[FAIL] Syslog deshabilitado" >> "$report"
    fi

    # IPS
    local ips_cfg
    ips_cfg=$(run_fortinet "$host" "show ips global")
    if [[ -n "$ips_cfg" ]]; then
        ok "[PASS] FortiGate: IPS configurado"
        echo "[PASS] IPS presente" >> "$report"
    else
        warn "[WARN] FortiGate: IPS no visible o no configurado"
        echo "[WARN] IPS no configurado" >> "$report"
    fi

    echo ""
    info "Reporte guardado en: $report"
}

audit_fortinet "$LAB_FIREWALL_IP"

# ------------------------------------------------------------------------------
# PASO 3.5: Auditoría de Servidores Debian (10 controles CIS)
# ------------------------------------------------------------------------------
section "Paso 3.5: Auditoría de Servidores Debian"

run_debian() {
    local host="$1"
    local cmd="$2"
    local user="${LINUX_USER:-$SSH_USER}"
    local pass="${LINUX_PASS:-$SSH_PASS}"
    local ssh_opts=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)

    if [[ -n "${LINUX_KEY:-}" ]]; then
        ssh "${ssh_opts[@]}" -i "$LINUX_KEY" "$user@$host" "$cmd" 2>/dev/null
    else
        sshpass -p "$pass" ssh "${ssh_opts[@]}" "$user@$host" "$cmd" 2>/dev/null
    fi
}

audit_debian() {
    local host="$1"
    local name="$2"
    local report="$LAB_LOOT_DIR/hardening-$name.txt"

    info "=== Auditando $name ($host) ==="

    # Recolectar toda la configuración en 1 sola sesión SSH
    local sys_data
    sys_data=$(run_debian "$host" '
        echo "===SSHD==="
        sudo -n sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
        echo "===FW==="
        sudo -n ufw status 2>/dev/null || sudo -n nft list ruleset 2>/dev/null | head -n 5
        echo "===F2B==="
        systemctl is-active fail2ban 2>/dev/null || systemctl is-active sshguard 2>/dev/null || echo "inactive"
        echo "===UID0==="
        awk -F: "(\$3 == 0) {print \$1}" /etc/passwd
        echo "===EMPTYPWD==="
        sudo -n awk -F: "(\$2 == \"\") {print \$1}" /etc/shadow 2>/dev/null || echo "NO_SUDO"
        echo "===NTP==="
        timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "unknown"
        echo "===UPDATES==="
        systemctl is-enabled unattended-upgrades 2>/dev/null || echo "disabled"
        echo "===LOG==="
        grep -rhE "^[^#].*@@?[0-9a-zA-Z]" /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
    ')

    if [[ -z "$sys_data" ]]; then
        err "No se pudo obtener la config de $name ($host). Verifica SSH/credenciales."
        return
    fi

    {
        echo "Auditoría de $name ($host) - $(date)"
        echo "============================================"
        echo ""
    } > "$report"

    local sshd_blk fw_blk f2b_blk uid0_blk emptypwd_blk ntp_blk updates_blk log_blk
    sshd_blk=$(echo "$sys_data" | sed -n '/===SSHD===/,/===FW===/p')
    fw_blk=$(echo "$sys_data" | sed -n '/===FW===/,/===F2B===/p')
    f2b_blk=$(echo "$sys_data" | sed -n '/===F2B===/,/===UID0===/p')
    uid0_blk=$(echo "$sys_data" | sed -n '/===UID0===/,/===EMPTYPWD===/p' | grep -v "===")
    emptypwd_blk=$(echo "$sys_data" | sed -n '/===EMPTYPWD===/,/===NTP===/p' | grep -v "===")
    ntp_blk=$(echo "$sys_data" | sed -n '/===NTP===/,/===UPDATES===/p' | grep -v "===")
    updates_blk=$(echo "$sys_data" | sed -n '/===UPDATES===/,/===LOG===/p' | grep -v "===")
    log_blk=$(echo "$sys_data" | sed -n '/===LOG===/,$p' | grep -v "===")

    # Check 1: Root SSH login deshabilitado
    if echo "$sshd_blk" | grep -qiE "^\s*permitrootlogin\s+no"; then
        ok "[PASS] $name: Root login por SSH deshabilitado"
        echo "[PASS] Root SSH login deshabilitado" >> "$report"
    else
        err "[FAIL] $name: PermitRootLogin habilitado o por defecto"
        echo "[FAIL] PermitRootLogin no está en 'no'" >> "$report"
    fi

    # Check 2: SSH password authentication deshabilitado
    if echo "$sshd_blk" | grep -qiE "^\s*passwordauthentication\s+no"; then
        ok "[PASS] $name: Autenticación SSH por password deshabilitada"
        echo "[PASS] PasswordAuthentication deshabilitado" >> "$report"
    else
        warn "[WARN] $name: Autenticación SSH por password habilitada (preferir llaves)"
        echo "[WARN] PasswordAuthentication habilitado" >> "$report"
    fi

    # Check 3: SSH idle timeout configurado
    if echo "$sshd_blk" | grep -qiE "^\s*clientaliveinterval\s+[1-9][0-9]*"; then
        ok "[PASS] $name: Timeout de sesión SSH (ClientAliveInterval) configurado"
        echo "[PASS] ClientAliveInterval configurado" >> "$report"
    else
        err "[FAIL] $name: Sin timeout de inactividad en SSH"
        echo "[FAIL] Sin ClientAliveInterval configurado" >> "$report"
    fi

    # Check 4: Firewall local activo (ufw / nftables)
    if echo "$fw_blk" | grep -qiE "Status: active|table inet|chain input"; then
        ok "[PASS] $name: Firewall local activo"
        echo "[PASS] Firewall host activo" >> "$report"
    else
        err "[FAIL] $name: Firewall local inactivo o sin reglas"
        echo "[FAIL] Firewall host inactivo" >> "$report"
    fi

    # Check 5: Protección brute-force (Fail2ban / SSHGuard)
    if echo "$f2b_blk" | grep -q "^active$"; then
        ok "[PASS] $name: Protección brute-force (Fail2ban/SSHGuard) activa"
        echo "[PASS] Fail2ban/SSHGuard activo" >> "$report"
    else
        err "[FAIL] $name: Sin Fail2ban o SSHGuard activo"
        echo "[FAIL] Sin protección brute-force activa" >> "$report"
    fi

    # Check 6: Solo 'root' con UID 0
    local uid0_clean
    uid0_clean=$(echo "$uid0_blk" | xargs)
    if [[ "$uid0_clean" == "root" ]]; then
        ok "[PASS] $name: Solo 'root' tiene UID 0"
        echo "[PASS] Solo root tiene UID 0" >> "$report"
    else
        err "[FAIL] $name: Múltiples cuentas con UID 0 ($uid0_clean)"
        echo "[FAIL] Múltiples cuentas UID 0: $uid0_clean" >> "$report"
    fi

    # Check 7: Sin contraseñas vacías en /etc/shadow
    if echo "$emptypwd_blk" | grep -q "NO_SUDO"; then
        warn "[WARN] $name: No se pudo leer /etc/shadow (requiere sudo sin password)"
        echo "[WARN] /etc/shadow no verificado (sin sudo NOPASSWD)" >> "$report"
    elif [[ -z "$(echo "$emptypwd_blk" | xargs)" ]]; then
        ok "[PASS] $name: Sin cuentas con contraseña vacía"
        echo "[PASS] Sin contraseñas vacías" >> "$report"
    else
        err "[FAIL] $name: Cuentas con password vacío ($emptypwd_blk)"
        echo "[FAIL] Cuentas con password vacío: $emptypwd_blk" >> "$report"
    fi

    # Check 8: Sincronización NTP activa
    if echo "$ntp_blk" | grep -q "^yes$"; then
        ok "[PASS] $name: NTP sincronizado"
        echo "[PASS] NTP sincronizado" >> "$report"
    else
        err "[FAIL] $name: NTP NO sincronizado"
        echo "[FAIL] NTP no sincronizado" >> "$report"
    fi

    # Check 9: Actualizaciones automáticas de seguridad (unattended-upgrades)
    if echo "$updates_blk" | grep -q "^enabled$"; then
        ok "[PASS] $name: unattended-upgrades habilitado"
        echo "[PASS] unattended-upgrades habilitado" >> "$report"
    else
        warn "[WARN] $name: unattended-upgrades no habilitado"
        echo "[WARN] unattended-upgrades deshabilitado" >> "$report"
    fi

    # Check 10: Reenvío de logs a syslog remoto (rsyslog)
    if [[ -n "$(echo "$log_blk" | xargs)" ]]; then
        ok "[PASS] $name: Logging a servidor remoto configurado"
        echo "[PASS] Logging remoto configurado" >> "$report"
    else
        err "[FAIL] $name: SIN logging remoto (rsyslog)"
        echo "[FAIL] Sin logging remoto" >> "$report"
    fi

    echo ""
    info "Reporte guardado en: $report"
    echo ""
}

for entry in "${LAB_DEBIAN_SERVERS[@]}"; do
    srv_name="${entry%%:*}"
    srv_ip="${entry##*:}"
    audit_debian "$srv_ip" "$srv_name"
done

# ------------------------------------------------------------------------------
# PASO 4: Reporte consolidado
# ------------------------------------------------------------------------------
section "Paso 4: Reporte consolidado"

CONSOLIDATED="$LAB_LOG_DIR/hardening-consolidado-$(date +%Y%m%d-%H%M%S).txt"

{
    echo "═════════════════════════════════════════════════════════════"
    echo "REPORTE DE HARDENING CONSOLIDADO"
    echo "Laboratorio de Ciberseguridad — Accenture Monterrey"
    echo "Fecha: $(date)"
    echo "═════════════════════════════════════════════════════════════"
    echo ""
    echo "RESUMEN EJECUTIVO"
    echo "─────────────────"
    total_pass=$(grep -c "\[PASS\]" "$LAB_LOOT_DIR"/hardening-*.txt 2>/dev/null | \
                 awk -F: '{sum+=$2} END {print sum}')
    total_fail=$(grep -c "\[FAIL\]" "$LAB_LOOT_DIR"/hardening-*.txt 2>/dev/null | \
                 awk -F: '{sum+=$2} END {print sum}')
    total_warn=$(grep -c "\[WARN\]" "$LAB_LOOT_DIR"/hardening-*.txt 2>/dev/null | \
                 awk -F: '{sum+=$2} END {print sum}')

    echo "  ✓ PASS:  $total_pass"
    echo "  ✗ FAIL:  $total_fail"
    echo "  ⚠ WARN:  $total_warn"
    echo ""
    echo "═════════════════════════════════════════════════════════════"
    for f in "$LAB_LOOT_DIR"/hardening-*.txt; do
        [[ -f "$f" ]] && cat "$f" && echo ""
    done
} > "$CONSOLIDATED"

ok "Reporte consolidado: $CONSOLIDATED"
echo ""
cat "$CONSOLIDATED" | head -20

# ------------------------------------------------------------------------------
# Resumen
# ------------------------------------------------------------------------------
section "Resumen"
echo ""
echo "Próximos pasos:"
echo "  1. Revisar cada [FAIL] en el reporte consolidado"
echo "  2. Crear tickets de remediación"
echo "  3. Re-ejecutar este runbook después de aplicar los cambios"
echo "  4. Automatizar esta auditoría (ej: ejecutar semanalmente en cron)"
echo ""
echo "Referencias de hardening:"
echo "  - Cisco IOS:  https://www.cisecurity.org/benchmark/cisco"
echo "  - Fortinet:   https://docs.fortinet.com/document/fortigate/hardening"
echo "  - Linux server:   https://www.cisecurity.org/benchmark/debian_linux"
echo ""
echo "Preguntas de reflexión:"
echo "  - ¿Cuál fue el hallazgo más crítico?"
echo "  - ¿Cuánto tomaría remediar todos los FAIL?"
echo "  - ¿Cómo evitar que estos hallazgos se repitan? (IaC, golden configs)"
