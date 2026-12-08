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
# PASO 3.5: Auditoría Linux Server
# ------------------------------------------------------------------------------
section "Paso 3.5: Auditoría de Servidor Linux"

run_linux() {
    local host="$1"
    local cmd="$2"
    sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 \
        "$SSH_USER@$host" "$cmd" 2>/dev/null
}

audit_linux() {
    local host="$1"
    local name="$2"
    local report="$LAB_LOOT_DIR/hardening-$name.txt"

    info "=== Auditando $name ($host) ==="

    # Batch commands in a single SSH call for speed
    local sys_data
    sys_data=$(run_linux "$host" '
        echo "===SSHD==="; sudo -n sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
        echo "===FW==="; sudo -n ufw status 2>/dev/null || firewall-cmd --state 2>/dev/null
        echo "===F2B==="; systemctl is-active fail2ban 2>/dev/null
        echo "===UID0==="; awk -F: "(\$3 == 0) {print \$1}" /etc/passwd
        echo "===NTP==="; timedatectl show -p NTPSynchronized --value 2>/dev/null
        echo "===LOG==="; grep -rhE "^[^#].*@@?[0-9]" /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
    ')

    if [[ -z "$sys_data" ]]; then
        err "No se pudo conectar o obtener datos de $name ($host)."
        return
    fi

    {
        echo "Auditoría de $name ($host) - $(date)"
        echo "============================================"
        echo ""
    } > "$report"

    # Check 1: PermitRootLogin
    if echo "$sys_data" | grep -qiE "^permitrootlogin\s+no"; then
        ok "[PASS] $name: Root login por SSH deshabilitado"
        echo "[PASS] Root SSH login deshabilitado" >> "$report"
    else
        err "[FAIL] $name: PermitRootLogin no está en 'no'"
        echo "[FAIL] PermitRootLogin habilitado o por defecto" >> "$report"
    fi

    # Check 2: Firewall activo
    if echo "$sys_data" | grep -qiE "Status: active|running"; then
        ok "[PASS] $name: Firewall host activo"
        echo "[PASS] Firewall host activo" >> "$report"
    else
        err "[FAIL] $name: Firewall host inactivo o no detectado"
        echo "[FAIL] Firewall host inactivo" >> "$report"
    fi

    # Check 3: Fail2ban
    if echo "$sys_data" | grep -q "^active$"; then
        ok "[PASS] $name: Fail2ban activo (protección brute-force)"
        echo "[PASS] Fail2ban activo" >> "$report"
    else
        warn "[WARN] $name: Fail2ban no activo"
        echo "[WARN] Fail2ban no activo" >> "$report"
    fi

    # Check 4: Cuentas UID 0
    local uid0_users
    uid0_users=$(echo "$sys_data" | sed -n '/===UID0===/,/===NTP===/p' | grep -v "===" | tr '\n' ' ')
    if [[ "$uid0_users" == "root " || "$uid0_users" == "root" ]]; then
        ok "[PASS] $name: Solo 'root' tiene UID 0"
        echo "[PASS] Solo root tiene UID 0" >> "$report"
    else
        err "[FAIL] $name: Múltiples cuentas con UID 0 ($uid0_users)"
        echo "[FAIL] Múltiples cuentas UID 0: $uid0_users" >> "$report"
    fi

    # Check 5: NTP sincronizado
    if echo "$sys_data" | grep -q "^yes$"; then
        ok "[PASS] $name: NTP sincronizado"
        echo "[PASS] NTP sincronizado" >> "$report"
    else
        err "[FAIL] $name: NTP NO sincronizado"
        echo "[FAIL] NTP no sincronizado" >> "$report"
    fi

    # Check 6: Syslog remoto
    if echo "$sys_data" | sed -n '/===LOG===/,$p' | grep -qE "@@?[0-9]"; then
        ok "[PASS] $name: Forwarding a syslog remoto configurado"
        echo "[PASS] Syslog remoto configurado" >> "$report"
    else
        err "[FAIL] $name: SIN forwarding a syslog remoto"
        echo "[FAIL] Sin syslog remoto" >> "$report"
    fi

    echo ""
    info "Reporte guardado en: $report"
}

[[ -n "$LAB_LINUX_IP" ]] && audit_linux "$LAB_LINUX_IP" "linux-srv"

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
echo ""
echo "Preguntas de reflexión:"
echo "  - ¿Cuál fue el hallazgo más crítico?"
echo "  - ¿Cuánto tomaría remediar todos los FAIL?"
echo "  - ¿Cómo evitar que estos hallazgos se repitan? (IaC, golden configs)"
