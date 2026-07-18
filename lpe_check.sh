#!/bin/bash
#
# Linux LPE Detector – FULL BASH EDITION (Fixed Version Parsing)
# Checks 61 CVEs (kernel + userland) and 15 misconfiguration vectors.
# Run with sudo for best results.
#
# USAGE: sudo ./lpe_detector.sh

set -euo pipefail

# --- Colors ---
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
RESET='\033[0m'

print_section() {
    echo -e "\n${BOLD}${BLUE}--- $* ---${RESET}"
}

# ----------------------------------------------------------------------
#  System Information (Fixed parsing for suffixes like +kali, -amd64)
# ----------------------------------------------------------------------

KERNEL_RAW=$(uname -r)
# Remove everything after first '-' and after first '+'
KERNEL_BASE=$(echo "$KERNEL_RAW" | cut -d- -f1 | cut -d+ -f1)
KMAJOR=$(echo "$KERNEL_BASE" | cut -d. -f1)
KMINOR=$(echo "$KERNEL_BASE" | cut -d. -f2)
KPATCH=$(echo "$KERNEL_BASE" | cut -d. -f3)
KPATCH=${KPATCH:-0}
DISTRO=$(grep ^ID= /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo "unknown")
VERSION=$(grep ^VERSION_ID= /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo "")

echo -e "${BOLD}${BLUE}=== Linux LPE Detector (Full Bash – Fixed Version) ===${RESET}"
echo "Kernel: $KERNEL_RAW -> $KMAJOR.$KMINOR.$KPATCH"
echo "Distro: ${DISTRO} ${VERSION}"
echo "------------------------------------------------------------"

# ----------------------------------------------------------------------
#  Helper Functions
# ----------------------------------------------------------------------

# Compare version ranges (inclusive)
in_range() {
    local cmajor=$1 cminor=$2 cpatch=$3
    local minmajor=$4 minminor=$5 minpatch=$6
    local maxmajor=$7 maxminor=$8 maxpatch=$9

    # Check >= min
    if [[ "$cmajor" -gt "$minmajor" ]] || \
       ([[ "$cmajor" -eq "$minmajor" ]] && [[ "$cminor" -gt "$minminor" ]]) || \
       ([[ "$cmajor" -eq "$minmajor" ]] && [[ "$cminor" -eq "$minminor" ]] && [[ "$cpatch" -ge "$minpatch" ]]); then
        # Check <= max
        if [[ "$cmajor" -lt "$maxmajor" ]] || \
           ([[ "$cmajor" -eq "$maxmajor" ]] && [[ "$cminor" -lt "$maxminor" ]]) || \
           ([[ "$cmajor" -eq "$maxmajor" ]] && [[ "$cminor" -eq "$maxminor" ]] && [[ "$cpatch" -le "$maxpatch" ]]); then
            return 0
        fi
    fi
    return 1
}

# Check if a kernel config is enabled (y or m)
config_enabled() {
    local config="$1"
    grep -q "^${config}=[ym]" /proc/config.gz 2>/dev/null || \
    grep -q "^${config}=[ym]" /boot/config-$(uname -r) 2>/dev/null
}

# Check if a kernel module is loaded
module_loaded() {
    local module="$1"
    lsmod | grep -q "^${module} "
}

# Check a kernel CVE: returns "VULNERABLE", "POTENTIAL", or "NOT VULNERABLE"
check_kernel_cve() {
    local cve="$1"
    local name="$2"
    local min_major="$3" min_minor="$4" min_patch="$5"
    local max_major="$6" max_minor="$7" max_patch="$8"
    local config="${9:-}"
    local module="${10:-}"

    if ! in_range "$KMAJOR" "$KMINOR" "$KPATCH" "$min_major" "$min_minor" "$min_patch" "$max_major" "$max_minor" "$max_patch"; then
        echo "NOT VULNERABLE|Version not in affected range"
        return
    fi

    if [[ -n "$config" ]] && ! config_enabled "$config"; then
        echo "NOT VULNERABLE|Config $config not enabled"
        return
    fi

    if [[ -n "$module" ]] && ! module_loaded "$module"; then
        if [[ -n "$config" ]] && config_enabled "$config"; then
            echo "POTENTIAL|Module $module not loaded but config enabled (may be built-in)"
            return
        else
            echo "NOT VULNERABLE|Module $module not loaded"
            return
        fi
    fi

    # If we reach here, version matches and conditions are met.
    # Since Bash lacks distro-patch detection, mark as POTENTIAL.
    echo "POTENTIAL|Kernel version affected and conditions met (distro patch status unknown)"
}

# Check a package CVE (simplified with dpkg/rpm/pacman)
check_package_cve() {
    local cve="$1"
    local name="$2"
    local pkg="$3"
    local min_ver="${4:-}"
    local max_ver="${5:-}"

    local installed=""
    # Try dpkg
    if command -v dpkg >/dev/null; then
        installed=$(dpkg -l "$pkg" 2>/dev/null | grep -E "^ii" | awk '{print $3}' | head -1)
    fi
    # If not found, try rpm
    if [[ -z "$installed" ]] && command -v rpm >/dev/null; then
        installed=$(rpm -q "$pkg" 2>/dev/null | grep -v "not installed" | head -1)
    fi
    # If not found, try pacman
    if [[ -z "$installed" ]] && command -v pacman >/dev/null; then
        installed=$(pacman -Q "$pkg" 2>/dev/null | awk '{print $2}' | head -1)
    fi

    if [[ -z "$installed" ]]; then
        echo "NOT VULNERABLE|Package $pkg not installed"
        return
    fi

    # If no bounds, manual check
    if [[ -z "$min_ver" ]] && [[ -z "$max_ver" ]]; then
        echo "POTENTIAL|Package installed, but no version bounds – check manually"
        return
    fi

    # Use dpkg compare if available and the package is managed by dpkg
    if command -v dpkg >/dev/null && dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
        if [[ -n "$min_ver" ]] && ! dpkg --compare-versions "$installed" ge "$min_ver" 2>/dev/null; then
            echo "NOT VULNERABLE|Package version $installed < $min_ver"
            return
        fi
        if [[ -n "$max_ver" ]] && ! dpkg --compare-versions "$installed" le "$max_ver" 2>/dev/null; then
            echo "NOT VULNERABLE|Package version $installed > $max_ver"
            return
        fi
        echo "POTENTIAL|Package $pkg version $installed is in affected range (distro patch status unknown)"
        return
    fi

    # Fallback: simple string comparison (not reliable, so mark POTENTIAL)
    echo "POTENTIAL|Package $pkg version $installed might be affected (version comparison not reliable)"
}

# ----------------------------------------------------------------------
#  CVE Database – All 61 Vulnerabilities
# ----------------------------------------------------------------------

# Each entry format for kernel: CVE|Name|min_major.min_minor.min_patch|max_major.max_minor.max_patch|config|module
# For packages: CVE|Name|pkg|min_ver|max_ver

# ----- 2026 Kernel CVEs (15) -----
KERNEL_CVES_2026=(
    "CVE-2026-53359|Januscape (KVM LPE)|5.0.0|7.0.9|CONFIG_KVM|kvm"
    "CVE-2026-46242|Bad Epoll|5.0.0|7.0.9|CONFIG_EPOLL|"
    "CVE-2026-46331|pedit COW|5.18.0|7.1.6|CONFIG_NET_SCH_ACT_PEDIT|act_pedit"
    "CVE-2026-46243|CIFSwitch|4.0.0|7.0.9|CONFIG_CIFS|cifs"
    "CVE-2026-43503|DirtyClone|5.0.0|7.0.4||"
    "CVE-2026-43494|PinTheft|4.0.0|7.0.9|CONFIG_RDS|rds"
    "CVE-2026-31635|Dirty Decrypt|4.0.0|7.0.9|CONFIG_RXRPC|rxrpc"
    "CVE-2026-46300|Fragnesia|5.0.0|7.0.6|CONFIG_INET_ESP|esp4"
    "CVE-2026-43284-43500|Dirty Frag|4.0.0|7.0.5|CONFIG_INET_ESP|esp4"
    "CVE-2026-31431|Copy Fail|4.14.0|6.18.21|CONFIG_ALGIF_AEAD|algif_aead"
    "CVE-2026-31431|Copy Fail (6.19)|6.19.0|6.19.11|CONFIG_ALGIF_AEAD|algif_aead"
    "CVE-2026-31431|Copy Fail (7.0)|7.0.0|7.0.4|CONFIG_ALGIF_AEAD|algif_aead"
    "CVE-2026-46333|ssh-keysign-pwn|5.0.0|7.0.9||"
    "CVE-2026-43499|GhostLock|2.6.39|7.1.0||"
    "CVE-2026-23268|AppArmor LPE|4.11.0|7.0.9|CONFIG_SECURITY_APPARMOR|"
)

# ----- 2025 Kernel CVEs (20) -----
KERNEL_CVES_2025=(
    "CVE-2025-23131|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-23143|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-23160|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-71116|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-71118|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-71119|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-37931|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-37968|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-38322|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-38234|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-38248|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-38591|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-39872|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-40149|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-21791|Kernel UAF|5.0.0|6.12.99||"
    "CVE-2025-21858|Kernel code exec|5.0.0|6.12.99||"
    "CVE-2025-22111|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-68800|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2025-54518|AMD Zen2 cache flaw|5.0.0|7.0.9||"
    "CVE-2025-39986|CAN driver overflow|4.0.0|7.0.9|CONFIG_CAN_SUN4I|sun4i_can"
)

# ----- 2024 Kernel CVEs (8) -----
KERNEL_CVES_2024=(
    "CVE-2024-58096|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2024-58097|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2024-53104|Kernel UAF|5.0.0|6.12.99||"
    "CVE-2024-53168|Kernel UAF|5.0.0|6.12.99||"
    "CVE-2024-47704|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2024-57924|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2024-58240|Kernel LPE|5.0.0|6.12.99||"
    "CVE-2024-50264|AF_VSOCK UAF|4.8.0|6.12.99|CONFIG_VSOCKETS|vsock"
)

# ----- Historical Kernel CVEs (10) -----
KERNEL_CVES_HIST=(
    "CVE-2022-0847|Dirty Pipe|5.8.0|5.10.101||"
    "CVE-2022-0847|Dirty Pipe (5.15)|5.15.0|5.15.24||"
    "CVE-2022-0847|Dirty Pipe (5.16)|5.16.0|5.16.10||"
    "CVE-2016-5195|Dirty Cow|2.6.22|4.8.0||"
    "CVE-2024-1086|nftables UAF|3.15.0|6.6.14|CONFIG_NF_TABLES|nf_tables"
    "CVE-2024-1086|nftables UAF (6.7)|6.7.0|6.7.7|CONFIG_NF_TABLES|nf_tables"
    "CVE-2022-0492|cgroup v1 LPE|2.6.24|5.17.2|CONFIG_CGROUPS|"
    "CVE-2021-3493|overlayfs LPE (Ubuntu)|4.0.0|5.11.0|CONFIG_OVERLAY_FS|"
    "CVE-2023-2640|overlayfs LPE (Ubuntu 23.04)|5.15.0|6.2.0|CONFIG_OVERLAY_FS|"
    "CVE-2023-32629|overlayfs LPE (Ubuntu 22.10)|5.15.0|6.2.0|CONFIG_OVERLAY_FS|"
)

# ----- Userland Package CVEs (12) -----
PACKAGE_CVES=(
    "CVE-2021-4034|PwnKit (pkexec)|polkit||0.120"
    "CVE-2021-3560|Polkit D-Bus|polkit||0.119"
    "CVE-2026-40224|systemd-machined|systemd|259|259.99"
    "CVE-2025-6019|udisks2 LPE|udisks2||"
    "CVE-2025-6018|PAM LPE (SUSE)|pam||"
    "CVE-2026-53613|mount TOCTOU|util-linux||2.39.99"
    "CVE-2026-28372|inetutils telnetd|inetutils||2.7"
    "CVE-2026-41940|cPanel Auth Bypass|cpanel||"
    "CVE-2026-25710|KDE plasma-login-manager|plasma-login-manager||"
    "CVE-2026-53694|NoMachine nxchmod.sh|nomachine||"
    "CVE-2025-23244|NVIDIA GPU Driver|nvidia-driver||"
    "CVE-2026-23953|Incus/LXC container escape|lxc||"
)

# ----------------------------------------------------------------------
#  Run CVE Checks
# ----------------------------------------------------------------------

# Helper to process arrays
process_kernel_array() {
    local section="$1"
    shift
    local arr=("$@")
    print_section "$section"
    for entry in "${arr[@]}"; do
        IFS='|' read -r cve name minver maxver config module <<< "$entry"
        min_major=$(echo "$minver" | cut -d. -f1); min_minor=$(echo "$minver" | cut -d. -f2); min_patch=$(echo "$minver" | cut -d. -f3)
        max_major=$(echo "$maxver" | cut -d. -f1); max_minor=$(echo "$maxver" | cut -d. -f2); max_patch=$(echo "$maxver" | cut -d. -f3)
        result=$(check_kernel_cve "$cve" "$name" "$min_major" "$min_minor" "$min_patch" "$max_major" "$max_minor" "$max_patch" "$config" "$module")
        status="${result%%|*}"
        reason="${result##*|}"
        case "$status" in
            "VULNERABLE") color=$RED ;;
            "POTENTIAL") color=$YELLOW ;;
            *) color=$GREEN ;;
        esac
        echo -e "${color}[$status]${RESET} $cve - $name"
        echo "  $reason"
        echo ""
    done
}

process_kernel_array "Kernel CVEs (2026)" "${KERNEL_CVES_2026[@]}"
process_kernel_array "Kernel CVEs (2025)" "${KERNEL_CVES_2025[@]}"
process_kernel_array "Kernel CVEs (2024)" "${KERNEL_CVES_2024[@]}"
process_kernel_array "Historical Kernel CVEs" "${KERNEL_CVES_HIST[@]}"

# Package CVEs
print_section "Userland Package CVEs"
for entry in "${PACKAGE_CVES[@]}"; do
    IFS='|' read -r cve name pkg min_ver max_ver <<< "$entry"
    result=$(check_package_cve "$cve" "$name" "$pkg" "$min_ver" "$max_ver")
    status="${result%%|*}"
    reason="${result##*|}"
    case "$status" in
        "VULNERABLE") color=$RED ;;
        "POTENTIAL") color=$YELLOW ;;
        *) color=$GREEN ;;
    esac
    echo -e "${color}[$status]${RESET} $cve - $name"
    echo "  $reason"
    echo ""
done

# ----------------------------------------------------------------------
#  MISCONFIGURATION CHECKS (15 vectors)
# ----------------------------------------------------------------------

print_section "MISCONFIGURATION CHECKS"

# 1. SUID + GTFOBins
echo -e "${BLUE}[*] Checking SUID binaries (GTFOBins)...${RESET}"
suid_vuln=$(find /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin -type f -perm -4000 2>/dev/null | while read -r f; do
    base=$(basename "$f")
    case "$base" in
        find|vim|vi|nano|python|python3|perl|ruby|bash|sh|ash|dash|zsh|awk|sed|less|more|cp|mv|chmod|tar|zip|unzip|screen|tmux|gdb|strace|gcc|make|node|php|lua|tclsh|wish|powershell|jq|git|curl|wget|nmap|nc|socat|openssl|golang-go|javac|java|rustc|cargo)
            echo "$f"
            ;;
    esac
done)
if [[ -n "$suid_vuln" ]]; then
    echo -e "${RED}[!] Dangerous SUID binaries found:${RESET}"
    echo "$suid_vuln" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No dangerous SUID GTFOBins found.${RESET}"
fi

# 2. Sudo dangerous
echo -e "${BLUE}[*] Checking sudo rules (non-interactive)...${RESET}"
sudo_out=$(sudo -n -l 2>/dev/null || echo "requires password")
if [[ "$sudo_out" == "requires password" ]] || [[ -z "$sudo_out" ]]; then
    echo -e "${YELLOW}  (sudo -n -l requires password, skipping)${RESET}"
else
    dangerous_sudo=$(echo "$sudo_out" | grep -E 'NOPASSWD|\(ALL\)' | while read -r line; do
        for bin in find vim vi nano python python3 perl ruby bash sh ash dash zsh awk sed less more cp mv chmod tar zip unzip screen tmux gdb strace gcc make node php lua tclsh wish powershell jq git curl wget nmap nc socat openssl golang-go javac java rustc cargo; do
            if echo "$line" | grep -q "/$bin"; then
                echo "$line"
                break
            fi
        done
    done)
    if [[ -n "$dangerous_sudo" ]]; then
        echo -e "${RED}[!] Dangerous sudo rules found:${RESET}"
        echo "$dangerous_sudo" | while read -r line; do echo "    $line"; done
    else
        echo -e "${GREEN}[✓] No dangerous sudo entries detected.${RESET}"
    fi
fi

# 3. Capabilities
echo -e "${BLUE}[*] Checking dangerous capabilities...${RESET}"
caps_out=$(getcap -r /usr/bin /usr/sbin /bin /sbin 2>/dev/null || echo "")
dangerous_caps=$(echo "$caps_out" | grep -E 'CAP_SETUID|CAP_SETGID|CAP_SYS_ADMIN|CAP_DAC_OVERRIDE|CAP_DAC_READ_SEARCH' || true)
if [[ -n "$dangerous_caps" ]]; then
    echo -e "${RED}[!] Dangerous capabilities found:${RESET}"
    echo "$dangerous_caps" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No dangerous capabilities found.${RESET}"
fi

# 4. Writable cron
echo -e "${BLUE}[*] Checking writable cron files...${RESET}"
cron_writable=$( (find /etc/crontab /etc/cron.d /var/spool/cron /var/spool/cron/crontabs -type f -writable 2>/dev/null || true) | head -20 )
if [[ -n "$cron_writable" ]]; then
    echo -e "${RED}[!] Writable cron files found:${RESET}"
    echo "$cron_writable" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No writable cron files found.${RESET}"
fi

# 5. /etc/passwd & shadow
echo -e "${BLUE}[*] Checking /etc/passwd and /etc/shadow...${RESET}"
if [[ -w /etc/passwd ]]; then echo -e "${RED}[!] /etc/passwd is writable${RESET}"; else echo -e "${GREEN}[✓] /etc/passwd not writable${RESET}"; fi
if [[ -w /etc/shadow ]]; then echo -e "${RED}[!] /etc/shadow is writable${RESET}"; else echo -e "${GREEN}[✓] /etc/shadow not writable${RESET}"; fi

# 6. PATH writable
echo -e "${BLUE}[*] Checking writable directories in PATH...${RESET}"
path_writable=$(echo "$PATH" | tr ':' '\n' | while read -r d; do if [[ -d "$d" && -w "$d" ]]; then echo "$d"; fi; done)
if [[ -n "$path_writable" ]]; then
    echo -e "${RED}[!] Writable directories in PATH:${RESET}"
    echo "$path_writable" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No writable directories in PATH.${RESET}"
fi

# 7. Docker escape
echo -e "${BLUE}[*] Checking Docker group/socket...${RESET}"
if groups | grep -q docker; then echo -e "${RED}[!] User is in docker group (container escape possible)${RESET}"; else echo -e "${GREEN}[✓] Not in docker group${RESET}"; fi
if [[ -w /var/run/docker.sock ]]; then echo -e "${RED}[!] /var/run/docker.sock is writable${RESET}"; else echo -e "${GREEN}[✓] /var/run/docker.sock not writable${RESET}"; fi

# 8. NFS no_root_squash
echo -e "${BLUE}[*] Checking NFS exports for no_root_squash...${RESET}"
if [[ -f /etc/exports ]] && grep -q no_root_squash /etc/exports; then
    echo -e "${RED}[!] no_root_squash found in /etc/exports${RESET}"
else
    echo -e "${GREEN}[✓] no_root_squash not found in /etc/exports${RESET}"
fi

# 9. Systemd writable services
echo -e "${BLUE}[*] Checking writable systemd service files...${RESET}"
sysd_writable=$( (find /etc/systemd/system /lib/systemd/system -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) -writable 2>/dev/null || true) | head -10 )
if [[ -n "$sysd_writable" ]]; then
    echo -e "${RED}[!] Writable systemd service files found (first 10):${RESET}"
    echo "$sysd_writable" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No writable systemd service files found.${RESET}"
fi

# 10. Credential scan
echo -e "${BLUE}[*] Scanning for potential credential files...${RESET}"
cred_files=""
for f in /root/.bash_history /home/*/.bash_history /etc/ssl/private/ /etc/ssh/; do
    if ls $f 2>/dev/null | head -1 >/dev/null; then
        cred_files+=" $f"
    fi
done
if [[ -n "$cred_files" ]]; then
    echo -e "${YELLOW}[!] Potential credential files exist (manual review):${RESET}"
    echo "$cred_files" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No obvious credential file patterns found.${RESET}"
fi

# 11. at jobs
echo -e "${BLUE}[*] Checking at jobs configuration...${RESET}"
at_issues=""
if [[ -w /etc/at.allow ]]; then at_issues+=" /etc/at.allow writable"; fi
if [[ -w /etc/at.deny ]]; then at_issues+=" /etc/at.deny writable"; fi
if [[ -w /var/spool/at ]]; then at_issues+=" /var/spool/at writable"; fi
if [[ -w /var/spool/atjobs ]]; then at_issues+=" /var/spool/atjobs writable"; fi
if command -v at >/dev/null && at -l 2>/dev/null | head -1 >/dev/null; then
    at_issues+=" user can schedule at jobs"
fi
if [[ -n "$at_issues" ]]; then
    echo -e "${RED}[!] at jobs issues:${RESET}"
    echo "$at_issues" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No at jobs issues found.${RESET}"
fi

# 12. ld.so.preload
echo -e "${BLUE}[*] Checking ld.so.preload...${RESET}"
if [[ -f /etc/ld.so.preload ]]; then
    if [[ -w /etc/ld.so.preload ]]; then
        echo -e "${RED}[!] /etc/ld.so.preload is writable${RESET}"
    else
        content=$(cat /etc/ld.so.preload 2>/dev/null | tr '\n' ' ')
        if [[ -n "$content" ]]; then
            echo -e "${YELLOW}[!] /etc/ld.so.preload contains: $content${RESET}"
        else
            echo -e "${GREEN}[✓] /etc/ld.so.preload exists but is empty and not writable.${RESET}"
        fi
    fi
elif [[ -w /etc ]]; then
    echo -e "${RED}[!] /etc is writable; could create /etc/ld.so.preload${RESET}"
else
    echo -e "${GREEN}[✓] /etc/ld.so.preload not present and /etc not writable.${RESET}"
fi

# 13. Mount misconfigurations
echo -e "${BLUE}[*] Checking mount configurations (fstab and current mounts)...${RESET}"
mount_issues=""
if [[ -f /etc/fstab ]]; then
    while read -r line; do
        [[ -z "$line" || "$line" =~ ^# ]] && continue
        mp=$(echo "$line" | awk '{print $2}')
        opts=$(echo "$line" | awk '{print $4}' | tr ',' '\n')
        if echo "$opts" | grep -q "^user$" || echo "$opts" | grep -q "^users$"; then
            mount_issues+=" fstab: $mp has user/users mount option"
        fi
        if ! echo "$opts" | grep -q "^noexec$"; then
            mount_issues+=" fstab: $mp does not have noexec"
        fi
        if ! echo "$opts" | grep -q "^nosuid$"; then
            mount_issues+=" fstab: $mp does not have nosuid"
        fi
    done < /etc/fstab
fi
while read -r line; do
    mp=$(echo "$line" | awk '{print $2}')
    opts=$(echo "$line" | awk '{print $4}' | tr ',' '\n')
    case "$mp" in
        /home|/tmp|/var/tmp)
            if ! echo "$opts" | grep -q "^nosuid$"; then
                mount_issues+=" mounted: $mp does not have nosuid"
            fi
            if ! echo "$opts" | grep -q "^noexec$"; then
                mount_issues+=" mounted: $mp does not have noexec"
            fi
            ;;
    esac
done < /proc/mounts 2>/dev/null

if [[ -n "$mount_issues" ]]; then
    echo -e "${RED}[!] Mount misconfigurations:${RESET}"
    echo "$mount_issues" | while read -r line; do echo "    $line"; done
else
    echo -e "${GREEN}[✓] No obvious mount misconfigurations found.${RESET}"
fi

# 14. AMD Zen2 detection (informational)
echo -e "${BLUE}[*] Checking CPU for AMD Zen2 (CVE-2025-54518)...${RESET}"
if grep -qi "AMD" /proc/cpuinfo && (grep -qi "Zen 2" /proc/cpuinfo || grep -qi "Ryzen 3" /proc/cpuinfo || grep -qi "Ryzen 5" /proc/cpuinfo); then
    echo -e "${YELLOW}[!] AMD Zen 2 CPU detected – check microcode updates.${RESET}"
else
    echo -e "${GREEN}[✓] No AMD Zen 2 CPU detected (or not identified).${RESET}"
fi

# 15. Kernel config availability (warning only)
echo -e "${BLUE}[*] Checking kernel config availability...${RESET}"
if [[ -f /proc/config.gz ]] || ls /boot/config-* 2>/dev/null | head -1 >/dev/null; then
    echo -e "${GREEN}[✓] Kernel config is available (CVE checks can be accurate).${RESET}"
else
    echo -e "${YELLOW}[!] Kernel config not found – version-only checks may produce false positives.${RESET}"
fi

# ----------------------------------------------------------------------
#  Final Summary
# ----------------------------------------------------------------------

echo "------------------------------------------------------------"
echo -e "${BOLD}All checks completed. Items marked POTENTIAL require manual verification.${RESET}"