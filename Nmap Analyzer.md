bash <<'EOF'

#############################
# ARG PARSE
#############################
NO_COLOR=0
RULES_DIR=""
IGNORE_RPC=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-color) NO_COLOR=1; shift ;;
    --rules-dir) RULES_DIR="${2:-}"; shift 2 ;;
    --include-rpc) IGNORE_RPC=0; shift ;;
    *) shift ;;
  esac
done

#############################
# COLORS (ASCII-safe)
#############################
if [[ $NO_COLOR -eq 1 ]]; then
  R=""; Y=""; B=""; G=""; C=""; W=""
else
  R="\033[1;31m"
  Y="\033[1;33m"
  B="\033[1;34m"
  G="\033[1;32m"
  C="\033[1;36m"
  W="\033[0m"
fi

#############################
# HELPERS
#############################
scheme_for() {
  local host="$1" port="$2" svc="$3" banner="$4"
  local t="${svc} ${banner}"
  t="${t,,}"

  if [[ "$port" == "443" || "$svc" == ssl/* ]]; then
    echo "https://$host:$port"
    return
  fi

  [[ "$t" == *https* || "$t" == *ssl* || "$t" == *tls* ]] \
    && echo "https://$host:$port" \
    || echo "http://$host:$port"
}

render_tpl() {
  local tpl="$1" host="$2" port="$3" svc="$4" banner="$5" url="$6"
  local out="$tpl"
  out="${out//\{host\}/$host}"
  out="${out//\{port\}/$port}"
  out="${out//\{svc\}/$svc}"
  out="${out//\{banner\}/$banner}"
  out="${out//\{url\}/$url}"
  printf "%s\n" "$out"
}

# Parse nmap normal output open tcp lines:
parse_open_lines() {
  awk '
    /^[0-9]+\/tcp[[:space:]]+open/ {
      split($1,a,"/"); port=a[1];
      svc=$3;
      banner="";
      for(i=4;i<=NF;i++) banner=banner $i (i==NF? "" : " ");
      gsub(/[[:space:]]+$/, "", banner);
      print port "|" svc "|" banner;
    }
  '
}

# Ignore most high ephemeral ports unless banner suggests value
is_noise_ephemeral() {
  local port="$1" svc="$2" banner="$3"
  local t="${svc} ${banner}"
  t="${t,,}"

  if (( port >= 49152 )); then
    [[ "$t" == *microsoft* || "$t" == *rpc* || "$t" == *ncacn_http* || "$t" == *httpapi* || "$t" == *winrm* || "$t" == *wsman* || "$t" == *rdp* || "$t" == *ssh* || "$t" == *ssl* || "$t" == *tls* || "$t" == *http* ]] && return 1
    return 0
  fi
  return 1
}

# Hard-ignore Windows RPC noise ports/services (default on)
is_rpc_noise() {
  local port="$1" svc="$2" banner="$3"
  local t="${svc} ${banner}"
  t="${t,,}"

  # Common Windows RPC/EPMapper noise + high-ephemeral msrpc
  if (( port == 135 || port == 593 || port >= 49152 )); then
    [[ "$t" == *msrpc* || "$t" == *epmap* || "$t" == *rpc* || "$t" == *ncacn_* || "$t" == *http-rpc-epmap* ]] && return 0
  fi
  return 1
}

#############################
# RULE ENGINE STORAGE
#############################
declare -a CAP_RULES_NAME CAP_RULES_RE CAP_RULES_TAG
declare -a CMD_RULES_TAG CMD_RULES_PHASE CMD_RULES_TPL
declare -a INTEL_RULES_NAME INTEL_RULES_RE INTEL_RULES_IMPL
declare -a PATH_RULES_NAME PATH_RULES_TAGS PATH_RULES_TEXT

add_cap_rule()   { CAP_RULES_NAME+=("$1");  CAP_RULES_RE+=("$2");  CAP_RULES_TAG+=("$3"); }
add_cmd_rule()   { CMD_RULES_TAG+=("$1");   CMD_RULES_PHASE+=("$2"); CMD_RULES_TPL+=("$3"); }
add_intel_rule() { INTEL_RULES_NAME+=("$1"); INTEL_RULES_RE+=("$2"); INTEL_RULES_IMPL+=("$3"); }
add_path_rule()  { PATH_RULES_NAME+=("$1"); PATH_RULES_TAGS+=("$2"); PATH_RULES_TEXT+=("$3"); }

#############################
# DEFAULT RULESETS (broad coverage)
#############################
# CAP
add_cap_rule "SMB"      '(^| )((139|445)(/| ))|smb|microsoft-ds|netbios' "SMB"
add_cap_rule "WinRM"    '(^| )(5985|5986)(/| )|winrm|wsman'             "WINRM"
add_cap_rule "WinRM470" '(^| )(47001)(/| )| 47001 '                      "WINRM"
add_cap_rule "RDP"      '(^| )(3389)(/| )|ms-wbt-server|rdp'            "RDP"
add_cap_rule "LDAP"     '(^| )((389|636|3268|3269)(/| ))|ldap|globalcatldap' "LDAP"
add_cap_rule "Kerb"     '(^| )(88)(/| )|kerberos'                       "KERBEROS"
add_cap_rule "DNS"      '(^| )(53)(/| )| dns|domain( |$)'               "DNS"
add_cap_rule "NFS"      '(^| )(2049)(/| )|nfs'                          "NFS"

# Keep RPC capability (so you can show it with --include-rpc), but we skip it when ignoring
add_cap_rule "RPC"      'rpcbind|msrpc|ncacn_|epmap|http-rpc-epmap|rpc' "RPC"

add_cap_rule "FTP"      '(^| )(21)(/| )|ftp'                            "FTP"
add_cap_rule "SSH"      '(^| )(22)(/| )|ssh'                            "SSH"
add_cap_rule "SMTP"     '(^| )(25|465|587)(/| )|smtp'                   "SMTP"

# WEB rule: do NOT match "http-rpc-epmap" (standalone http/https or known web stacks)
add_cap_rule "HTTP" '(^| )((80|443|8000|8008|8080|8181|8443|8888)(/| ))|(^| )https?( |$)|apache|nginx|iis|tomcat|jetty|server:|appmanager|php|asp\.net|wordpress|joomla|drupal' "WEB"

add_cap_rule "MySQL"    '(^| )(3306)(/| )|mysql|mariadb'                "MYSQL"
add_cap_rule "Postgres" '(^| )(5432)(/| )|postgres'                     "POSTGRES"
add_cap_rule "MSSQL"    '(^| )(1433)(/| )|mssql|sql server'             "MSSQL"
add_cap_rule "Redis"    '(^| )(6379)(/| )|redis'                        "REDIS"
add_cap_rule "Mongo"    '(^| )(27017)(/| )|mongodb'                     "MONGO"
add_cap_rule "Docker"   '(^| )(2375|2376)(/| )|docker'                  "DOCKER"
add_cap_rule "VNC"      '(^| )(5900|5901|5902)(/| )|vnc'                "VNC"
add_cap_rule "Telnet"   '(^| )(23)(/| )|telnet'                         "TELNET"

# CMD
add_cmd_rule "SMB" "FIRST" "nxc smb {host} -u '' -p '' --shares --sessions --loggedon-users"
add_cmd_rule "SMB" "FIRST" "smbclient -L //{host}/ -N"
add_cmd_rule "SMB" "NEXT"  "enum4linux-ng {host}"
add_cmd_rule "SMB" "NEXT"  "nxc smb {host} -u '' -p '' --rid-brute"

add_cmd_rule "WINRM" "FIRST" "evil-winrm -i {host}"
add_cmd_rule "WINRM" "NEXT"  "evil-winrm -i {host} -u <user> -p <pass>"

add_cmd_rule "RDP" "FIRST" "xfreerdp /v:{host} /cert:ignore"
add_cmd_rule "RDP" "NEXT"  "xfreerdp /v:{host} /cert:ignore /u:<user> /p:<pass>"

add_cmd_rule "WEB" "FIRST" "curl -ik {url}"
add_cmd_rule "WEB" "FIRST" "whatweb {url}"
add_cmd_rule "WEB" "NEXT"  "gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt"
add_cmd_rule "WEB" "NEXT"  "feroxbuster -u {url} -k"
add_cmd_rule "WEB" "NEXT"  "nuclei -u {url}"

add_cmd_rule "LDAP" "FIRST" "ldapsearch -x -H ldap://{host} -s base"
add_cmd_rule "LDAP" "NEXT"  "ldapsearch -x -H ldap://{host} -b \"DC=<domain>,DC=<tld>\""
add_cmd_rule "LDAP" "NEXT"  "bloodhound-python -d <domain> -u <user> -p <pass> -dc {host} -c all"

add_cmd_rule "KERBEROS" "FIRST" "kerbrute userenum users.txt -d <domain> --dc {host}"
add_cmd_rule "KERBEROS" "NEXT"  "GetNPUsers.py <domain>/ -dc-ip {host} -no-pass"
add_cmd_rule "KERBEROS" "NEXT"  "GetUserSPNs.py <domain>/<user>:<pass> -dc-ip {host}"

add_cmd_rule "DNS" "FIRST" "dig @{host} any"
add_cmd_rule "DNS" "NEXT"  "dig @{host} axfr <domain>"

add_cmd_rule "NFS" "FIRST" "showmount -e {host}"
add_cmd_rule "NFS" "NEXT"  "sudo mount -t nfs {host}:/ /mnt/nfs_{host} -o nolock"

add_cmd_rule "SSH" "FIRST" "ssh -v {host} -p {port}"
add_cmd_rule "SSH" "NEXT"  "ssh <user>@{host} -p {port}"

add_cmd_rule "FTP" "FIRST" "nmap -p {port} --script=ftp-* {host}"
add_cmd_rule "SMTP" "FIRST" "nmap -p {port} --script=smtp-* {host}"

add_cmd_rule "MYSQL" "FIRST" "nmap --script=mysql-* -p {port} {host}"
add_cmd_rule "MYSQL" "NEXT"  "mysql -h {host} -P {port} -u root -p"
add_cmd_rule "POSTGRES" "FIRST" "nmap --script=pgsql-* -p {port} {host}"
add_cmd_rule "POSTGRES" "NEXT"  "psql -h {host} -p {port} -U postgres"
add_cmd_rule "MSSQL" "FIRST" "nmap --script=ms-sql-* -p {port} {host}"
add_cmd_rule "MSSQL" "NEXT"  "impacket-mssqlclient <user>:<pass>@{host} -port {port}"

add_cmd_rule "RPC" "FIRST" "rpcinfo -p {host}"

# INTEL implications
add_intel_rule "SMBSigningRequired" "message signing enabled and required|message_signing: required" \
  "SMB signing REQUIRED -> SMB relay unlikely. Prioritize Kerberos/LDAP + creds reuse; focus on shares for secrets."
add_intel_rule "SMBSigningNotRequired" "message signing enabled but not required" \
  "SMB signing NOT required -> relay/coercion paths may be viable if you can trigger NTLM auth."
add_intel_rule "DomainName" "domain name:" \
  "Active Directory detected -> use domain in LDAP/Kerberos tooling; run BloodHound early to map paths."
add_intel_rule "ForestName" "forest name:" \
  "Forest detected -> possible trust relationships; watch for multi-domain signals."
add_intel_rule "FQDN" "fqdn:" \
  "FQDN confirmed -> use in SPN/LDAP queries and cleaner targeting."
add_intel_rule "WindowsServer" "windows server" \
  "Windows Server -> prioritize SMB/LDAP/Kerberos/WinRM. Often a DC or critical server."
add_intel_rule "ClockSkew" "clock-skew" \
  "Clock skew present -> Kerberos is time-sensitive; large skews can break ticket workflows."

# PATH patterns (tags)
add_path_rule "ADCore" "LDAP,KERBEROS,SMB" \
  "AD path: kerbrute userenum -> ASREPRoast/Kerberoast -> SMB share creds -> BloodHound -> ACL privesc/lateral."
add_path_rule "WebToDB" "WEB,MYSQL" \
  "Web->DB path: enumerate app -> loot configs (.env/web.config) -> test DB auth -> pivot to OS creds."
add_path_rule "SMBToWinRM" "SMB,WINRM" \
  "SMB->WinRM path: find creds -> validate SMB auth -> WinRM shell for fast foothold."

#############################
# OPTIONAL: LOAD EXTRA RULES
#############################
load_rules_dir() {
  local d="$1"
  [[ -n "$d" && -d "$d" ]] || return 0
  for rf in "$d"/*.tsv; do
    [[ -f "$rf" ]] || continue
    while IFS=$'\t' read -r kind name regex tag phase tpl; do
      [[ -z "$kind" || "$kind" =~ ^# ]] && continue
      case "$kind" in
        CAP)   add_cap_rule "$name" "$regex" "$tag" ;;
        INTEL) add_intel_rule "$name" "$regex" "$tpl" ;;
        PATH)  add_path_rule "$name" "$tag" "$tpl" ;;
        CMD)   add_cmd_rule "$tag" "$phase" "$tpl" ;;
      esac
    done < "$rf"
  done
}
load_rules_dir "$RULES_DIR"

#############################
# FAST RULE EVALUATION
#############################
match_caps() {
  local line="$1"
  declare -A seen
  for i in "${!CAP_RULES_RE[@]}"; do
    local tag="${CAP_RULES_TAG[$i]}"

    # skip RPC tag evaluation entirely when ignoring
    if [[ "$IGNORE_RPC" -eq 1 && "$tag" == "RPC" ]]; then
      continue
    fi

    local re="${CAP_RULES_RE[$i]}"
    [[ "$line" =~ $re ]] && seen["$tag"]=1
  done
  for k in "${!seen[@]}"; do printf "%s\n" "$k"; done
}

collect_cmds_for_tag() {
  local tag="$1" phase="$2" host="$3" port="$4" svc="$5" banner="$6" url="$7"
  for i in "${!CMD_RULES_TAG[@]}"; do
    [[ "${CMD_RULES_TAG[$i]}" == "$tag" && "${CMD_RULES_PHASE[$i]}" == "$phase" ]] || continue
    render_tpl "${CMD_RULES_TPL[$i]}" "$host" "$port" "$svc" "$banner" "$url"
  done
}

emit_intel_implications() {
  local host="$1"
  local intel="$2"
  local t="${intel,,}"
  declare -A fired
  echo "IMPLICATIONS"
  for i in "${!INTEL_RULES_RE[@]}"; do
    local re="${INTEL_RULES_RE[$i]}"
    local impl="${INTEL_RULES_IMPL[$i]}"
    [[ "$t" =~ $re ]] || continue
    [[ -n "${fired[$impl]}" ]] && continue
    fired[$impl]=1
    echo "  - $impl"
  done
  echo
}

emit_paths() {
  echo "LIKELY ATTACK PATHS"
  local any=0
  for i in "${!PATH_RULES_TAGS[@]}"; do
    local tags_csv="${PATH_RULES_TAGS[$i]}"
    local text="${PATH_RULES_TEXT[$i]}"
    local ok=1
    IFS=',' read -r -a tags_arr <<< "$tags_csv"
    for tg in "${tags_arr[@]}"; do
      tg="${tg//[[:space:]]/}"
      [[ -n "${HAS_TAG[$tg]}" ]] || ok=0
    done
    if [[ $ok -eq 1 ]]; then
      echo "  - $text"
      any=1
    fi
  done
  [[ $any -eq 0 ]] && echo "  - Start with fastest recon -> find creds -> validate access -> pivot."
  echo
}

#############################
# INTEL EXTRACTION
#############################
extract_field() {
  local key="$1" intel="$2"
  echo "$intel" | awk -v k="$key" '
    BEGIN{IGNORECASE=1}
    $0 ~ k ":" {
      sub(".*" k ":[ \t]*","")
      print
      exit
    }'
}

emit_host_identity_and_brief() {
  local host="$1" intel_lines="$2"
  local os cname nbc dom forest fqdn
  os="$(extract_field "OS" "$intel_lines")"
  cname="$(extract_field "Computer name" "$intel_lines")"
  nbc="$(extract_field "NetBIOS computer name" "$intel_lines")"
  dom="$(extract_field "Domain name" "$intel_lines")"
  forest="$(extract_field "Forest name" "$intel_lines")"
  fqdn="$(extract_field "FQDN" "$intel_lines")"

  local printed=0
  [[ -n "$os" ]]     && { echo "  * OS      : $os"; printed=1; }
  [[ -n "$cname" ]]  && { echo "  * Hostname: $cname"; printed=1; }
  [[ -n "$nbc" ]]    && { echo "  * NetBIOS : $nbc"; printed=1; }
  [[ -n "$dom" ]]    && { echo "  * Domain  : $dom"; printed=1; }
  [[ -n "$forest" ]] && { echo "  * Forest  : $forest"; printed=1; }
  [[ -n "$fqdn" ]]   && { echo "  * FQDN    : $fqdn"; printed=1; }

  local t="${intel_lines,,}"
  local summary=()
  if [[ "$t" =~ message\ signing\ enabled\ and\ required|message_signing:\ required ]]; then
    summary+=("SMB signing required (relay unlikely)")
  elif [[ "$t" =~ message\ signing\ enabled\ but\ not\ required ]]; then
    summary+=("SMB signing not required (relay may be viable)")
  fi
  [[ "$t" =~ domain\ name: ]] && summary+=("Active Directory environment detected")
  [[ "$t" =~ windows\ server ]] && summary+=("Windows Server detected")

  if [[ ${#summary[@]} -gt 0 ]]; then
    echo -e "${C}SUMMARY${W}"
    local c=0
    for s in "${summary[@]}"; do
      echo "  - $s"
      ((c++))
      [[ $c -ge 3 ]] && break
    done
  fi

  [[ $printed -eq 1 || ${#summary[@]} -gt 0 ]] && echo
}

#############################
# STORAGE (TCP only)
#############################
declare -A HOST_TCP_LINES HOST_SCRIPTS

for f in *.nmap; do
  [[ -f "$f" ]] || continue
  host=""
  capture=0
  while IFS= read -r line; do
    [[ "$line" =~ ^Nmap\ scan\ report\ for ]] && host=$(awk '{print $NF}' <<< "$line")

    [[ "$line" =~ ^[0-9]+/tcp[[:space:]]+open ]] && HOST_TCP_LINES[$host]+="$line"$'\n'

    [[ "$line" =~ ^Host\ script\ results: ]] && capture=1
    [[ $capture -eq 1 && "$line" =~ ^\| ]] && HOST_SCRIPTS[$host]+="$line"$'\n'
  done < "$f"
done

#############################
# PRINT HELPERS
#############################
block_ports() {
  local title="$1" color="$2" arrname="$3"
  declare -n ref="$arrname"
  [[ ${#ref[@]} -eq 0 ]] && return
  echo -e "${color}$title${W}"
  for k in $(printf "%s\n" "${!ref[@]}" | sort -V); do
    echo "  - ${ref[$k]}"
  done
  echo
}

print_cmd_group() {
  local label="$1" arrname="$2"
  declare -n ref="$arrname"
  [[ ${#ref[@]} -eq 0 ]] && return
  echo "  [$label]"
  while IFS= read -r cmd; do
    [[ -n "$cmd" ]] && echo "    $cmd"
  done < <(printf "%s\n" "${!ref[@]}" | sort)
}

#############################
# ANALYZE PER HOST (TCP)
#############################
for host in $(printf "%s\n" "${!HOST_TCP_LINES[@]}" | sort -V); do

  declare -A SURF PIVOT DATA
  declare -A HAS_TAG
  declare -A FIRST_SMB FIRST_WEB FIRST_WINRM FIRST_RDP FIRST_LDAP FIRST_KERB FIRST_DNS FIRST_NFS FIRST_SSH FIRST_FTP FIRST_SMTP FIRST_DB FIRST_RPC
  declare -A NEXT_SMB  NEXT_WEB  NEXT_WINRM  NEXT_RDP  NEXT_LDAP  NEXT_KERB  NEXT_DNS  NEXT_NFS  NEXT_SSH  NEXT_FTP  NEXT_SMTP  NEXT_DB  NEXT_RPC

  ROLE="Host"

  intel_lines=""
  if [[ -n "${HOST_SCRIPTS[$host]}" ]]; then
    intel_lines=$(
      echo "${HOST_SCRIPTS[$host]}" \
        | awk '^[|_ ]/ { gsub(/^[|_ ]+/, "", $0); print }' \
        | awk 'BEGIN{IGNORECASE=1} /signing|domain|fqdn|os:|clock|computer name|forest/ {print}'
    )
  fi

  while IFS='|' read -r port svc banner; do
    [[ -n "$port" ]] || continue

    # kill RPC noise unless explicitly included
    if [[ "$IGNORE_RPC" -eq 1 ]] && is_rpc_noise "$port" "$svc" "$banner"; then
      continue
    fi

    # keep your existing ephemeral noise filter too
    is_noise_ephemeral "$port" "$svc" "$banner" && continue

    line_lc="${port} ${svc} ${banner}"
    line_lc="${line_lc,,}"

    entry=$(printf "%-6s %-14s %s" "$port" "$svc" "$banner")
    url="$(scheme_for "$host" "$port" "$svc" "$banner")"

    while IFS= read -r tag; do
      [[ -z "$tag" ]] && continue
      HAS_TAG[$tag]=1

      case "$tag" in
        LDAP|KERBEROS) PIVOT["$port/tcp:$svc"]="$entry" ;;
        MYSQL|POSTGRES|MSSQL|REDIS|MONGO) DATA["$port/tcp:$svc"]="$entry" ;;
        *) SURF["$port/tcp:$svc"]="$entry" ;;
      esac

      while IFS= read -r cmd; do
        [[ -z "$cmd" ]] && continue
        case "$tag" in
          SMB) FIRST_SMB["$cmd"]=1 ;;
          WEB) FIRST_WEB["$cmd"]=1 ;;
          WINRM) FIRST_WINRM["$cmd"]=1 ;;
          RDP) FIRST_RDP["$cmd"]=1 ;;
          LDAP) FIRST_LDAP["$cmd"]=1 ;;
          KERBEROS) FIRST_KERB["$cmd"]=1 ;;
          DNS) FIRST_DNS["$cmd"]=1 ;;
          NFS) FIRST_NFS["$cmd"]=1 ;;
          SSH) FIRST_SSH["$cmd"]=1 ;;
          FTP) FIRST_FTP["$cmd"]=1 ;;
          SMTP) FIRST_SMTP["$cmd"]=1 ;;
          RPC) FIRST_RPC["$cmd"]=1 ;;
          MYSQL|POSTGRES|MSSQL|REDIS|MONGO) FIRST_DB["$cmd"]=1 ;;
        esac
      done < <(collect_cmds_for_tag "$tag" "FIRST" "$host" "$port" "$svc" "$banner" "$url")

      while IFS= read -r cmd; do
        [[ -z "$cmd" ]] && continue
        case "$tag" in
          SMB) NEXT_SMB["$cmd"]=1 ;;
          WEB) NEXT_WEB["$cmd"]=1 ;;
          WINRM) NEXT_WINRM["$cmd"]=1 ;;
          RDP) NEXT_RDP["$cmd"]=1 ;;
          LDAP) NEXT_LDAP["$cmd"]=1 ;;
          KERBEROS) NEXT_KERB["$cmd"]=1 ;;
          DNS) NEXT_DNS["$cmd"]=1 ;;
          NFS) NEXT_NFS["$cmd"]=1 ;;
          SSH) NEXT_SSH["$cmd"]=1 ;;
          FTP) NEXT_FTP["$cmd"]=1 ;;
          SMTP) NEXT_SMTP["$cmd"]=1 ;;
          RPC) NEXT_RPC["$cmd"]=1 ;;
          MYSQL|POSTGRES|MSSQL|REDIS|MONGO) NEXT_DB["$cmd"]=1 ;;
        esac
      done < <(collect_cmds_for_tag "$tag" "NEXT" "$host" "$port" "$svc" "$banner" "$url")

    done < <(match_caps "$line_lc")

  done < <(printf "%s" "${HOST_TCP_LINES[$host]}" | parse_open_lines)

  if [[ ${HAS_TAG[LDAP]} && ${HAS_TAG[KERBEROS]} ]]; then
    ROLE="Likely Domain Controller / AD Host"
  elif [[ ${HAS_TAG[SMB]} && ${HAS_TAG[WINRM]} ]]; then
    ROLE="Likely Windows Host"
  elif [[ ${HAS_TAG[SSH]} && ! ${HAS_TAG[SMB]} ]]; then
    ROLE="Likely Linux/Unix Host"
  fi

  echo -e "\n========================================"
  echo -e "${C}$host${W}  |  ${Y}$ROLE${W}"
  echo "========================================"

  [[ -n "$intel_lines" ]] && emit_host_identity_and_brief "$host" "$intel_lines"

  if [[ -n "$intel_lines" ]]; then
    echo -e "${C}INTEL${W}"
    echo "$intel_lines" | sed 's/^/  * /'
    echo
    emit_intel_implications "$host" "$intel_lines"
  fi

  block_ports "ATTACK SURFACE (TCP)" "$R" SURF

  echo -e "${G}RECON - RUN FIRST${W}"
  print_cmd_group "SMB"   FIRST_SMB
  print_cmd_group "WEB"   FIRST_WEB
  print_cmd_group "WINRM" FIRST_WINRM
  print_cmd_group "RDP"   FIRST_RDP
  print_cmd_group "LDAP"  FIRST_LDAP
  print_cmd_group "KERB"  FIRST_KERB
  print_cmd_group "DNS"   FIRST_DNS
  print_cmd_group "NFS"   FIRST_NFS
  print_cmd_group "SSH"   FIRST_SSH
  print_cmd_group "FTP"   FIRST_FTP
  print_cmd_group "SMTP"  FIRST_SMTP
  # only print RPC command group if it's enabled (or it won't exist)
  [[ "$IGNORE_RPC" -eq 0 ]] && print_cmd_group "RPC" FIRST_RPC
  print_cmd_group "DB"    FIRST_DB
  echo

  echo -e "${G}RECON - RUN NEXT${W}"
  print_cmd_group "SMB"   NEXT_SMB
  print_cmd_group "WEB"   NEXT_WEB
  print_cmd_group "WINRM" NEXT_WINRM
  print_cmd_group "RDP"   NEXT_RDP
  print_cmd_group "LDAP"  NEXT_LDAP
  print_cmd_group "KERB"  NEXT_KERB
  print_cmd_group "DNS"   NEXT_DNS
  print_cmd_group "NFS"   NEXT_NFS
  print_cmd_group "SSH"   NEXT_SSH
  print_cmd_group "FTP"   NEXT_FTP
  print_cmd_group "SMTP"  NEXT_SMTP
  [[ "$IGNORE_RPC" -eq 0 ]] && print_cmd_group "RPC" NEXT_RPC
  print_cmd_group "DB"    NEXT_DB
  echo

  block_ports "PRIV ESC / PIVOT (Indicators)" "$Y" PIVOT
  block_ports "DATA SERVICES" "$B" DATA

  emit_paths

done
EOF
