#!/bin/bash

#==============================================================================
# Domain Intelligence Checker
# Cross-platform domain security and DNS analysis tool
#
# Author: Jeff Golden
# License: MIT
# Repository: https://github.com/jeffgolden/domain-checker
#==============================================================================

# Version information
VERSION="2.1.1"
SCRIPT_NAME="Domain Intelligence Checker"

# Colors and formatting
RED=$'\033[0;31m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
BLUE=$'\033[0;34m'
PURPLE=$'\033[0;35m'
CYAN=$'\033[0;36m'
WHITE=$'\033[1;37m'
GRAY=$'\033[0;90m'
BOLD=$'\033[1m'
NC=$'\033[0m' # No Color

# Plain output on request (https://no-color.org)
if [[ -n "${NO_COLOR:-}" ]]; then
    RED="" GREEN="" YELLOW="" BLUE="" PURPLE="" CYAN="" WHITE="" GRAY="" BOLD="" NC=""
fi

# Unicode symbols
CHECK="✓"
CROSS="✗"
ARROW="→"
GLOBE="🌍"
LOCK="🔒"
MAIL="📧"
SHIELD="🛡️"

# Platform detection
detect_platform() {
    case "$(uname -s)" in
        Darwin*)    PLATFORM="macOS" ;;
        Linux*)     PLATFORM="Linux" ;;
        FreeBSD*)   PLATFORM="FreeBSD" ;;
        CYGWIN*|MINGW*|MSYS*) PLATFORM="Windows" ;;
        *)          PLATFORM="Unknown" ;;
    esac
}

# Check dependencies
check_dependencies() {
    local deps=("dig" "curl" "whois" "openssl")
    local missing=()
    
    for dep in "${deps[@]}"; do
        if ! command -v "$dep" >/dev/null 2>&1; then
            missing+=("$dep")
        fi
    done
    
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo -e "${RED}Missing dependencies: ${missing[*]}${NC}"
        echo
        case "$PLATFORM" in
            "macOS")
                echo -e "${YELLOW}Install with Homebrew:${NC}"
                echo "brew install bind whois curl openssl"
                ;;
            "Linux")
                echo -e "${YELLOW}Install with package manager:${NC}"
                echo "# Ubuntu/Debian:"
                echo "sudo apt install dnsutils whois curl openssl"
                echo "# RHEL/CentOS/Fedora:"
                echo "sudo yum install bind-utils whois curl openssl"
                ;;
            "FreeBSD")
                echo -e "${YELLOW}Install with pkg:${NC}"
                echo "sudo pkg install bind-tools whois curl openssl"
                ;;
        esac
        echo
        exit 1
    fi
}

# Print section header
print_section() {
    local title="$1"
    local description="$2"
    echo
    echo -e "${CYAN}${BOLD}▓▓▓ $title ▓▓▓${NC}"
    [[ -n "$description" ]] && echo -e "${GRAY}$description${NC}"
}

# Print result with formatting. Values come from DNS/WHOIS/HTTP, so they are
# printed literally (%s) rather than having escape sequences interpreted.
print_result() {
    local status="$1"
    local label="$2"
    local value="$3"
    local color="${4:-$NC}"
    local symbol=""
    
    case "$status" in
        "success") symbol="${GREEN}${CHECK}${NC} " ;;
        "error")   symbol="${RED}${CROSS}${NC} " ;;
        "info")    symbol="${YELLOW}${ARROW}${NC} " ;;
    esac
    printf '  %s%s%s:%s %s%s%s\n' "$symbol" "$WHITE" "$label" "$NC" "$color" "$value" "$NC"
}

# Reduce a domain or pasted URL to a bare lowercase hostname
normalize_domain() {
    local domain
    domain=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    domain="${domain#*://}"
    domain="${domain%%[/?#]*}"
    domain="${domain##*@}"
    domain="${domain%%:*}"
    domain="${domain%.}"
    # Keep "www.com" intact: only strip www. when a full domain remains
    [[ "$domain" == www.*.* ]] && domain="${domain#www.}"
    printf '%s\n' "$domain"
}

# Check that a normalized name looks like a domain (and not an IP or option)
is_valid_domain() {
    local LC_ALL=C
    local pattern='^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'
    [[ ${#1} -le 253 && "$1" =~ $pattern ]]
}

# Get certificate details. This does not verify the certificate.
get_ssl_info() {
    local domain="$1"
    local version info
    # Some servers drop OpenSSL's TLS 1.3 handshake, so retry with TLS 1.2
    for version in "" "-tls1_2"; do
        info=$(echo | openssl s_client $version -servername "$domain" -connect "$domain:443" 2>/dev/null | \
            openssl x509 -noout -issuer -enddate -nameopt RFC2253 2>/dev/null)
        [[ -n "$info" ]] && break
    done
    printf '%s\n' "$info"
}

# Convert an OpenSSL date to epoch seconds (GNU date, then BSD date)
date_to_epoch() {
    LC_ALL=C date -u -d "$1" +%s 2>/dev/null || \
        LC_ALL=C date -j -u -f "%b %d %H:%M:%S %Y %Z" "$1" +%s 2>/dev/null
}

# DNS lookup wrapper. Returns non-zero if no DNS server answered.
dns_lookup() {
    local record_type="$1"
    local domain="$2"
    local output rc
    
    output=$(dig +short "$record_type" "$domain" 2>/dev/null)
    rc=$?
    # dig writes errors such as ";; connection timed out" to stdout
    printf '%s\n' "$output" | grep -v -e '^;;' -e '^$'
    return $rc
}

# TXT lookup: one record per line, with split strings joined and quotes removed
txt_lookup() {
    dns_lookup TXT "$1" | grep '^"' | sed 's/" "//g; s/^"//; s/"$//'
}

# Check SPF record
check_spf() {
    local domain="$1"
    local spf_records spf mechanisms includes inc
    spf_records=$(txt_lookup "$domain" | grep -iE '^v=spf1( |$)')
    
    if [[ -z "$spf_records" ]]; then
        print_result "error" "SPF Record" "Not found" "${RED}"
        echo -e "    ${YELLOW}⚠ Email spoofing protection not configured${NC}"
        return
    fi
    
    while IFS= read -r spf; do
        # Match "all" as a whole term; a bare "all" means "+all"
        mechanisms=""
        case " $spf " in
            *" -all "*)            mechanisms="Fail all (strict)" ;;
            *" ~all "*)            mechanisms="SoftFail (recommended)" ;;
            *" ?all "*)            mechanisms="Neutral" ;;
            *" +all "*|*" all "*)  mechanisms="Pass all (insecure)" ;;
        esac
        
        print_result "success" "SPF Record" "Found" "${GREEN}"
        print_result "info" "  Policy" "$spf" "${GRAY}"
        if [[ "$mechanisms" == "Pass all"* ]]; then
            print_result "error" "  Enforcement" "$mechanisms" "${RED}"
        elif [[ -n "$mechanisms" ]]; then
            print_result "info" "  Enforcement" "$mechanisms" "${CYAN}"
        fi
        
        # Check for included domains
        includes=$(printf '%s\n' "$spf" | grep -o 'include:[^ ]*' | cut -d: -f2)
        if [[ -n "$includes" ]]; then
            echo -e "    ${BOLD}Includes:${NC}"
            while IFS= read -r inc; do
                printf '      %s• %s%s\n' "$GRAY" "$inc" "$NC"
            done <<< "$includes"
        fi
    done <<< "$spf_records"
}

# Check common DKIM selectors. Selectors are arbitrary names, so finding none
# does not prove that DKIM is missing.
check_dkim() {
    local domain="$1"
    local selectors=("default" "google" "selector1" "selector2" "fm1" "fm2" "fm3" "k1" "s1" "s2" "mail" "smtp" "dkim" "email" "key1" "key2")
    local selector record found=false
    
    print_result "info" "DKIM Selectors" "Checking common selectors..." "${CYAN}"
    for selector in "${selectors[@]}"; do
        # The p= tag is mandatory; this also ignores unrelated wildcard TXT records
        record=$(txt_lookup "${selector}._domainkey.${domain}" | grep -E '(^|;)[[:space:]]*p=' | head -1)
        [[ -z "$record" ]] && continue
        found=true
        if [[ -n "$(get_tag "$record" p)" ]]; then
            print_result "success" "  $selector" "Found" "${GREEN}"
            echo -e "      ${GRAY}Public key present${NC}"
        else
            print_result "info" "  $selector" "Key revoked" "${YELLOW}"
        fi
    done
    
    if [[ "$found" == false ]]; then
        print_result "info" "DKIM" "None of the common selectors found" "${YELLOW}"
        echo -e "    ${GRAY}DKIM may still be in use under a different selector${NC}"
    fi
}

# Get one tag's value from a "tag=value; tag=value" record (DMARC, DKIM)
get_tag() {
    printf '%s\n' "$1" | tr ';' '\n' | \
        sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*//p" | sed 's/[[:space:]]*$//' | head -1
}

# Check DMARC record
check_dmarc() {
    local domain="$1"
    local source="$domain" record="" policy="" level
    
    # A subdomain without its own record inherits from a parent domain
    while [[ "$source" == *.* ]]; do
        record=$(txt_lookup "_dmarc.${source}" | grep -E '^v=DMARC1[[:space:]]*(;|$)' | head -1)
        [[ -n "$record" ]] && break
        source="${source#*.}"
    done
    
    if [[ -z "$record" ]]; then
        print_result "error" "DMARC Record" "Not found" "${RED}"
        echo -e "    ${YELLOW}⚠ No email authentication policy${NC}"
        return
    fi
    
    if [[ "$source" == "$domain" ]]; then
        print_result "success" "DMARC Record" "Found" "${GREEN}"
    else
        print_result "success" "DMARC Record" "Inherited from $source" "${GREEN}"
        policy=$(get_tag "$record" sp)
    fi
    print_result "info" "  Policy" "$record" "${GRAY}"
    
    [[ -z "$policy" ]] && policy=$(get_tag "$record" p)
    case "$(printf '%s' "$policy" | tr '[:upper:]' '[:lower:]')" in
        reject)     level="reject (strict)" ;;
        quarantine) level="quarantine (moderate)" ;;
        none)       level="none (monitoring only)" ;;
        *)          level="missing or invalid policy" ;;
    esac
    print_result "info" "  Protection Level" "$level" "${CYAN}"
    
    if [[ -n "$(get_tag "$record" rua)$(get_tag "$record" ruf)" ]]; then
        print_result "info" "  Reporting" "Enabled" "${GREEN}"
    fi
}

# WHOIS lookup, without the record for the TLD itself that the macOS/FreeBSD
# client prints first, and without control characters
whois_query() {
    whois "$@" 2>/dev/null | LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C awk '
        /^% IANA WHOIS server/ { iana = 1 }
        /^# [^ ]+\.[^ ]+$/     { iana = 0; next }
        !iana'
}

whois_lookup() {
    local info
    info=$(whois_query "$1")
    # IANA lists no WHOIS server for .uk, so clients relying on it find nothing
    if [[ -z "${info//[[:space:]]/}" && "$1" == *.uk ]]; then
        info=$(whois_query -h whois.nic.uk "$1")
    fi
    printf '%s\n' "$info"
}

# Print every non-empty value of a WHOIS field. $2 is a lowercase regex that
# must match the whole key. The value may be on a following, deeper-indented line.
whois_values() {
    printf '%s\n' "$1" | LC_ALL=C awk -v keys="^($2)\$" '
        function indent(s) { match(s, /^[ \t]*/); return RLENGTH }
        function trim(s)   { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
        pending {
            pending = 0
            if (trim($0) != "" && indent($0) > depth) { print trim($0); next }
        }
        {
            colon = index($0, ":")
            if (!colon) next
            if (tolower(trim(substr($0, 1, colon - 1))) !~ keys) next
            value = trim(substr($0, colon + 1))
            if (value != "") print value
            else { pending = 1; depth = indent($0) }
        }'
}

whois_field() {
    whois_values "$1" "$2" | head -1
}

# Print a WHOIS contact block if it has any data
print_contact() {
    local title="$1"
    shift
    local printed=false
    while [[ $# -ge 2 ]]; do
        if [[ -n "$2" ]]; then
            [[ "$printed" == false ]] && echo -e "\n  ${BOLD}$title:${NC}"
            printed=true
            print_result "info" "  $1" "$2" "${CYAN}"
        fi
        shift 2
    done
}

check_whois() {
    local domain="$1"
    local info registrar created updated expires status
    info=$(whois_lookup "$domain")
    
    registrar=$(whois_field "$info" "registrar|registrar name|sponsoring registrar")
    created=$(whois_field "$info" "creation date|created|created on|created date|registration date|registration time|registered|registered on")
    updated=$(whois_field "$info" "updated date|updated|last updated|last updated on|last update|last-update|last modified|changed|modified")
    expires=$(whois_field "$info" "registry expiry date|registrar registration expiration date|expiration date|expiration time|expiry date|expires|expires on|expire date|paid-till")
    # Drop the explanatory URL after each EPP status code
    status=$(whois_values "$info" "domain status|status|registration status|state" | \
        sed 's/ *(*https*:.*//' | awk 'NF && !seen[$0]++ { out = out sep $0; sep = ", " } END { print out }')
    
    if [[ -z "$registrar$created$updated$expires$status" ]]; then
        print_result "error" "WHOIS Data" "No registration data returned" "${RED}"
        echo -e "    ${GRAY}The registry may not offer WHOIS, or this may be a subdomain or unregistered name${NC}"
        return
    fi
    
    [[ -n "$registrar" ]] && print_result "success" "Registrar" "$registrar" "${WHITE}"
    [[ -n "$created" ]] && print_result "success" "Registration Date" "$created" "${WHITE}"
    [[ -n "$updated" ]] && print_result "success" "Last Updated" "$updated" "${WHITE}"
    [[ -n "$expires" ]] && print_result "success" "Expiration Date" "$expires" "${WHITE}"
    [[ -n "$status" ]] && print_result "success" "Status" "$status" "${WHITE}"
    
    print_contact "Registrant Information" \
        "Name" "$(whois_field "$info" "registrant name|registrant")" \
        "Organization" "$(whois_field "$info" "registrant organi[sz]ation")" \
        "Email" "$(whois_field "$info" "registrant email")" \
        "Country" "$(whois_field "$info" "registrant country")" \
        "State/Province" "$(whois_field "$info" "registrant state/province|registrant state|registrant province")"
    print_contact "Administrative Contact" \
        "Name" "$(whois_field "$info" "admin name")" \
        "Email" "$(whois_field "$info" "admin email")"
    print_contact "Technical Contact" \
        "Name" "$(whois_field "$info" "tech name")" \
        "Email" "$(whois_field "$info" "tech email")"
    
    # Look only at contact fields: WHOIS legal text often mentions privacy
    if whois_values "$info" "(registrant|admin|tech)( .*)?" | \
        grep -qiE 'redacted|privacy|private|whoisguard|domains by proxy|domain protection services|data protected|not disclosed'; then
        echo -e "\n  ${YELLOW}🔒 WHOIS Privacy Protection Active${NC}"
        echo -e "  ${GRAY}Some or all contact information is hidden${NC}"
    fi
}

# Request the site once without following redirects. Sets:
#   SITE_HEADERS  response headers
#   SITE_STATUS   HTTP status code, empty if there was no response
#   TLS_STATE     valid, invalid or unreachable
#   TLS_ERROR     curl's explanation when not valid
probe_site() {
    local domain="$1"
    local output rc appconnect
    
    output=$(LC_ALL=C curl -sSI -m 10 -w '\n@@ %{http_code} %{time_appconnect}\n' "https://$domain/" 2>&1)
    rc=$?
    SITE_HEADERS=$(printf '%s\n' "$output" | tr -d '\r' | grep -v -e '^@@ ' -e '^curl: ')
    SITE_STATUS=$(printf '%s\n' "$output" | awk '/^@@ / { print $2 }')
    [[ "$SITE_STATUS" == "000" ]] && SITE_STATUS=""
    appconnect=$(printf '%s\n' "$output" | awk '/^@@ / { print $3 }')
    TLS_ERROR=$(printf '%s\n' "$output" | sed -n 's/^curl: ([0-9]*) //p' | head -1)
    
    if [[ $rc -eq 60 || $rc -eq 51 ]]; then
        TLS_STATE="invalid"
    elif [[ "$appconnect" =~ [1-9] ]]; then
        # The verified handshake finished, whatever happened afterwards
        TLS_STATE="valid"
    else
        TLS_STATE="unreachable"
    fi
}

print_header_check() {
    local label="$1" name="$2" headers="$3" good="$4" bad="$5"
    if printf '%s\n' "$headers" | grep -qi "^$name:"; then
        print_result "success" "$label" "$good" "${GREEN}"
    else
        print_result "error" "$label" "$bad" "${RED}"
    fi
}

check_security_headers() {
    local domain="$1"
    local headers="$SITE_HEADERS" output url
    
    if [[ -z "$SITE_STATUS" ]]; then
        print_result "error" "Security Headers" "Could not retrieve" "${RED}"
        return
    fi
    
    # Grade the page visitors land on, not the redirect that leads to it
    if [[ "$SITE_STATUS" == 3* ]]; then
        if ! output=$(curl -sIL --max-redirs 5 -m 10 -w '\n@@ %{url_effective}\n' "https://$domain/" 2>/dev/null); then
            print_result "error" "Security Headers" "Could not follow redirect" "${RED}"
            return
        fi
        url=$(printf '%s\n' "$output" | sed -n 's/^@@ //p')
        # Keep only the last response's headers
        headers=$(printf '%s\n' "$output" | tr -d '\r' | awk '
            /^HTTP\// { block = "" }
            /^@@ /    { next }
                      { block = block $0 "\n" }
            END       { printf "%s", block }')
        print_result "info" "Checked after redirect" "$url" "${GRAY}"
    fi
    
    print_header_check "HSTS" "strict-transport-security" "$headers" "Enabled" "Not enabled"
    print_header_check "X-Frame-Options" "x-frame-options" "$headers" "Set" "Not set"
    print_header_check "X-Content-Type-Options" "x-content-type-options" "$headers" "Set" "Not set"
}

check_certificate() {
    local domain="$1"
    local ssl_info issuer not_after exp_date now days_left
    
    case "$TLS_STATE" in
        valid)
            print_result "success" "SSL Certificate" "Valid" "${GREEN}" ;;
        invalid)
            print_result "error" "SSL Certificate" "Not trusted" "${RED}"
            print_result "info" "Reason" "$TLS_ERROR" "${YELLOW}" ;;
        *)
            print_result "error" "SSL Certificate" "Could not retrieve" "${RED}"
            [[ -n "$TLS_ERROR" ]] && print_result "info" "Reason" "$TLS_ERROR" "${GRAY}"
            return ;;
    esac
    
    ssl_info=$(get_ssl_info "$domain")
    issuer=$(printf '%s\n' "$ssl_info" | sed -n 's/^issuer= *//p')
    not_after=$(printf '%s\n' "$ssl_info" | sed -n 's/^notAfter=//p')
    [[ -n "$issuer" ]] && print_result "info" "Issuer" "$issuer" "${WHITE}"
    if [[ -z "$not_after" ]]; then
        print_result "info" "Details" "Could not be read" "${GRAY}"
        return
    fi
    print_result "info" "Expires" "$not_after" "${WHITE}"
    
    exp_date=$(date_to_epoch "$not_after")
    [[ -z "$exp_date" ]] && return
    now=$(date +%s)
    days_left=$(( (exp_date - now) / 86400 ))
    
    if [[ $exp_date -le $now ]]; then
        print_result "error" "Expired" "$(( -days_left )) days ago" "${RED}"
    elif [[ $days_left -lt 30 ]]; then
        print_result "error" "Days until expiry" "$days_left days" "${RED}"
        echo -e "    ${RED}⚠ Certificate expiring soon!${NC}"
    else
        print_result "info" "Days until expiry" "$days_left days" "${GREEN}"
    fi
}

# Main analysis function
analyze_domain() {
    local domain="$1"
    
    echo -e "${BOLD}${WHITE}Analyzing domain: ${CYAN}$domain${NC}"
    echo -e "${GRAY}Generated on $(date) • Platform: $PLATFORM${NC}"
    
    # Basic DNS Records
    print_section "DNS RECORDS 🌐" "Core DNS configuration"
    
    local a_record
    if ! a_record=$(dns_lookup A "$domain"); then
        echo -e "  ${YELLOW}⚠ DNS server did not respond; \"not found\" results may be wrong${NC}"
    fi
    local aaaa_record=$(dns_lookup AAAA "$domain")
    local mx_records=$(dns_lookup MX "$domain")
    local ns_records=$(dns_lookup NS "$domain")
    
    if [[ -n "$a_record" ]]; then
        local first_a=true
        echo "$a_record" | while read -r record; do
            if [ "$first_a" = true ]; then
                print_result "success" "A Record" "$record" "${WHITE}"
                first_a=false
            else
                echo -e "              $record"
            fi
        done
    else
        print_result "error" "A Record" "Not found" "${RED}"
    fi
    
    if [[ -n "$aaaa_record" ]]; then
        local first_aaaa=true
        echo "$aaaa_record" | while read -r record; do
            if [ "$first_aaaa" = true ]; then
                print_result "success" "AAAA Record" "$record" "${WHITE}"
                first_aaaa=false
            else
                echo -e "                 $record"
            fi
        done
    else
        print_result "info" "AAAA Record" "No IPv6" "${GRAY}"
    fi
    
    if [[ -n "$mx_records" ]]; then
        print_result "success" "MX Records" "" "${GREEN}"
        echo "$mx_records" | while read -r mx; do
            echo -e "    ${GRAY}• $mx${NC}"
        done
    else
        print_result "error" "MX Records" "Not found" "${RED}"
    fi
    
    if [[ -n "$ns_records" ]]; then
        print_result "success" "Nameservers" "" "${GREEN}"
        echo "$ns_records" | while read -r ns; do
            echo -e "    ${GRAY}• $ns${NC}"
        done
    fi
    
    # WHOIS Information
    print_section "DOMAIN REGISTRATION 📋" "WHOIS and registration details"
    check_whois "$domain"
    
    probe_site "$domain"
    
    # Security Headers
    print_section "SECURITY HEADERS 🛡️" "HTTP security header analysis"
    check_security_headers "$domain"
    
    # SSL Certificate
    print_section "SSL CERTIFICATE 🔒" "TLS/SSL certificate details"
    check_certificate "$domain"
    
    # Email Security
    print_section "EMAIL SECURITY 📧" "SPF, DKIM, and DMARC configuration"
    check_spf "$domain"
    echo
    check_dkim "$domain"
    echo
    check_dmarc "$domain"
    
    # Website Status
    print_section "WEBSITE STATUS 🌍" "HTTPS connectivity check"
    
    local http_status="$SITE_STATUS"
    if [[ -n "$http_status" ]]; then
        case "$http_status" in
            200) print_result "success" "HTTPS Status" "$http_status OK" "${GREEN}" ;;
            301|302|303|307|308) print_result "info" "HTTPS Status" "$http_status Redirect" "${YELLOW}" ;;
            403) print_result "error" "HTTPS Status" "$http_status Forbidden" "${RED}" ;;
            404) print_result "error" "HTTPS Status" "$http_status Not Found" "${RED}" ;;
            5*) print_result "error" "HTTPS Status" "$http_status Server Error" "${RED}" ;;
            *) print_result "info" "HTTPS Status" "$http_status" "${YELLOW}" ;;
        esac
    else
        print_result "error" "HTTPS Status" "Connection failed" "${RED}"
    fi
    
    # Footer
    echo
    echo -e "${GRAY}${BOLD}Analysis complete for ${WHITE}$domain${NC}"
    echo -e "${GRAY}Generated on $(date) • Platform: $PLATFORM${NC}"
    echo
}

# Show help
show_help() {
    cat << EOF
${BOLD}${SCRIPT_NAME} v${VERSION}${NC}
${GRAY}Advanced domain security and DNS analysis tool${NC}

${BOLD}USAGE:${NC}
    $(basename "$0") <domain>
    $(basename "$0") [options]

${BOLD}OPTIONS:${NC}
    -h, --help      Show this help message
    -v, --version   Show version information
    --check-deps    Check that required tools are installed

${BOLD}ENVIRONMENT:${NC}
    NO_COLOR        Set to any value to disable colors

${BOLD}EXAMPLES:${NC}
    $(basename "$0") example.com
    $(basename "$0") subdomain.example.com

${BOLD}FEATURES:${NC}
    • DNS record analysis (A, AAAA, MX, NS)
    • WHOIS information with registrant details
    • SSL/TLS certificate validation
    • Security header assessment
    • Email security (SPF, DKIM, DMARC)
    • Website connectivity testing

${BOLD}SUPPORTED PLATFORMS:${NC}
    • macOS
    • Linux (Ubuntu, Debian, RHEL, CentOS, Fedora)
    • FreeBSD

EOF
}

# Main execution
main() {
    detect_platform
    
    case "${1:-}" in
        -h|--help)
            show_help
            exit 0
            ;;
        -v|--version)
            echo "$SCRIPT_NAME v$VERSION"
            exit 0
            ;;
        "")
            show_help
            exit 1
            ;;
        --check-deps)
            check_dependencies
            echo "All dependencies are installed"
            exit 0
            ;;
        -*)
            echo "Unknown option: $1 (try --help)" >&2
            exit 2
            ;;
        *)
            local domain
            domain=$(normalize_domain "$1")
            if ! is_valid_domain "$domain"; then
                echo "Not a valid domain name: $1" >&2
                echo "Internationalized names must be in punycode form (xn--...)" >&2
                exit 2
            fi
            check_dependencies
            analyze_domain "$domain"
            ;;
    esac
}

# Run main function
main "$@"