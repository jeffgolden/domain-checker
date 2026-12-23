#!/bin/bash
# Offline regression tests. dig, whois, curl and openssl are replaced by stubs,
# so no network is needed. Usage: tests/run.sh

SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/domaincheck.sh"
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"
export WORK NO_COLOR=1

# dig: answers come from $WORK/dns, one "TYPE NAME ANSWER" per line
cat > "$WORK/bin/dig" <<'STUB'
#!/bin/bash
if [[ -f "$WORK/dns_down" ]]; then echo ";; connection timed out; no servers could be reached"; exit 9; fi
while read -r type name answer; do
    [[ "$type" == "$2" && "$name" == "$3" ]] && printf '%s\n' "$answer"
done < "$WORK/dns"
exit 0
STUB
cat > "$WORK/bin/whois" <<'STUB'
#!/bin/bash
[[ "$1" == "-h" ]] && { cat "$WORK/whois_$2" 2>/dev/null; exit; }
cat "$WORK/whois"
STUB
# curl: "first" is the plain request, "followed" the one that follows redirects
cat > "$WORK/bin/curl" <<'STUB'
#!/bin/bash
[[ "$1" == *L* ]] && { cat "$WORK/followed"; exit 0; }
cat "$WORK/first"; exit "$(cat "$WORK/curl_rc")"
STUB
cat > "$WORK/bin/openssl" <<'STUB'
#!/bin/bash
# s_client reports which attempt this is; x509 fails unless it is accepted
if [[ "$1" == s_client ]]; then [[ "$2" == -tls1_2 ]] && echo tls12 || echo default; exit 0; fi
read -r attempt
[[ -f "$WORK/tls12_only" && "$attempt" != tls12 ]] && exit 1
cat "$WORK/cert"
STUB
chmod +x "$WORK"/bin/*

reset() {
    rm -f "$WORK/dns_down" "$WORK/tls12_only" "$WORK"/whois_*
    : > "$WORK/dns"; : > "$WORK/whois"
    printf 'HTTP/2 200 \r\nstrict-transport-security: max-age=1\r\n\r\n\n@@ 200 0.050000\n' > "$WORK/first"
    : > "$WORK/followed"
    echo 0 > "$WORK/curl_rc"
    printf 'issuer=CN=Test CA,O=Test Org\nnotAfter=Jan  1 00:00:00 2037 GMT\n' > "$WORK/cert"
}
run() { OUT=$(PATH="$WORK/bin:$PATH" /bin/bash "$SCRIPT" "$@" 2>&1); RC=$?; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $1"; printf '%s\n' "$OUT" | sed 's/^/    | /'; }
has()   { if printf '%s\n' "$OUT" | grep -qF -- "$2"; then ok; else bad "$1: expected '$2'"; fi; }
hasnt() { if printf '%s\n' "$OUT" | grep -qF -- "$2"; then bad "$1: unexpected '$2'"; else ok; fi; }
exits() { if [[ $RC -eq $2 ]]; then ok; else bad "$1: exit $RC, expected $2"; fi; }

# --- Input ---
reset
for input in example.com https://example.com/foo HTTP://WWW.Example.COM:8080/x?y example.com. 'https://user@example.com#x'; do
    run "$input"; has "input $input" "Analyzing domain: example.com"
    [[ "$(printf '%s\n' "$OUT" | head -1)" == "Analyzing domain: example.com" ]] && ok || bad "input $input: not reduced exactly"
done
run www.com; has "www.com kept" "Analyzing domain: www.com"
for input in invalid-domain-name 1.2.3.4 'a b.com' -h.com 'exa$mple.com'; do
    run "$input"; exits "rejects $input" 2
done
run --check-deps; exits "check-deps" 0; has "check-deps" "All dependencies are installed"
run --bogus; exits "unknown option" 2
run --help; hasnt "help colors" '\033'

# --- SPF ---
spf() { reset; echo "TXT example.com \"$1\"" > "$WORK/dns"; run example.com; }
spf 'v=spf1 +all';  has "+all" "Pass all (insecure)"
spf 'v=spf1 all';   has "bare all" "Pass all (insecure)"
spf 'v=spf1 ?all';  has "?all" "Neutral"
spf 'v=spf1 ~all';  has "~all" "SoftFail"
spf 'v=spf1 -all';  has "-all" "Fail all (strict)"
spf 'v=spf1 include:not-all.com ~all'; hasnt "-all inside a name" "Fail all (strict)"
spf 'v=spf1 include:servers." "mcsv.net ~all'; has "split strings" "• servers.mcsv.net"

# --- DMARC ---
dmarc() { reset; echo "TXT _dmarc.example.com \"$1\"" > "$WORK/dns"; run "${2:-example.com}"; }
dmarc 'v=DMARC1; p=reject; sp=none';  has "sp=none" "Protection Level: reject"
dmarc 'v=DMARC1; p=none; sp=reject';  has "sp=reject" "Protection Level: none"
dmarc 'v=DMARC1;p=quarantine;';       has "no spaces" "Protection Level: quarantine"
dmarc 'v=DMARC1; p=reject; sp=none' mail.example.com
has "inherited" "Inherited from example.com"; has "inherited sp" "Protection Level: none"

# --- DKIM ---
reset; run example.com
has "no dkim" "None of the common selectors found"; hasnt "no dkim" "Email authentication not configured"
reset; echo 'TXT s1._domainkey.example.com "v=DKIM1; k=rsa; p="' > "$WORK/dns"; run example.com; has "revoked" "s1: Key revoked"
reset; echo 'TXT s1._domainkey.example.com "v=DKIM1; p=MII" "Bxyz"' > "$WORK/dns"; run example.com; has "key" "s1: Found"

# --- DNS failure ---
reset; touch "$WORK/dns_down"; run example.com
has "dns down" "DNS server did not respond"; hasnt "dns down" "connection timed out"

# --- TLS ---
reset; run example.com
has "valid" "SSL Certificate: Valid"; has "issuer" "Issuer: CN=Test CA,O=Test Org"
reset; touch "$WORK/tls12_only"; run example.com; has "tls 1.2 retry" "Issuer: CN=Test CA"
reset; : > "$WORK/cert"; run example.com; has "no details" "Details: Could not be read"
reset; echo 60 > "$WORK/curl_rc"
printf 'curl: (60) SSL certificate problem: certificate has expired\n\n@@ 000 0.000000\n' > "$WORK/first"
printf 'issuer=CN=Old CA\nnotAfter=Apr 12 23:59:59 2015 GMT\n' > "$WORK/cert"
run example.com
has "expired" "SSL Certificate: Not trusted"; has "expired" "certificate has expired"; has "expired" "days ago"
hasnt "expired" "SSL Certificate: Valid"
reset; echo 7 > "$WORK/curl_rc"
printf 'curl: (7) Failed to connect\n\n@@ 000 0.000000\n' > "$WORK/first"
run example.com; has "unreachable" "SSL Certificate: Could not retrieve"; has "unreachable" "HTTPS Status: Connection failed"

# --- Headers after a redirect ---
reset
printf 'HTTP/2 301 \r\nx-frame-options: DENY\r\n\r\n\n@@ 301 0.050000\n' > "$WORK/first"
printf 'HTTP/2 301 \r\nx-frame-options: DENY\r\n\r\nHTTP/2 200 \r\nstrict-transport-security: max-age=1\r\n\r\n\n@@ https://www.example.com/\n' > "$WORK/followed"
run example.com
has "redirect" "Checked after redirect: https://www.example.com/"; has "redirect" "HSTS: Enabled"
has "redirect" "X-Frame-Options: Not set"; has "redirect" "HTTPS Status: 301 Redirect"

# --- WHOIS ---
reset
cat > "$WORK/whois" <<'DATA'
% IANA WHOIS server
domain:       COM
status:       ACTIVE
created:      1985-01-01
# whois.verisign-grs.com
   Creation Date: 2007-10-09T18:20:50Z
   Registrar: MarkMonitor Inc.
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Domain Status: clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited
NOTICE: The expiration date displayed in this record is the date the
# whois.markmonitor.com
Domain Status: clientDeleteProhibited (https://www.icann.org/epp#clientDeleteProhibited)
Registrant Name: REDACTED FOR PRIVACY
Registrant Organization: Example Corp
DATA
run example.com
has "status" "Status: clientDeleteProhibited, clientUpdateProhibited"; hasnt "TLD record" "ACTIVE"
has "created" "Registration Date: 2007-10-09"; hasnt "legal text" "Expiration Date"
has "privacy" "Privacy Protection Active"; has "unredacted field kept" "Organization: Example Corp"
sed -i.bak 's/REDACTED FOR PRIVACY/Jane Doe/' "$WORK/whois"; echo "See our privacy policy: https://x.example" >> "$WORK/whois"
run example.com; hasnt "no privacy" "Privacy Protection Active"

reset
printf '%% IANA WHOIS server\ndomain:       UK\nstatus:       ACTIVE\n' > "$WORK/whois"
run example.com; has "TLD record only" "No registration data returned"
cat > "$WORK/whois_whois.nic.uk" <<'DATA'
    Registrar:
        Example Registrar Ltd [Tag = EX]
        URL: https://registrar.example
    Relevant dates:
        Registered on: before Aug-1996
        Expiry date:  13-Dec-2034
    Registration status:
        Registered until expiry date.
DATA
run example.co.uk
has "uk registrar" "Registrar: Example Registrar Ltd"; has "uk created" "Registration Date: before Aug-1996"
has "uk expiry" "Expiration Date: 13-Dec-2034"; has "uk status" "Status: Registered until expiry date."

echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
