# BunkerWeb from its main image alone. Normally its scheduler, a 949 MB image, writes
# the configuration. The generator it uses is in this image too, so it runs here, with
# the two files that the scheduler's jobs would have put in place.
set -e
cache=/var/cache/bunkerweb
mkdir -p $cache/customcert/bunkerweb.shop.test $cache/misc
cp /crt/leaf.pem $cache/customcert/bunkerweb.shop.test/cert.pem
cp /crt/leaf.key $cache/customcert/bunkerweb.shop.test/key.pem
cp /crt/leaf.pem $cache/misc/default-server-cert.pem
cp /crt/leaf.key $cache/misc/default-server-cert.key
# LIMIT_REQ_RATE: the default allows two requests a second. Scanning twice in a row
# exceeds that, and then the answer is a 429 from the limiter instead of a 403 from
# the WAF. The lookups turned off need the internet.
cat > /tmp/lab.env <<'X'
SERVER_NAME=bunkerweb.shop.test
LISTEN_HTTP=no
USE_CUSTOM_SSL=yes
CUSTOM_SSL_CERT=/crt/leaf.pem
CUSTOM_SSL_KEY=/crt/leaf.key
USE_REVERSE_PROXY=yes
REVERSE_PROXY_HOST=http://app:8080
REVERSE_PROXY_URL=/
LIMIT_REQ_RATE=50r/s
USE_API=no
USE_BUNKERNET=no
USE_BLACKLIST=no
USE_WHITELIST=no
USE_DNSBL=no
SEND_ANONYMOUS_REPORT=no
X
python3 /usr/share/bunkerweb/gen/main.py --variables /tmp/lab.env
exec nginx -g "daemon off;"
