#!/bin/bash
# Capture-mode fixes for the dmz observation gateway.
#   1. provenance: the front names the client behind the proxy (`client`)
#   2. coverage:   nginx proxies BOTH 80 and 443 to the front
set -euo pipefail
cd /opt/wan-ingress

ts=$(date -u +%Y%m%dT%H%M%SZ)
echo "== backup ($ts)"
cp -a wan-ingress "wan-ingress.prev-$ts"
cp -a config-nginx.json "config-nginx.json.prev-$ts"
cp -a /etc/nginx/sites-available/default "/etc/nginx/sites-available/default.prev-$ts"
cp -a /etc/nginx/sites-available/wan-ingress-capture.conf \
      "/etc/nginx/sites-available/wan-ingress-capture.conf.prev-$ts"

echo "== binary"
install -m 0755 /tmp/wan-ingress.new /opt/wan-ingress/wan-ingress
/opt/wan-ingress/wan-ingress -version

echo "== config: terminator is the address that actually connects"
python3 - <<'PY'
import json
p = "/opt/wan-ingress/config-nginx.json"
d = json.load(open(p))
d["terminator"] = ["127.0.0.1", "172.17.0.0/16"]
json.dump(d, open(p, "w"), indent=2)
open(p, "a").write("\n")
print(json.dumps(d))
PY

echo "== image"
docker build -q -t wan-ingress:obs-nginx -f Dockerfile.nginx .

echo "== container"
docker rm -f wan-ingress-ngx >/dev/null 2>&1 || true
docker run -d --name wan-ingress-ngx \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --memory-swap 256m --pids-limit 128 --cpus 1.0 \
  --restart unless-stopped \
  -p 127.0.0.1:8471:8443 \
  -v /opt/wan-ingress/data:/data:rw \
  wan-ingress:obs-nginx

echo "== nginx: 80 and 443 both proxy to the front"
install -m 0644 /tmp/wan-ingress-capture.conf \
        /etc/nginx/sites-available/wan-ingress-capture.conf
sed -i 's|^    listen 192.168.0.2:80 default_server;|    \#listen 192.168.0.2:80 default_server;  \# the capture vhost owns :80|' \
       /etc/nginx/sites-available/default
nginx -t
systemctl reload nginx

echo "== analysis: prefer the client the proxy named"
if [ -f /tmp/report.py.new ]; then
  install -m 0755 /tmp/report.py.new /opt/wan-ingress/report.py
fi
if [ -f /tmp/analyze.py.new ]; then
  install -m 0755 /tmp/analyze.py.new /opt/wan-ingress/analyze.py
fi

sleep 2
echo "== verify"
docker ps --format '{{.Names}} {{.Status}} {{.Ports}}'
docker logs --tail 5 wan-ingress-ngx
curl -s -o /dev/null -w 'loopback 8443  -> %{http_code}\n' http://127.0.0.1:8471/ || true
curl -s -o /dev/null -w 'nginx :443      -> %{http_code}\n' -k -H 'Host: not-a-site.invalid' https://127.0.0.1/ || true
curl -s -o /dev/null -w 'nginx :80       -> %{http_code}\n'    -H 'Host: not-a-site.invalid' http://127.0.0.1/ || true
