#!/bin/bash
# The capture gateway as it runs on dmz: nginx owns 80/443 and relays to a
# loopback-published front, so the front never binds a public address.
#
# The vhost lives in /etc/nginx/sites-available/wan-ingress-capture.conf and the
# stock default site must be disabled: a server block with no listener defaults
# to *:80, and this host already publishes pihole on 192.168.0.5:80.
#
# `terminator` in config-nginx.json must name the address nginx uses to reach the
# front (the docker bridge, 172.17.0.0/16), or the capture keeps the proxy in
# `remote` and never fills `client`.
set -e
cd /opt/wan-ingress
docker rm -f wan-ingress-ngx 2>/dev/null || true
docker build -q -t wan-ingress:obs-nginx -f Dockerfile.nginx .
docker run -d --name wan-ingress-ngx \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --memory-swap 256m --pids-limit 128 --cpus 1.0 \
  --restart unless-stopped \
  -p 127.0.0.1:8471:8443 \
  -v /opt/wan-ingress/data:/data:rw \
  wan-ingress:obs-nginx
sleep 2
docker ps --format '{{.Names}} {{.Status}} {{.Ports}}'
nginx -t
systemctl reload nginx
