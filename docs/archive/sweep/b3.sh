. ./lib.sh
t httpd 90 httpd:alpine httpd:alpine sh -c 'sed -i "s/^Listen 80/Listen 20080/" /usr/local/apache2/conf/httpd.conf; httpd -k start; sleep 3; wget -qO- http://127.0.0.1:20080/ | head -2; httpd -k stop' &
t memcached 90 memcached:alpine memcached:alpine sh -c 'memcached -u root -p 20211 -d; sleep 2; printf "set k 0 0 1\r\nv\r\nget k\r\nquit\r\n" | nc 127.0.0.1 20211' &
t caddy 90 caddy:alpine caddy:alpine sh -c 'caddy version; (caddy file-server --listen :20081 --root /etc >/tmp/c.log 2>&1 &) ; sleep 4; wget -qO- http://127.0.0.1:20081/ | head -3; tail -3 /tmp/c.log' &
t traefik 90 traefik:v3 traefik:v3 traefik version &
t haproxy 90 haproxy:alpine haproxy:alpine sh -c 'printf "defaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\nfrontend f\n bind 127.0.0.1:20082\n http-request return status 200 content-type text/plain string ok\n" >/tmp/h.cfg; haproxy -c -f /tmp/h.cfg && (haproxy -f /tmp/h.cfg -db >/tmp/h.log 2>&1 &); sleep 3; wget -qO- http://127.0.0.1:20082/; tail -3 /tmp/h.log' &
t mongo 150 mongo:7 mongo:7 sh -c 'mongod --port 20017 --bind_ip 127.0.0.1 --fork --logpath /tmp/m.log --dbpath /tmp; sleep 5; mongosh --port 20017 --quiet --eval "db.runCommand({ping:1})"; tail -3 /tmp/m.log | cut -c1-300' &
t rabbit 240 rabbitmq:3-alpine rabbitmq:3-alpine sh -c 'rabbitmq-server -detached; sleep 40; rabbitmqctl status | head -15' &
t influx 150 influxdb:2-alpine influxdb:2-alpine sh -c '(influxd --http-bind-address 127.0.0.1:20086 >/tmp/i.log 2>&1 &); sleep 12; wget -qO- http://127.0.0.1:20086/health; tail -3 /tmp/i.log | cut -c1-300' &
wait
