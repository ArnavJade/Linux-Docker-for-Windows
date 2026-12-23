#!/bin/bash
# Real-image compatibility sweep. Usage (Git Bash): scripts/sweep.sh [-j N] [NAME...]
# Every test is one container on the bridge network; PASS = its output matches the
# pattern. Logs: .harness/logs/sweep-NAME.log. A test whose command starts with
# `@PORT PATH` leaves the image's own command running and fetches that URL through -p.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.." || exit 1
W=target/release/winlinux.exe L=.harness/logs J=3
mkdir -p $L
[ "$1" = -j ] && { J=$2; shift 2; }

# name | timeout s | pattern | image | options before the image | command (sh -c) or @PORT PATH
tests() { cat <<'T'
hello|30|Hello from Docker|hello-world||
busybox|30|^[34][0-9][0-9]$|busybox||busybox --list | wc -l
gcc|200|^thr$|gcc:14||cd /tmp; printf '#include <pthread.h>\n#include <stdio.h>\nvoid*f(void*a){puts("thr");return 0;}\nint main(){pthread_t t;pthread_create(&t,0,f,0);pthread_join(t,0);return 0;}' >p.c && gcc -pthread p.c -o p && ./p
rust|250|Hello, world|rust:1-alpine||cd /tmp && cargo new x -q && cd x && cargo run
go|250|^go-ok$|golang:1.23-alpine||cd /tmp && printf 'package main\nfunc main(){println("go-ok")}' >m.go && go run m.go 2>&1
php|60|^\[1,2\]$|php:8.3-cli||php -r 'echo json_encode([1,2]),PHP_EOL;'
phpapache|90|<title>PHP|php:8.3-apache||echo '<?php phpinfo();' >/var/www/html/i.php; (apache2-foreground >/tmp/l 2>&1 &); sleep 4; curl -s http://127.0.0.1/i.php | head -c 3000
ruby|60|^ok$|ruby:3.3-alpine||ruby -e 't=Thread.new{puts "thr"};t.join; pid=fork{puts "child"}; Process.wait(pid); puts "ok"'
perl|60|^parent$|perl:5||perl -e 'my $p=fork; if(!$p){print "child\n";exit 0} waitpid($p,0); print "parent\n"'
dotnet|60|Microsoft.NETCore.App|mcr.microsoft.com/dotnet/runtime:8.0||dotnet --info
elixir|90|^3-hi$|elixir:1.17-alpine||elixir -e '{o,0}=System.cmd("echo",["hi"]); IO.puts "#{1+2}-#{String.trim(o)}"'
pip|150|^2\.|python:3.12-slim||pip install -q --no-cache-dir requests && python -c 'import requests;print(requests.__version__)'
debian|200|^figlet-ok|debian:12-slim||apt-get update -qq && apt-get install -yqq figlet >/dev/null && figlet x >/dev/null && echo figlet-ok
ubuntu|350|^HTTP/|ubuntu:24.04||apt-get update -qq && apt-get install -yqq curl >/dev/null && curl -sI https://example.com | head -3
fedora|250|bin/which|fedora:41||dnf -yq install which && which which
arch|250|bin/which|archlinux||pacman -Sy --noconfirm which && which which
suse|300|bin/which|opensuse/leap||zypper -n in which; which which
amazon|250|bin/which|amazonlinux:2023||dnf -yq install which && which which
httpd|60|It works|httpd:alpine||@80 /
memcached|60|^VALUE k|memcached:alpine||memcached -u root -d; sleep 2; printf 'set k 0 0 1\r\nv\r\nget k\r\nquit\r\n' | nc 127.0.0.1 11211
caddy|60|Caddy works|caddy:alpine||@80 /
traefik|60|Version: +3|traefik:v3||traefik version
haproxy|60|^haok|haproxy:alpine||printf 'defaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\nfrontend f\n bind *:8080\n http-request return status 200 content-type text/plain string haok\n' >/tmp/h.cfg; (haproxy -f /tmp/h.cfg -db >/tmp/h.log 2>&1 &); sleep 2; wget -qO- http://127.0.0.1:8080/
mongo|150|ok: 1|mongo:7||mongod --fork --logpath /tmp/m.log --dbpath /tmp; mongosh --quiet --eval 'db.t.insertOne({a:1}); db.runCommand({ping:1})'; tail -3 /tmp/m.log | cut -c1-300
rabbit|200|RabbitMQ version|rabbitmq:3-alpine||(rabbitmq-server >/tmp/r.log 2>&1 &); sleep 40; rabbitmqctl status | head -15; tail -5 /tmp/r.log
influx|90|"name":"bolt","status":"pass"|influxdb:2-alpine||(influxd >/tmp/i.log 2>&1 &); sleep 12; wget -qO- http://127.0.0.1:8086/health; tail -3 /tmp/i.log | cut -c1-300
mysql|200|^42$|mysql:8|-e MYSQL_ROOT_PASSWORD=pw|(docker-entrypoint.sh mysqld >/tmp/l 2>&1 &); for i in $(seq 90); do grep -q 'port: 3306' /tmp/l && break; sleep 1; done; mysql -h127.0.0.1 -uroot -ppw -N -e 'select 6*7'; tail -4 /tmp/l
postgres|120|^42$|postgres:17|-e POSTGRES_PASSWORD=pw|(docker-entrypoint.sh postgres >/tmp/l 2>&1 &); for i in $(seq 60); do [ $(grep -c 'ready to accept' /tmp/l) = 2 ] && break; sleep 1; done; PGPASSWORD=pw psql -h 127.0.0.1 -U postgres -Atc 'select 6*7'; tail -4 /tmp/l
nats|40|server_id|nats:2||@8222 /varz -m 8222
registry|40|repositories|registry:2||@5000 /v2/_catalog
prometheus|60|Healthy|prom/prometheus||@9090 /-/healthy
grafana|120|"database": *"ok"|grafana/grafana||@3000 /api/health
vault|60|"initialized":true|hashicorp/vault||@8200 /v1/sys/health
deno|60|^deno-3$|denoland/deno:alpine||deno eval 'console.log("deno-"+(1+2))'
bun|60|^bun-3$|oven/bun:alpine||bun -e 'console.log("bun-"+(1+2))'
nodeapp|200|^node-ok$|node:22-slim||cd /tmp && npm init -y >/dev/null && npm i --silent express >/dev/null 2>&1; node -e 'const a=require("express")();a.get("/",(q,r)=>r.send("node-ok\n"));const s=a.listen(3000,async()=>{console.log(await (await fetch("http://127.0.0.1:3000/")).text());s.close()})'
tomcat|120|Apache Tomcat|tomcat:10||@8080 /
couchdb|120|Welcome|couchdb:3|-e COUCHDB_USER=admin -e COUCHDB_PASSWORD=b|@5984 /
julia|120|^jl-3$|julia:1||julia -e 'println("jl-",1+2)'
elastic|200|cluster_name|elasticsearch:8.15.0|-e discovery.type=single-node -e xpack.security.enabled=false -e ES_JAVA_OPTS=-Xmx512m|@9200 /
minio|60|^HTTP/1.1 200|quay.io/minio/minio||@9000 /minio/health/live server /data
consul|60|127.0.0.1:8300|hashicorp/consul||@8500 /v1/status/leader agent -dev -client 0.0.0.0
etcd|60|"health": *"true"|quay.io/coreos/etcd:v3.5.17||@2379 /health /usr/local/bin/etcd --listen-client-urls http://0.0.0.0:2379 --advertise-client-urls http://127.0.0.1:2379
mosquitto|40|^mq-ok$|eclipse-mosquitto:2||mosquitto -d -p 1883; sleep 1; (mosquitto_sub -t a -C 1 & sleep 1; mosquitto_pub -t a -m mq-ok; wait)
gitea|90|<title>|gitea/gitea:1||@3000 /
ghost|150|<title>|ghost:5-alpine|-e NODE_ENV=development -e url=http://localhost:2368|@2368 /
kafka|150|^kafka-ok$|apache/kafka:3.9.0||(/etc/kafka/docker/run >/tmp/k.log 2>&1 &); cd /opt/kafka/bin; for i in $(seq 60); do grep -q 'Kafka Server started' /tmp/k.log && break; sleep 1; done; echo kafka-ok | ./kafka-console-producer.sh --bootstrap-server localhost:9092 --topic t; ./kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic t --from-beginning --max-messages 1; tail -3 /tmp/k.log
cassandra|300|^ *42$|cassandra:5|-e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=100M|(docker-entrypoint.sh cassandra -f >/tmp/c.log 2>&1 &); for i in $(seq 200); do grep -q 'Starting listening for CQL' /tmp/c.log && break; sleep 1; done; sleep 2; cqlsh -e "create keyspace k with replication={'class':'SimpleStrategy','replication_factor':1}; create table k.t(a int primary key); insert into k.t(a) values(42); select a from k.t"; tail -3 /tmp/c.log
clickhouse|150|^42$|clickhouse/clickhouse-server:24.8-alpine||(/entrypoint.sh >/tmp/c.log 2>&1 &); for i in $(seq 60); do clickhouse-client -q 'select 1' >/dev/null 2>&1 && break; sleep 1; done; clickhouse-client -q 'create table t(a Int32) engine=MergeTree order by a; insert into t select number from numbers(100000); select max(a)-99957 from t'; tail -3 /tmp/c.log
valkey|40|^PONG$|valkey/valkey:8-alpine||(valkey-server >/tmp/l 2>&1 &); sleep 2; valkey-cli ping
nginx|40|Welcome to nginx|nginx:latest||@80 /
jenkins|240|Unlock Jenkins|jenkins/jenkins:lts-jdk21|-e JAVA_OPTS=-Xmx512m|@8080 /login
dart|120|^dart-3$|dart:stable||cd /tmp && echo 'void main(){print("dart-${1+2}");}' >a.dart && dart compile exe a.dart -o a >/dev/null && ./a
varnish|60|Varnish is running|varnish:7-alpine||@80 /
meili|60|"status":"available"|getmeili/meilisearch:v1.12||@7700 /health
qdrant|60|qdrant - vector|qdrant/qdrant:v1.12.4||@6333 /
loki|90|^ready|grafana/loki:3.3.2||@3100 /ready
fluentbit|40|"message"=>"dummy"|fluent/fluent-bit:3.2-debug||timeout 5 /fluent-bit/bin/fluent-bit -i dummy -o stdout -f 1
telegraf|60|^> mem,|telegraf:1.33-alpine||telegraf --test --input-filter mem:cpu --config /etc/telegraf/telegraf.conf
s6nginx|120|Welcome to our server|linuxserver/nginx||@80 /
drupal|90|Drupal|drupal:11-apache||@80 /core/install.php
nextcloud|240|<title>|nextcloud:30-apache||@80 /
neo4j|150|neo4j_version|neo4j:5|-e NEO4J_AUTH=none -e NEO4J_server_memory_heap_max__size=512m|@7474 /
cockroach|120|^ *42$|cockroachdb/cockroach:v24.3.1||cd /cockroach; (./cockroach start-single-node --insecure --store=/tmp/c >/tmp/l 2>&1 &); for i in $(seq 60); do ./cockroach sql --insecure -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done; ./cockroach sql --insecure -e 'select 6*7'; tail -3 /tmp/l
n8n|200|<title>n8n|n8nio/n8n||@5678 /
numpy|250|^np-ok$|python:3.12-slim||pip install -q --no-cache-dir numpy pandas scipy && python -c 'import numpy as n,pandas as p,scipy.linalg as l;a=n.random.rand(400,400);u,s,v=l.svd(a);assert n.allclose(u*s@v,a);print(p.DataFrame(a).describe().shape);print("np-ok")'
wordpress|90|<title>WordPress|wordpress:php8.3-apache||@80 /wp-admin/setup-config.php
T
}

one() {
  IFS='|' read -r n to pat img opts cmd <<<"$1"
  log=$L/sweep-$n.log
  # an image on disk is used as it is: every pull counts against Docker Hub's rate limit
  $W images | tr -d '\r' | grep -q "\(^\|/\)$img\$" || timeout 900 $W pull "$img" >$L/sweep-$n.pull.log 2>&1 || { echo "PULL-FAIL $n"; return; }
  s=$(date +%s)
  export WINLINUX_WARN=1
  if [[ $cmd == @* ]]; then
    read -r port path args <<<"${cmd#@}"
    hp=$((30000 + $(cksum <<<"$n" | cut -d' ' -f1) % 9000))
    $W run --network bridge -p "127.0.0.1:$hp:$port" $opts "$img" $args >"$log" 2>&1 &
    pid=$!
    while kill -0 $pid 2>/dev/null && [ $(($(date +%s) - s)) -lt "$to" ]; do
      curl -siL -m 5 "http://127.0.0.1:$hp$path" >$log.http 2>/dev/null
      grep -qE "$pat" $log.http && break
      sleep 1
    done
    kill $pid 2>/dev/null; wait $pid 2>/dev/null; rc=-
    cat $log.http >>"$log" 2>/dev/null; rm -f $log.http
  elif [ -n "$cmd" ]; then
    timeout "$to" $W run --network bridge $opts --entrypoint sh "$img" -c "$cmd" >"$log" 2>&1 </dev/null; rc=$?
  else
    timeout "$to" $W run --network bridge $opts "$img" >"$log" 2>&1 </dev/null; rc=$?
  fi
  r=FAIL; tr -d '\r' <"$log" | grep -qE "$pat" && r=PASS
  echo "$r $n rc=$rc $(($(date +%s) - s))s"
}
export -f one; export W L

want=" $* "
tests | while IFS= read -r line; do
  n=${line%%|*}
  [ "$want" = "  " ] || [[ $want == *" $n "* ]] || continue
  printf '%s\0' "$line"
done | xargs -0 -P "$J" -I{} bash -c 'one "$1"' _ {} | tee $L/sweep-summary.txt
