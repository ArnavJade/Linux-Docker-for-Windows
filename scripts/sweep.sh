#!/bin/bash
# Real-image compatibility sweep. Usage (Git Bash): scripts/sweep.sh [-j N] [NAME...]
# Every test is one container on the bridge network; PASS = its output matches the
# pattern. Logs: .harness/logs/sweep-NAME.log. A test whose command starts with
# `@PORT PATH [ARGS]` leaves the image's own command running and fetches that URL through -p.
# SHARD=I/N runs every N-th test from the I-th. CLEAN=1 gives each test an own store and deletes
# it. W=docker runs them in Docker on Linux, to see whether a test is right.
# A test that fails runs once more with --strace, and diverge.py compares that with tests/record
# (docs/FASTER.md): sweep-NAME.why. TRACE=1 does so for all tests, to see what differs anyway.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.." || exit 1
W=${W:-target/release/winlinux.exe} L=.harness/logs J=3 # W=docker: the reference
[ $W = docker ] && L=$L/docker
mkdir -p $L
[ "$1" = -j ] && { J=$2; shift 2; }

# name | timeout s | pattern | image | options before the image | command (sh -c) or @PORT PATH
tests() { cat <<'T'
hello|30|Hello from Docker|hello-world||
busybox|30|^[34][0-9][0-9]$|busybox||busybox --list | wc -l
gcc|200|^thr$|gcc:14||cd /tmp; printf '#include <pthread.h>\n#include <stdio.h>\nvoid*f(void*a){puts("thr");return 0;}\nint main(){pthread_t t;pthread_create(&t,0,f,0);pthread_join(t,0);return 0;}' >p.c && gcc -pthread p.c -o p && ./p
rust|250|Hello, world|rust:1-alpine||cd /tmp && cargo new x -q && cd x && cargo run
go|250|^go-ok$|golang:1.23-alpine||cd /tmp && printf 'package main\nfunc main(){println("go-ok")}' >m.go && go run m.go 2>&1
asan|200|^found heap-use-after-free$|gcc:14||cd /tmp; printf '#include <stdlib.h>\nint main(int c,char**v){char*p=malloc(8);free(p);return p[c];}' >a.c && gcc -g -fsanitize=address a.c -o a && ./a >l 2>&1; grep -o 'heap-use-after-free on' l | sed 's/^/found /; s/ on$//' | head -1; tail -20 l
tsan|200|^found data race$|gcc:14||cd /tmp; printf '#include <pthread.h>\nint g;void*f(void*a){g++;return 0;}int main(){pthread_t t;pthread_create(&t,0,f,0);g++;pthread_join(t,0);return 0;}' >t.c && gcc -g -fsanitize=thread t.c -o t && ./t >l 2>&1; grep -o 'Sanitizer: data race' l | sed 's/.*:/found/' | head -1; tail -20 l
gorace|400|^found DATA RACE 2$|golang:1.23||cd /tmp && printf 'package main\nimport "sync"\nfunc main(){x:=0;var w sync.WaitGroup;w.Add(2);for i:=0;i<2;i++{go func(){x++;w.Done()}()};w.Wait();println("sum",x)}' >r.go && go build -race -o r r.go && ./r >l 2>&1; echo "found $(grep -o 'DATA RACE' l | head -1) $(sed -n 's/^sum //p' l)"; tail -20 l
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
nextcloud|560|<title>|nextcloud:30-apache||@80 /
neo4j|150|neo4j_version|neo4j:5|-e NEO4J_AUTH=none -e NEO4J_server_memory_heap_max__size=512m|@7474 /
cockroach|120|^ *42$|cockroachdb/cockroach:v24.3.1||cd /cockroach; (./cockroach start-single-node --insecure --store=/tmp/c >/tmp/l 2>&1 &); for i in $(seq 60); do ./cockroach sql --insecure -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done; ./cockroach sql --insecure -e 'select 6*7'; tail -3 /tmp/l
n8n|200|<title>n8n|n8nio/n8n||@5678 /
numpy|250|^np-ok$|python:3.12-slim||pip install -q --no-cache-dir numpy pandas scipy && python -c 'import numpy as n,pandas as p,scipy.linalg as l;a=n.random.rand(400,400);u,s,v=l.svd(a);assert n.allclose(u*s@v,a);print(p.DataFrame(a).describe().shape);print("np-ok")'
wordpress|90|<title>WordPress|wordpress:php8.3-apache||@80 /wp-admin/setup-config.php
mariadb|150|^42$|mariadb:11|-e MARIADB_ROOT_PASSWORD=pw|(docker-entrypoint.sh mariadbd >/tmp/l 2>&1 &); for i in $(seq 90); do grep -q 'port: 3306' /tmp/l && break; sleep 1; done; mariadb -h127.0.0.1 -uroot -ppw -N -e 'select 6*7'; tail -4 /tmp/l
percona|200|^42$|percona:8.0|-e MYSQL_ROOT_PASSWORD=pw|(/docker-entrypoint.sh mysqld >/tmp/l 2>&1 &); for i in $(seq 120); do grep -q 'port: 3306' /tmp/l && break; sleep 1; done; mysql -h127.0.0.1 -uroot -ppw -N -e 'select 6*7'; tail -4 /tmp/l
pgvector|120|^5$|pgvector/pgvector:pg17|-e POSTGRES_PASSWORD=pw|(docker-entrypoint.sh postgres >/tmp/l 2>&1 &); for i in $(seq 60); do [ $(grep -c 'ready to accept' /tmp/l) = 2 ] && break; sleep 1; done; PGPASSWORD=pw psql -q -h 127.0.0.1 -U postgres -Atc 'create extension vector' -c "select '[1,2]'::vector <-> '[4,6]'"; tail -3 /tmp/l
timescale|150|^t$|timescale/timescaledb:2.17.2-pg16|-e POSTGRES_PASSWORD=pw|(docker-entrypoint.sh postgres >/tmp/l 2>&1 &); for i in $(seq 90); do [ $(grep -c 'ready to accept' /tmp/l) = 2 ] && break; sleep 1; done; PGPASSWORD=pw psql -h 127.0.0.1 -U postgres -Atc "select count(*)>0 from timescaledb_information.jobs"; tail -3 /tmp/l
redisstack|90|^"?v1|redis/redis-stack-server:7.4.0-v1||(/entrypoint.sh >/tmp/l 2>&1 &); for i in $(seq 40); do redis-cli ping >/dev/null 2>&1 && break; sleep 1; done; redis-cli json.set a '$' '{"k":"v1"}'; redis-cli json.get a k; tail -3 /tmp/l
opensearch|240|"cluster_name"|opensearchproject/opensearch:2.18.0|-e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true -e _JAVA_OPTIONS=-Xms512m -e OPENSEARCH_JAVA_OPTS=-Xmx1g|@9200 /
solr|150|"status":0|solr:9-slim||@8983 /solr/admin/info/system?wt=json&indent=off
zookeeper|90|^zk-ok$|zookeeper:3.9||(/docker-entrypoint.sh zkServer.sh start-foreground >/tmp/l 2>&1 &); sleep 8; zkCli.sh create /a zk-ok >/dev/null 2>&1; zkCli.sh get /a 2>/dev/null | grep zk; tail -3 /tmp/l
surreal|60|^HTTP/1.1 200|surrealdb/surrealdb:v2.1.4||@8000 /health start --user root --pass root memory
questdb|90|<title>|questdb/questdb:8.2.1||@9000 /
arango|120|"version"|arangodb:3.12|-e ARANGO_NO_AUTH=1|@8529 /_api/version
rethink|60|<title>RethinkDB|rethinkdb:2.4||@8080 /
scylla|240|^ *42|scylladb/scylla:6.2||(/docker-entrypoint.py --smp 1 --memory 750M --overprovisioned 1 --developer-mode 1 >/tmp/l 2>&1 &); for i in $(seq 150); do cqlsh -e 'describe cluster' >/dev/null 2>&1 && break; sleep 1; done; cqlsh -e "create keyspace k with replication={'class':'SimpleStrategy','replication_factor':1}; create table k.t(a int primary key); insert into k.t(a) values(42); select a from k.t"; tail -5 /tmp/l | cut -c1-300
typesense|60|"ok":true|typesense/typesense:27.1||@8108 /health --data-dir /tmp --api-key=x
weaviate|60|^HTTP/1.1 200|semitechnologies/weaviate:1.27.5|-e PERSISTENCE_DATA_PATH=/tmp/w -e CLUSTER_HOSTNAME=n1 -e AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true|@8080 /v1/.well-known/ready
chroma|90|heartbeat|chromadb/chroma:0.5.23||@8000 /api/v1/heartbeat
keycloak|240|"issuer"|quay.io/keycloak/keycloak:26.0||@8080 /realms/master/.well-known/openid-configuration start-dev
logstash|240|^ls-ok|logstash:8.15.0|-e LS_JAVA_OPTS=-Xmx1g -e XPACK_MONITORING_ENABLED=false|logstash -e 'input { generator { count => 1 message => "ls-ok" } } output { stdout { codec => line { format => "%{message}" } } }' 2>&1 | tail -20
jaeger|60|<title>|jaegertracing/all-in-one:1.63.0||@16686 /
zipkin|90|"status" *: *"UP"|openzipkin/zipkin:3||@9411 /health
otel|60|^HTTP/1.1 200|otel/opentelemetry-collector-contrib:0.115.1||@8888 /metrics --config=/etc/otelcol-contrib/config.yaml --set=service::telemetry::metrics::address=0.0.0.0:8888
kibana|240|<title>Elastic|kibana:8.15.0||@5601 /status
envoy|60|^LIVE|envoyproxy/envoy:v1.32-latest||@9901 /ready --config-yaml {"admin":{"address":{"socket_address":{"address":"0.0.0.0","port_value":9901}}}}
kong|120|"message"|kong:3.8|-e KONG_DATABASE=off|@8000 /
squid|60|^HTTP/1.1 400|ubuntu/squid:latest||@3128 /
unbound|60|^[0-9.]+$|alpine:3.20||apk add -q unbound bind-tools && printf 'server:\n username: ""\n chroot: ""\n use-syslog: no\n local-data: "a.test. A 10.1.2.3"\n' >/tmp/u.conf && (unbound -d -c /tmp/u.conf >/tmp/l 2>&1 &) && sleep 2 && dig +short @127.0.0.1 a.test; dig @127.0.0.1 a.test | head -12; tail -5 /tmp/l
mailpit|40|<title>Mailpit|axllent/mailpit:v1.21||@8025 /
vaultwarden|60|^HTTP/1.1 200|vaultwarden/server:1.32.7|-e I_REALLY_WANT_VOLATILE_STORAGE=true|@80 /alive
uptimekuma|120|<title>Uptime Kuma|louislam/uptime-kuma:1||@3001 /setup
portainer|60|<title>Portainer|portainer/portainer-ce:2.21.5||@9000 /
homeassistant|240|<title>Home Assistant|homeassistant/home-assistant:2024.12||@8123 /onboarding.html
jellyfin|150|^HTTP/1.1 200|jellyfin/jellyfin:10.10.3||@8096 /health
adminer|60|<title>Login - Adminer|adminer:4||@8080 /
phpmyadmin|60|phpMyAdmin|phpmyadmin:5||@80 /
mediawiki|90|MediaWiki|mediawiki:1.42||@80 /
redmine|200|<title>Redmine|redmine:6-alpine|-e REDMINE_DB_SQLITE=/tmp/r.db -e SECRET_KEY_BASE=x|@3000 /
nexus|360|Sonatype Nexus|sonatype/nexus3:3.75.1|-e INSTALL4J_ADD_VM_PARAMS=-Xmx900m|@8081 /
sonarqube|360|"status":"[US]|sonarqube:10-community|-e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true|@9000 /api/system/status
jupyter|120|<title>|quay.io/jupyter/minimal-notebook:python-3.12||@8888 /login
codeserver|90|<title>|codercom/code-server:4.95.3||@8080 /login
nodered|90|<title>Node-RED|nodered/node-red:4.0||@1880 /
maven|250|^mvn-ok|maven:3.9-eclipse-temurin-21||cd /tmp && mvn -q -B archetype:generate -DgroupId=a -DartifactId=b -DarchetypeArtifactId=maven-archetype-quickstart -DarchetypeVersion=1.5 >/dev/null 2>/tmp/e; cd b && mvn -q -B package >/tmp/l 2>&1 && java -cp target/b-1.0-SNAPSHOT.jar a.App && echo mvn-ok; tail -5 /tmp/l
gradle|300|^BUILD SUCCESSFUL|gradle:8-jdk21-alpine||mkdir -p /tmp/g/src/main/java && cd /tmp/g && echo 'plugins { id "java" }' >build.gradle && touch settings.gradle && echo 'class A { }' >src/main/java/A.java && gradle build --offline 2>&1 | tail -12
javac|120|^java-3$|eclipse-temurin:21-jdk||cd /tmp && printf 'public class A{public static void main(String[] a){System.out.println("java-"+java.util.stream.IntStream.of(1,2).parallel().sum());}}' >A.java && javac A.java && java A
dotnetsdk|400|^Hello, World|mcr.microsoft.com/dotnet/sdk:8.0||cd /tmp && dotnet new console -o a >/dev/null && cd a && dotnet run
aspnet|60|^HTTP/1.1 200|mcr.microsoft.com/dotnet/samples:aspnetapp||@8080 /healthz
powershell|60|^ps-3$|mcr.microsoft.com/powershell:latest||pwsh -NoProfile -c '"ps-$(1+2)"'
swift|250|^sw-3$|swift:6.0||cd /tmp && echo 'print("sw-\(1+2)")' >a.swift && swiftc a.swift -o a && ./a
haskell|300|^hs-3$|haskell:9.10-slim-bookworm||cd /tmp && echo 'main = putStrLn ("hs-" ++ show (1+2))' >a.hs && ghc -v0 a.hs -o a && ./a
erlang|60|^erl-3$|erlang:27-alpine||erl -noshell -eval 'io:format("erl-~p~n",[1+2]),halt().'
ocaml|150|^ml-3$|ocaml/opam:alpine-3.20-ocaml-5.2||cd /tmp && echo 'let () = Printf.printf "ml-%d\n" (1+2)' >a.ml && opam exec -- ocamlfind ocamlopt -package str a.ml -o a 2>/dev/null || opam exec -- ocamlopt a.ml -o a; ./a
clojure|150|^clj-3$|clojure:temurin-21-tools-deps-alpine||clojure -M -e '(println (str "clj-" (+ 1 2)))'
rbase|90|^\[1\] 5\.5|r-base:4.4.2||Rscript -e 'print(mean(1:10)); m<-lm(dist~speed,cars); print(coef(m))'
pypy|60|^pypy-3|pypy:3.10-slim||pypy3 -c 'import sys;print(sys.implementation.name+"-"+str(sum([1,2])))'
crystal|200|^cr-3$|crystallang/crystal:1.14-alpine||cd /tmp && echo 'c=Channel(Int32).new; spawn{c.send 3}; puts "cr-#{c.receive}"' >a.cr && crystal run a.cr
nim|200|^nim-3$|nimlang/nim:2.2.0-alpine||cd /tmp && echo 'echo "nim-", 1+2' >a.nim && nim c -r --hints:off a.nim
composer|200|^composer-ok|composer:2||cd /tmp && composer -q require monolog/monolog 2>&1 | tail -5; php -r 'require "vendor/autoload.php"; new Monolog\Logger("a"); echo "composer-ok\n";'
rails|400|^rails-ok|ruby:3.3||gem install -q --no-document rails >/dev/null && cd /tmp && rails new a --minimal -q >/tmp/l 2>&1; cd a && bin/rails runner 'puts "rails-ok"'; tail -3 /tmp/l
django|200|^django-200|python:3.12-slim||pip install -q --no-cache-dir django 2>/dev/null && cd /tmp && django-admin startproject a && cd a && python manage.py migrate -v0 && (python manage.py runserver 8000 >/tmp/l 2>&1 &) && sleep 5 && python -c 'import urllib.request as u;print("django-%d"%u.urlopen("http://127.0.0.1:8000/").status)'
torch|600|^torch-ok|python:3.12-slim||pip install -q --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch 2>/dev/null; python -c 'import torch as t;x=t.rand(300,300);l=t.nn.Linear(300,1);l(x).sum().backward();print("torch-ok",t.linalg.det(t.eye(3)).item())'
nextjs|400|^HTTP/1.1 200|node:22||cd /tmp && npx --yes create-next-app@15 a --js --no-eslint --no-tailwind --no-src-dir --app --no-turbopack --import-alias '@/*' --use-npm >/tmp/l 2>&1; cd a && npx next build >>/tmp/l 2>&1; (npx next start >>/tmp/l 2>&1 &); sleep 8; curl -si http://127.0.0.1:3000/ | head -1; tail -5 /tmp/l
chrome|200|<title>Example Domain|zenika/alpine-chrome:124||chromium-browser --headless --no-sandbox --disable-gpu --dump-dom https://example.com 2>/tmp/l | head -8; tail -5 /tmp/l | cut -c1-300
selenium|150|"ready": *true|selenium/standalone-chrome:131.0|--shm-size 512m|@4444 /status
playwright|200|^pw-Example Domain|mcr.microsoft.com/playwright/python:v1.49.0-noble||pip install -q playwright==1.49.0 2>/dev/null; python3 -c 'from playwright.sync_api import sync_playwright as s;p=s().start();b=p.firefox.launch();g=b.new_page();g.goto("https://example.com");print("pw-"+g.title());b.close();p.stop()'
libreoffice|250|^%PDF|debian:12-slim||apt-get update -qq && apt-get install -yqq --no-install-recommends libreoffice-writer-nogui >/dev/null 2>&1; echo hi >/tmp/a.txt; cd /tmp && soffice --headless --convert-to pdf a.txt >/dev/null 2>&1; head -c 8 a.pdf; echo
ffmpeg|90|^ff-ok|linuxserver/ffmpeg:7.1-cli-ls14||ffmpeg -v error -f lavfi -i testsrc=d=2:s=640x360 -c:v libx264 -y /tmp/a.mp4 && ffmpeg -v error -i /tmp/a.mp4 -f null - && echo ff-ok
imagemagick|60|^64x64|dpokidov/imagemagick:7.1.1-41||magick -size 640x640 plasma: -resize 64x64 /tmp/a.png && magick identify -format '%wx%h\n' /tmp/a.png
pandoc|60|<h1 id="hi">|pandoc/core:3.6||echo '# hi' | pandoc -t html
terraform|120|^tf-ok|hashicorp/terraform:1.10||cd /tmp && printf 'terraform {\n required_providers {\n  random = { source = "hashicorp/random" }\n }\n}\nresource "random_id" "a" { byte_length = 4 }\n' >a.tf && terraform init -no-color >/tmp/l 2>&1 && terraform apply -auto-approve -no-color | tail -3 && echo tf-ok; tail -4 /tmp/l
ansible|150|"ping": "pong"|alpine/ansible:2.18.1||ansible localhost -m ping
awscli|60|^aws-cli/2|amazon/aws-cli:2.22.12||aws --version
trivy|60|^Version|aquasec/trivy:0.58.0||trivy --version
kubectl|40|gitVersion|alpine/k8s:1.31.3||kubectl version --client -o yaml
git|60|^commit |alpine/git:v2.47.1||git clone -q --depth 1 https://github.com/octocat/Hello-World /tmp/a && git -C /tmp/a log -1
nix|250|^nix-ok|nixos/nix:2.24.10||nix-shell -p hello --run 'hello >/dev/null && echo nix-ok' 2>&1 | tail -5
rocky|200|bin/which|rockylinux:9||dnf -yq install which >/dev/null; which which
ubi|60|^VERSION_ID="?9|registry.access.redhat.com/ubi9/ubi-minimal||cat /etc/os-release
void|200|bin/file|ghcr.io/void-linux/void-glibc-busybox:latest||xbps-install -Syu xbps >/dev/null 2>&1; xbps-install -Sy file >/dev/null 2>&1; which file
gentoo|90|^Portage|gentoo/stage3:latest||emerge --version
kali|200|bin/nmap|kalilinux/kali-rolling||apt-get update -qq && apt-get install -yqq nmap >/dev/null 2>&1; nmap -sT -p 9 127.0.0.1 >/dev/null && which nmap
minecraft|200|^mc-ok|eclipse-temurin:21-jre||cd /tmp && curl -sLo s.jar https://piston-data.mojang.com/v1/objects/4707d00eb834b446575d89a61a11b5d548d8c001/server.jar; echo eula=true >eula.txt; (sleep 90; echo stop) | timeout 150 java -Xmx900m -jar s.jar nogui >/tmp/l 2>&1; grep -q 'Done (' /tmp/l && echo mc-ok; tail -3 /tmp/l
ollama|60|Ollama is running|ollama/ollama:0.5.4||@11434 /
syncthing|60|<title|syncthing/syncthing:1.28||@8384 /
whoami|30|^Hostname: |traefik/whoami:v1.10||@80 /
gotify|60|<title>Gotify|gotify/server:2.6.1||@80 /
httpbin|60|"url": |kennethreitz/httpbin||@80 /get
freshrss|60|FreshRSS|freshrss/freshrss:1.24.3||@80 /
matomo|60|Matomo|matomo:5-apache||@80 /
metabase|240|"status":"ok"|metabase/metabase:v0.51.5||@3000 /api/health
emqx|120|is running|emqx/emqx:5.8.3||@18083 /status
victoria|40|VictoriaMetrics|victoriametrics/victoria-metrics:v1.107.0||@8428 /
tarantool|40|^t-3$|tarantool/tarantool:3||echo 'print("t-" .. (1+2)) os.exit(0)' >/tmp/a.lua && env -i PATH=$PATH tarantool /tmp/a.lua
flink|120|"taskmanagers"|flink:1.20||@8081 /overview jobmanager
spark|180|^Pi is roughly 3|apache/spark:3.5.3||/opt/spark/bin/run-example SparkPi 2
tensorflow|180|^tf-6$|tensorflow/tensorflow:2.18.0||python -c 'import tensorflow as tf; print("tf-%d" % tf.reduce_sum(tf.ones([2,3])))'
mssql|240|^ *3 *$|mcr.microsoft.com/mssql/server:2022-latest|-e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Passw0rd_x1|/opt/mssql/bin/sqlservr >/tmp/l 2>&1 & for i in $(seq 100); do sleep 2; kill -0 $! 2>/dev/null || break; /opt/mssql-tools18/bin/sqlcmd -C -l 2 -S 127.0.0.1 -U sa -P Passw0rd_x1 -h -1 -Q "set nocount on; select 1+2" && break; done; tail -40 /tmp/l | cut -c1-200
activemq|90|^HTTP/1.1 [24]0[01]|apache/activemq-classic:6.1.4||@8161 /
nocodb|150|^HTTP/1.1 200|nocodb/nocodb:0.258.0||@8080 /api/v1/health
trino|240|"starting":false|trinodb/trino:467||@8080 /v1/info
adguard|40|AdGuard Home|adguard/adguardhome:v0.107.55||@3000 /install.html
rstudio|90|RStudio|rocker/rstudio:4.4.2|-e DISABLE_AUTH=true|@8787 /
postgis|120|^POINT\(3 4\)$|postgis/postgis:17-3.5|-e POSTGRES_PASSWORD=pw|(docker-entrypoint.sh postgres >/tmp/l 2>&1 &); for i in $(seq 90); do psql -h127.0.0.1 -Upostgres -Atc 'create extension if not exists postgis; select ST_AsText(ST_Point(3,4))' 2>/dev/null && break; sleep 1; done; tail -4 /tmp/l
verdaccio|60|Verdaccio|verdaccio/verdaccio:6||@4873 /
gogs|60|Gogs|gogs/gogs:0.13||@3000 /install
wiremock|60|^HTTP/1.1 200|wiremock/wiremock:3.10.0||@8080 /__admin/mappings
swaggerui|40|Swagger UI|swaggerapi/swagger-ui:v5.18.2||@8080 /
plantuml|90|PlantUML|plantuml/plantuml-server:jetty-v1.2024.8||@8080 /
directus|150|^HTTP/1.1 200|directus/directus:11.3.5|-e SECRET=x -e ADMIN_EMAIL=a@example.com -e ADMIN_PASSWORD=pw|@8055 /server/ping
filebrowser|40|File Browser|filebrowser/filebrowser:v2.31.2||@80 /
crate|120|"cluster_name"|crate:5.9||@4200 / crate -Cdiscovery.type=single-node
rabbit4|120|RabbitMQ Management|rabbitmq:4-management||@15672 /
airflow|240|"scheduler"|apache/airflow:2.10.4||@8080 /health standalone
nifi|240|^HTTP/1.1 [234]|apache/nifi:1.28.1|-e NIFI_WEB_HTTP_PORT=8080|@8080 /nifi/
mono|120|^mono-5-3$|mono:6||cd /tmp && echo 'class A{static void Main(string[] a){System.Console.WriteLine("mono-"+a[0]+"-"+(1+2));}}' >a.cs && for i in 1 2 3 4 5; do mcs a.cs && mono a.exe $i || break; date +%T; done
racket|40|^rkt-3$|racket/racket:8.14||racket -e '(printf "rkt-~a\n" (+ 1 2))'
groovy|60|^gr-3$|groovy:4-jdk21||groovy -e 'println "gr-${1+2}"'
oracle|40|^ol-9|oraclelinux:9||. /etc/os-release; rpm -qa | wc -l; echo ol-$VERSION_ID
sbcl|40|^cl-3$|clfoundation/sbcl:2.2.4||sbcl --noinform --eval '(progn (format t "cl-~a~%" (+ 1 2)) (exit))'
rakudo|60|^raku-3$|rakudo-star:latest||raku -e 'say "raku-{1+2}"'
openresty|40|^resty-3$|openresty/openresty:1.27.1.1-alpine-fat||resty -e 'print("resty-" .. 1 + 2)'
rqlite|60|"sqlite3"|rqlite/rqlite:8.34.0||@4001 /status
unit|40|Unit|unit:1.34.1-minimal||@80 /
semeru|60|^j9-OpenJ9-3$|ibm-semeru-runtimes:open-21-jdk||cd /tmp && echo 'class A{public static void main(String[] a){System.out.println("j9-"+System.getProperty("java.vm.name").replaceAll(".*OpenJ9.*","OpenJ9")+"-"+(1+2));}}' >A.java && java A.java
geth|60|"result":"0x539"|ethereum/client-go:v1.14.12||geth --dev --http >/tmp/l 2>&1 & for i in $(seq 40); do wget -qO- --header 'Content-Type: application/json' --post-data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' http://127.0.0.1:8545 && break; sleep 1; done; tail -5 /tmp/l
pgadmin|150|^PING|dpage/pgadmin4:8.14|-e PGADMIN_DEFAULT_EMAIL=a@example.com -e PGADMIN_DEFAULT_PASSWORD=x12345 -e PGADMIN_LISTEN_PORT=8080 -e PGADMIN_LISTEN_ADDRESS=0.0.0.0|@8080 /misc/ping
netdata|90|"version"|netdata/netdata:v2.1||@19999 /api/v1/info
nodeexporter|40|node_memory_MemTotal_bytes|prom/node-exporter:v1.8.2||@9100 /metrics
tidb|60|"connections"|pingcap/tidb:v8.5.0||@10080 /status
manticore|60|^[^0-9]*3[^0-9]*$|manticoresearch/manticore:6.3.8||searchd --nodetach >/tmp/l 2>&1 & for i in $(seq 30); do sleep 1; mysql -h127.0.0.1 -P9306 -Ne "select 1+2" && break; done; tail -5 /tmp/l
redpanda|120|^redpanda-topic|redpandadata/redpanda:v24.3.1||rpk redpanda start --mode dev-container --smp 1 >/tmp/l 2>&1 & for i in $(seq 40); do sleep 2; rpk topic create redpanda-topic && break; done; rpk topic list; tail -5 /tmp/l
ros|60|^/rosout|ros:jazzy-ros-core||. /opt/ros/jazzy/setup.sh && ros2 topic list
minio|60|^object-42$|bitnamilegacy/minio:2024.12.18||cd /tmp; export HOME=/tmp; mkdir d; minio server /tmp/d --address :9000 >/tmp/l 2>&1 & cd /tmp; export HOME=/tmp; for i in $(seq 40); do mc alias set m http://127.0.0.1:9000 minioadmin minioadmin >/dev/null 2>&1 && break; sleep 1; done; mc mb m/buck; echo object-$((6*7)) | mc pipe m/buck/o; mc cat m/buck/o; mc ls m/buck; tail -n 5 /tmp/l
dgraph|120|"name":"dgraph-42"|dgraph/dgraph:v24.0.5||cd /tmp; dgraph zero --my localhost:5080 >/tmp/z 2>&1 & cd /tmp; dgraph alpha --my localhost:7080 --zero localhost:5080 --security whitelist=0.0.0.0/0 >/tmp/a 2>&1 & for i in $(seq 60); do curl -s http://127.0.0.1:8080/health | grep -q '"status":"healthy"' && break; sleep 1; done; for i in $(seq 30); do curl -s http://127.0.0.1:8080/alter -d 'name: string @index(exact) .' | grep -q Success && break; sleep 1; done; curl -s 'http://127.0.0.1:8080/mutate?commitNow=true' -H 'Content-Type: application/rdf' -d "{ set { _:a <name> \"dgraph-$((6*7))\" . } }"; echo; curl -s http://127.0.0.1:8080/query -H 'Content-Type: application/dql' -d "{ q(func: eq(name, \"dgraph-$((6*7))\")) { name } }"; echo; tail -n 4 /tmp/z /tmp/a
dynamodb|90|"S": *"item-42"|amazon/dynamodb-local:2.5.3||java -jar DynamoDBLocal.jar -inMemory >/tmp/l 2>&1 & d() { curl -s http://127.0.0.1:8000 -H 'Content-Type: application/x-amz-json-1.0' -H 'Authorization: AWS4-HMAC-SHA256 Credential=k/20250101/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=x' -H "X-Amz-Target: DynamoDB_20120810.$1" -d "$2"; }; for i in $(seq 60); do d ListTables '{}' | grep -q TableNames && break; sleep 1; done; d CreateTable '{"TableName":"tab","BillingMode":"PAY_PER_REQUEST","AttributeDefinitions":[{"AttributeName":"k","AttributeType":"N"}],"KeySchema":[{"AttributeName":"k","KeyType":"HASH"}]}'; echo; d PutItem "{\"TableName\":\"tab\",\"Item\":{\"k\":{\"N\":\"1\"},\"v\":{\"S\":\"item-$((6*7))\"}}}"; echo; d GetItem '{"TableName":"tab","Key":{"k":{"N":"1"}}}'; echo; tail -n 5 /tmp/l
firebird|90|^ +42 *$|firebirdsql/firebird:5.0.1|-e FIREBIRD_ROOT_PASSWORD=pw -e FIREBIRD_DATABASE=d.fdb|entrypoint.sh firebird >/tmp/l 2>&1 & for i in $(seq 60); do bash -c ': </dev/tcp/127.0.0.1/3050' 2>/dev/null && break; sleep 1; done; printf 'create table t(a int primary key);\ncommit;\ninsert into t values(6);\ninsert into t values(36);\ncommit;\nselect sum(a) from t;\n' | isql -q -u SYSDBA -p pw inet://127.0.0.1//var/lib/firebird/data/d.fdb 2>&1; tail -n 5 /tmp/l
ravendb|120|"Name":"doc-42"|ravendb/ravendb:6.2.24-ubuntu.22.04-x64|-e RAVEN_Setup_Mode=None -e RAVEN_ServerUrl=http://0.0.0.0:8080 -e RAVEN_Security_UnsecuredAccessAllowed=PublicNetwork|/bin/bash /usr/lib/ravendb/scripts/run-raven.sh >/tmp/l 2>&1 & u=http://127.0.0.1:8080; for i in $(seq 90); do curl -s $u/build/version | grep -q FullVersion && break; sleep 1; done; curl -s $u/build/version; echo; curl -s -X PUT "$u/admin/databases?name=d" -H 'Content-Type: application/json' -d '{"DatabaseName":"d"}'; echo; curl -s -X PUT "$u/databases/d/docs?id=n/1" -H 'Content-Type: application/json' -d "{\"Name\":\"doc-$((6*7))\",\"@metadata\":{\"@collection\":\"n\"}}"; echo; curl -s "$u/databases/d/queries?query=from%20n%20where%20Name%20!=%20null&waitForNonStaleResultsTimeout=00:00:15"; echo; tail -n 5 /tmp/l
eventstore|90|"n": *42|eventstore/eventstore:24.10.0||/opt/eventstore/eventstored --insecure --enable-atom-pub-over-http >/tmp/l 2>&1 & u=http://127.0.0.1:2113; for i in $(seq 60); do curl -sf $u/health/live && break; sleep 1; done; curl -s $u/info; echo; for i in $(seq 20); do curl -sf -i $u/streams/s -H 'Content-Type: application/vnd.eventstore.events+json' -d "[{\"eventId\":\"fbf4a1a1-b4a3-4dfe-a01f-ec52c34e16e4\",\"eventType\":\"e\",\"data\":{\"n\":$((6*7))}}]" && break; sleep 1; done; curl -s $u/streams/s/0 -H 'Accept: application/json'; echo; tail -n 5 /tmp/l | cut -c1-300
memgraph|60|^"?42"?$|memgraph/memgraph:2.22.0||/usr/lib/memgraph/memgraph --telemetry-enabled=false >/tmp/l 2>&1 & for i in $(seq 40); do echo 'RETURN 1;' | mgconsole >/dev/null 2>&1 && break; sleep 1; done; echo 'UNWIND range(1, 6) AS i CREATE (:A {n: i})-[:R]->(:B {n: 7});' | mgconsole; echo 'MATCH (a:A)-[:R]->(b:B) RETURN sum(b.n) AS s;' | mgconsole --output_format=csv; tail -n 5 /tmp/l
baseimage|60|^1 run: cron: \(pid [0-9]+\)|phusion/baseimage:noble-1.0.0||exec /sbin/my_init -- sh -c 'for i in $(seq 30); do logger log-$((6*7)); sleep 1; grep -q log-42 /var/log/syslog && sv status cron && break; done; echo "$(grep log-42 /var/log/syslog | head -1 | wc -l) $(sv status cron)"; tail -n 3 /var/log/syslog'
azurite|60|^blob-42$|mcr.microsoft.com/azure-storage/azurite:3.33.0|-e AZURITE_ACCOUNTS=acc:a2V5|azurite -l /data >/tmp/l 2>&1 & for i in $(seq 40); do nc -z 127.0.0.1 10000 && break; sleep 1; done; node -e 'const c=require("crypto");async function r(m,p,q,h,b){h={"x-ms-date":new Date().toUTCString(),"x-ms-version":"2023-11-03",...h};const s=[m,"","",b?b.length:"","",b?"text/plain":"","","","","","",""].join("\n")+"\n"+Object.keys(h).sort().map(k=>k+":"+h[k]+"\n").join("")+"/acc/acc"+p+(q?"\nrestype:container":"");const a="SharedKey acc:"+c.createHmac("sha256",Buffer.from("a2V5","base64")).update(s).digest("base64");const x=await fetch("http://127.0.0.1:10000/acc"+p+(q?"?restype=container":""),{method:m,body:b,headers:{...h,...(b?{"content-type":"text/plain"}:{}),authorization:a}});console.log(m,x.status);return x.text()}(async()=>{await r("PUT","/con",1,{});await r("PUT","/con/b",0,{"x-ms-blob-type":"BlockBlob"},"blob-"+6*7);console.log(await r("GET","/con/b",0,{}))})()'; tail -n 5 /tmp/l
pihole|90|"domains_being_blocked":[1-9]|pihole/pihole:2024.07.0|-e WEBPASSWORD=|@80 /admin/api.php?summaryRaw
openlitespeed|60|^LiteSpeed-litespeed-42$|litespeedtech/openlitespeed:1.8.2-lsphp83||/entrypoint.sh >/tmp/l 2>&1 & echo '<?php echo $_SERVER["SERVER_SOFTWARE"], "-", php_sapi_name(), "-", 6*7, "\n";' >/var/www/vhosts/localhost/html/i.php; for i in $(seq 40); do curl -s http://127.0.0.1/i.php | grep '^LiteSpeed-' && break; sleep 1; done; tail -n 5 /tmp/l
postfix|60|^[0-9A-F]+[*!]? .* a@example\.com|boky/postfix:v4.3.0|-e ALLOW_EMPTY_SENDER_DOMAINS=true -e RELAYHOST=127.0.0.1:1|/scripts/run.sh >/tmp/l 2>&1 & for i in $(seq 40); do nc -z 127.0.0.1 587 && break; sleep 1; done; python3 -c 'import smtplib; s=smtplib.SMTP("127.0.0.1",587); s.set_debuglevel(1); s.sendmail("a@example.com",["b@example.org"],"Subject: hi\n\nhello")' 2>&1 | grep queued; sleep 1; postqueue -p; tail -n 8 /tmp/l
dovecot|60|^mail-42$|dovecot/dovecot:2.3.21||dovecot -F >/tmp/l 2>&1 & for i in $(seq 40); do bash -c ': </dev/tcp/127.0.0.1/143' 2>/dev/null && break; sleep 1; done; perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new("127.0.0.1:143") or die; print scalar <$s>; $m="Subject: hi\r\n\r\nmail-".6*7 ."\r\n"; for ("login u pass","append inbox {".length($m)."+}\r\n$m","select inbox","uid search subject hi","fetch 1 body[text]","logout") { print $s "x $_\r\n"; while($r=<$s>) { print $r; last if $r=~/^x / } }'; tail -n 5 /tmp/l
openldap|60|^mail: u42@example\.org$|osixia/openldap:1.5.0||/container/tool/run >/tmp/l 2>&1 & l="-x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=org -w admin"; printf 'dn: uid=u,dc=example,dc=org\nobjectClass: inetOrgPerson\ncn: u\nsn: u\nmail: u%s@example.org\n' $((6*7)) >/tmp/u; for i in $(seq 40); do grep -q 'slapd starting' /tmp/l && ldapadd $l -f /tmp/u && break; sleep 1; done; ldapsearch $l -LLL -b dc=example,dc=org '(&(uid=u)(mail=u4*))'; tail -n 5 /tmp/l
ignite|90|"response":"?val-42"?|apacheignite/ignite:2.16.0|-e OPTION_LIBS=ignite-rest-http -e JVM_OPTS=-Xmx512m|/opt/ignite/apache-ignite/run.sh >/tmp/l 2>&1 & u='http://127.0.0.1:8080/ignite?cacheName=c&cmd='; for i in $(seq 70); do wget -qO- "${u}getorcreate" 2>/dev/null && break; sleep 1; done; echo; wget -qO- "${u}put&key=k&val=val-$((6*7))"; echo; wget -qO- "${u}get&key=k"; echo; tail -n 5 /tmp/l
samba|60|^file-42$|dperson/samba:amd64||mkdir -p /pub; chmod 777 /pub; samba.sh -u 'me;pw' -s 'pub;/pub;yes;no;no;me' >/tmp/l 2>&1 & for i in $(seq 40); do smbclient -L 127.0.0.1 -U me%pw >/dev/null 2>&1 && break; sleep 1; done; echo file-$((6*7)) >/tmp/f; smbclient //127.0.0.1/pub -U me%pw -c 'put /tmp/f f.txt; ls; get f.txt /tmp/g'; cat /tmp/g; tail -n 5 /tmp/l
sshd|40|^remote-42 /dev/pts/|testcontainers/sshd:1.2.0||mkdir -p -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys; echo root:root | chpasswd; /usr/sbin/sshd -D -e -o PermitRootLogin=yes >/tmp/l 2>&1 & for i in $(seq 30); do nc -z 127.0.0.1 22 && break; sleep 1; done; for t in '' -tt; do ssh $t -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 'echo remote-$((6*7)) $(tty); exit 3'; echo "rc $?"; done; tail -n 8 /tmp/l
latex|60|^%PDF-1\.[0-9] [1-9][0-9]{4,} bytes, 2 pages$|pandoc/latex:3.6||cd /tmp; printf '# Title\n\nText with *emphasis* and $\\sum_{i=1}^n i^2$.\n\n\\newpage\n\n| a | b |\n|---|---|\n| 1 | 2 |\n' >a.md; pandoc a.md -s -o a.tex && pdflatex -interaction=nonstopmode a.tex >l 2>&1; echo "$(head -c 8 a.pdf) $(wc -c <a.pdf) bytes, $(sed -n 's/^Output written on a.pdf (\([0-9]*\) page.*/\1/p' l) pages"; tail -n 5 l
valgrind|60|definitely lost: 42 bytes in 6 blocks|karek/valgrind:latest||cd /tmp; printf '#include <stdlib.h>\n#include <pthread.h>\nvoid*f(void*a){for(int i=0;i<6;i++){volatile char*p=malloc(7);p[0]=i;}return 0;}\nint main(){pthread_t t;pthread_create(&t,0,f,0);pthread_join(t,0);return 0;}\n' >a.c; gcc -g -pthread a.c -o a && valgrind --leak-check=full ./a 2>&1 | tail -n 30
gdb|60|^sum=1042$|karek/valgrind:latest||cd /tmp; printf '#include <stdio.h>\nint add(int a,int b)\n{\n  int s=a+b;\n  s+=0;\n  return s;\n}\nint main(){int s=0;for(int i=1;i<=4;i++)s=add(s,i*4);printf("sum=%%d\\n",s+2);return 0;}\n' >a.c; gcc -g a.c -o a && gdb -batch -ex 'set can-use-hw-watchpoints 0' -ex 'break a.c:4 if b==16' -ex run -ex bt -ex 'print a*100' -ex 'watch s' -ex c -ex 'info registers rip' -ex 'delete 2' -ex 'set var s=s+1000' -ex finish -ex c ./a 2>&1
cmake|60|^total=1830$|karek/valgrind:latest||mkdir /tmp/w; cd /tmp/w; for i in $(seq 60); do echo "int f$i(void){return $i;}" >f$i.c; done; { for i in $(seq 60); do echo "int f$i(void);"; done; echo '#include <stdio.h>'; echo 'int main(){int s=0;'; for i in $(seq 60); do echo "s+=f$i();"; done; echo 'printf("total=%d",s);return 0;}'; } >m.c; printf 'cmake_minimum_required(VERSION 3.10)\nproject(p C)\nfile(GLOB S f*.c)\nadd_library(f SHARED ${S})\nadd_executable(m m.c)\ntarget_link_libraries(m f)\n' >CMakeLists.txt; cmake -B b >l 2>&1 && make -C b -j8 >>l 2>&1; b/m; echo; tail -n 3 l
gitdaemon|60|^3 commits, 42$|karek/valgrind:latest||export HOME=/tmp GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com; cd /tmp; git init -q --bare r.git; git daemon --reuseaddr --base-path=/tmp --export-all --enable=receive-pack >/tmp/l 2>&1 & cd /tmp; git init -q w; cd w; for i in 1 2 3; do echo $((i*14)) >f; seq 20000 >g$i; git add .; git commit -qm c$i; done; git remote add o git://127.0.0.1/r.git; for i in $(seq 20); do git push -q o HEAD:refs/heads/main && break; sleep 1; done; git clone -q -b main git://127.0.0.1/r.git /tmp/c; cd /tmp/c; git fsck; echo "$(git rev-list --count HEAD) commits, $(cat f)"; git gc -q; git log --stat --oneline; tail -n 5 /tmp/l
strace|40|^5 execve 5 exit_group 4 fork $|nicolaka/netshoot:v0.13||cd /tmp; strace -f -o t sh -c 'for i in 1 2; do busybox expr $i + 1 | cat; done'; head -3 t; tail -n 3 t; grep -c . t; grep -oE '^[0-9]+ +(clone|fork|vfork|clone3|execve|exit_group)' t | awk '{print $2}' | sort | uniq -c | awk '{printf "%s %s ", $1, $2} END {print ""}'
zig|120|^zig-55$|kassany/bookworm-ziglang:0.13.0||cd /tmp; printf 'const std=@import("std");\nvar s=std.atomic.Value(u32).init(0);\nfn f(n:u32)void{_=s.fetchAdd(n,.seq_cst);}\npub fn main() !void{var t:[10]std.Thread=undefined;for(&t,1..)|*x,i|x.*=try std.Thread.spawn(.{},f,.{@as(u32,@intCast(i))});for(t)|x|x.join();try std.io.getStdOut().writer().print("zig-{d}\\n",.{s.load(.seq_cst)});}\n' >a.zig; zig build-exe a.zig 2>&1 && ./a
ping|40|^3 packets transmitted, 3 received, 0% packet loss|nicolaka/netshoot:v0.13||ip=$(hostname -i); ping -c 3 -i 0.2 -s 2000 $ip; ping -c 1 -W 1 127.0.0.1; traceroute -n -q 1 -w 1 $ip; tracepath -n $ip
iproute|40|^lo 127\.0\.0\.1/8 eth0 [0-9.]+/[0-9]+ via [0-9.]+ port 4242$|nicolaka/netshoot:v0.13||nc -l 4242 >/dev/null & sleep 1; ip addr; ip route; ip route get 127.0.0.1; ip neigh; ss -tlnp; ss -s; echo "$(ip -j -4 addr | jq -r '[.[]|.ifname+" "+(.addr_info[0]|.local+"/"+(.prefixlen|tostring))]|join(" ")') via $(ip -j route | jq -r '.[]|select(.dst=="default").gateway') port $(ss -Htln 'sport = :4242' | head -1 | sed 's/.*:\(4242\) .*/\1/')"
tcpdump|40|Flags \[P\.\], seq 1:9, .* length 8$|nicolaka/netshoot:v0.13||tcpdump -i lo -n -c 6 'tcp port 8000' >/tmp/o 2>/tmp/l & for i in $(seq 20); do grep -q listening /tmp/l && break; sleep 1; done; (echo pong-$((6*7)) | nc -l 8000 >/dev/null) & sleep 1; echo ping | nc -w 1 127.0.0.1 8000; sleep 1; cat /tmp/o /tmp/l
iperf|40|^4 streams, 2[0-9]{7} bytes$|nicolaka/netshoot:v0.13||iperf3 -s >/tmp/l 2>&1 & for i in $(seq 20); do iperf3 -c 127.0.0.1 -P 4 -Z -n 20M -J >/tmp/j && break; sleep 1; done; jq -r '"\(.end.streams|length) streams, \(.end.sum_received.bytes) bytes"' /tmp/j; iperf3 -c 127.0.0.1 -u -b 20M -t 1; tail -n 3 /tmp/l
openmpi|60|^sum 4194304\.0 ranks 4$|mfisherman/openmpi:4.1.5||cd /tmp; printf '#include <mpi.h>\n#include <stdio.h>\n#include <stdlib.h>\nint main(int c,char**v){int r,n,N=1<<20;MPI_Init(&c,&v);MPI_Comm_rank(MPI_COMM_WORLD,&r);MPI_Comm_size(MPI_COMM_WORLD,&n);double*a=malloc(N*8),*b=malloc(N*8),s=0;for(int i=0;i<N;i++)a[i]=r;MPI_Sendrecv(a,N,MPI_DOUBLE,(r+1)%%n,0,b,N,MPI_DOUBLE,(r+n-1)%%n,0,MPI_COMM_WORLD,MPI_STATUS_IGNORE);double t=0;for(int i=0;i<N;i++)t+=b[i];t=t/6*4;MPI_Reduce(&t,&s,1,MPI_DOUBLE,MPI_SUM,0,MPI_COMM_WORLD);if(!r)printf("sum %%.1f ranks %%d\\n",s,n);MPI_Finalize();return 0;}\n' >a.c; mpicc -O1 a.c -o a && mpirun --oversubscribe -np 4 ./a 2>&1
bind9|40|^10\.0\.0\.42 5 records$|internetsystemsconsortium/bind9:9.20||cd /tmp; { printf '$TTL 60\n@ IN SOA ns. a. 1 60 60 60 60\n@ IN NS ns\nns IN A 10.0.0.1\n'; printf 'www IN A 10.0.0.%d\n' $((6*7)); } >z; printf 'options { directory "/tmp"; recursion no; listen-on { any; }; allow-transfer { any; }; pid-file "/tmp/p"; };\nzone "t.example" { type primary; file "/tmp/z"; };\n' >c; named -g -u bind -c /tmp/c >l 2>&1 & for i in $(seq 20); do dig +short +time=1 +tries=1 @127.0.0.1 www.t.example | grep -q '^10' && break; sleep 1; done; dig @127.0.0.1 www.t.example +dnssec; echo "$(dig +short @127.0.0.1 www.t.example) $(dig @127.0.0.1 t.example AXFR | grep -c 'IN') records"; tail -n 5 /tmp/l
rsync|40|^Number of regular files transferred: 1$|instrumentisto/rsync-ssh:alpine3.20||cd /tmp; mkdir s d; for i in $(seq 50); do seq $i 3000 >s/f$i; done; ln s/f1 s/h; ln -s f2 s/y; touch -d 2001-02-03 s/f3; truncate -s 9M s/hole; printf 'uid=root\ngid=root\n[m]\npath=/tmp/d\nread only=no\nuse chroot=yes\n' >c; rsync --daemon --config=c; for i in $(seq 20); do rsync -aHSX --numeric-ids s/ rsync://127.0.0.1/m/ && break; sleep 1; done; echo x >>s/f9; rsync -aHSXv --stats --no-W s/ rsync://127.0.0.1/m/; diff -r s d && ls -li d | head -4; du -k d/hole; date -r d/f3
coturn|40|tot_send_msgs=40, tot_recv_msgs=40$|coturn/coturn:4.6.3-alpine||cd /tmp; turnserver -n -a -u u:p -r r --allow-loopback-peers -L 127.0.0.1 -E 127.0.0.1 --no-cli --no-tls --no-dtls --log-file=stdout >l 2>&1 & turnutils_peer -L 127.0.0.1 >/tmp/l2 2>&1 & for i in $(seq 20); do nc -z 127.0.0.1 3478 && break; sleep 1; done; timeout 5 turnutils_stunclient 127.0.0.1; turnutils_uclient -u u -w p -e 127.0.0.1 -n 20 -m 2 -l 500 127.0.0.1; turnutils_uclient -t -u u -w p -e 127.0.0.1 -n 5 127.0.0.1 | tail -n 4; tail -n 4 /tmp/l
foundationdb|60|is `fdb-42'$|foundationdb/foundationdb:7.3.43||/var/fdb/scripts/fdb.bash >/tmp/l 2>&1 & for i in $(seq 30); do fdbcli --timeout 5 --exec 'configure new single ssd' && break; sleep 1; done; fdbcli --timeout 20 --exec "writemode on; set k fdb-$((6*7)); get k; getrange a z; status minimal"; ls -s /var/fdb/data | head -5; tail -n 5 /tmp/l
artemis|90|Consumed: 42 messages$|apache/activemq-artemis:2.39.0||cd /var/lib/artemis-instance; /docker-run.sh run >/tmp/l 2>&1 & cd /var/lib/artemis-instance; for i in $(seq 70); do grep -q 'Server is now \(active\|live\)' /tmp/l && break; sleep 1; done; a="--user artemis --password artemis --url tcp://127.0.0.1:61616 --destination queue://q --message-count 42"; bin/artemis producer $a --message-size 5000; bin/artemis consumer $a; grep -i -m2 'journal' /tmp/l; tail -n 3 /tmp/l
qemu|60|^boot-42$|tianon/qemu:9||cd /tmp; { printf '\372\061\300\216\320\274\000\174\373\271\022\000\364\342\375\260\006\261\007\366\341\324\012\211\303\272\370\003'; for c in b o o t -; do printf '\260'"$c"'\356'; done; printf '\210\370\004\060\356\210\330\004\060\356\260\012\356\272\001\005\260\000\356\364\353\375'; } >b; truncate -s 510 b; printf '\125\252' >>b; truncate -s 1M b; timeout 40 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 64 -display none -monitor none -serial stdio -no-reboot -device isa-debug-exit,iobase=0x501,iosize=1 -drive file=b,format=raw,if=ide; echo "rc $?"
acltar|40|^user:42:rw- cap_net_raw\+p 100000 [0-9] acl-42$|foundationdb/foundationdb:7.3.43||cd /tmp; umask 077; chmod 755 /tmp; mkdir -m 755 a b; echo acl >a/f; setfacl -m u:$((6*7)):rw,g:7:r a/f; setfacl -d -m u:5:rwx a; cp /bin/true a/c; setcap cap_net_raw+p a/c; truncate -s 100000 a/s; ln a/f a/l; mkfifo a/p; tar --acls --xattrs --xattrs-include='*' --sparse --numeric-owner -cf t a && tar --acls --xattrs --xattrs-include='*' -C b -xpf t; touch b/a/new; getfacl -n b/a b/a/new; ls -li b/a; r() { python -c 'import os,sys;u=int(sys.argv[1]);os.setgroups([]);os.setgid(u);os.setuid(u);print(open("/tmp/b/a/l").read().strip()+"-"+str(u))' $1 2>&1 | tail -n 1; }; r 43; echo "$(getfacl -n b/a/f | grep user:42) $(getcap b/a/c | sed 's/.*[ =]//') $(stat -c '%s %b' b/a/s) $(r 42)"
supervisord|40|^page-42 killed page-42 other$|trafex/php-nginx:3.6.0||echo '<?php echo "page-", 6*7;' >/var/www/html/i.php; echo '<?php echo explode(" ", file_get_contents("/proc/self/stat"))[3];' >/var/www/html/p.php; sed 's/include .etc.nginx.conf.d.*/include \/tmp\/s.conf;/' /etc/nginx/nginx.conf >/tmp/n.conf; grep -v '\[::\]' /etc/nginx/conf.d/default.conf >/tmp/s.conf; sed 's/autorestart=false/autorestart=true/;s/startretries=0/startretries=5/;s/^command=nginx/& -c \/tmp\/n.conf/' /etc/supervisor/conf.d/supervisord.conf >/tmp/c; ln -s /etc/nginx/mime.types /etc/nginx/*_params /tmp/; supervisord -c /tmp/c >/tmp/l 2>&1 & g() { for i in $(seq 20); do wget -qO- http://127.0.0.1:8080/$1 2>/dev/null && break; sleep 1; done; }; a=$(g i.php); p=$(g p.php); kill -9 $p && k=killed; sleep 1; b=$(g i.php); q=$(g p.php); [ -n "$q" ] && [ "$p" != "$q" ] && o=other; echo "$a $k $b $o"; tail -n 12 /tmp/l
kaniko|60|^layer-42 755 link hard$|gcr.io/kaniko-project/executor:v1.23.2-debug||mkdir -p /workspace/c/d; cd /workspace; echo layer-$((6*7)) >c/d/f; cp /busybox/busybox c/busybox; printf 'FROM scratch\nCOPY c /c\nRUN ["/c/busybox","sh","-c","/c/busybox mkdir /n; /c/busybox cp /c/d/f /n/g; /c/busybox chmod 755 /n/g; /c/busybox ln -s g /n/y; /c/busybox ln /n/g /n/h"]\n' >Dockerfile; /kaniko/executor --context dir:///workspace --no-push --no-push-cache --tar-path /workspace/i.tar --destination x/y:1 2>&1 | tail -n 15; mkdir x; tar -xf i.tar -C x; for t in x/*.tar.gz; do tar -tvzf $t; tar -xzf $t -C x; done; echo "$(cat x/n/g) $(stat -c %a x/n/g) $([ "$(readlink x/n/y)" = g ] && echo link) $(for t in x/*.tar.gz; do tar -tvzf $t 2>/dev/null; done | sed -n 's/.* n.h -> .n.g$/hard/p')"
bazel|90|^total 1830 from 60$|gcr.io/bazel-public/bazel:7.4.1||mkdir /tmp/w; cd /tmp/w; touch WORKSPACE; { for i in $(seq 60); do echo "genrule(name='g$i',outs=['o$i'],cmd='echo $i >\$@')"; done; echo "genrule(name='all',srcs=['o%d'%i for i in range(1,61)],outs=['sum'],cmd='cat \$(SRCS) | python3 -c \"import sys;print(sum(map(int,sys.stdin)))\" >\$@')"; } >BUILD; bazel --output_user_root=/tmp/b build --noenable_bzlmod --enable_workspace --jobs=8 //:sum 2>&1 | tail -n 15; echo "total $(cat bazel-bin/sum) from $(ls bazel-bin/o* | wc -l)"; bazel --output_user_root=/tmp/b shutdown
centos5|40|^glibc-2\.5-.* 100000 good$|centos:5||cd /tmp; printf 'import time,os,threading\nd=int(os.popen("date +%%s").read())\ng=[]\ndef f():\n  l=0;n=0\n  for i in xrange(25000):\n    t=time.time()\n    if l<=t<d+30 and t>=d-1: n+=1\n    l=t\n  g.append(n)\nh=[threading.Thread(target=f) for i in range(4)]\n[x.start() for x in h];[x.join() for x in h]\nprint sum(g),"good"\n' >a.py; rpm -qa | wc -l; echo "$(rpm -q glibc | tail -n 1) $(python a.py)"
kafkanative|60|native-42$|apache/kafka-native:3.9.0||/etc/kafka/docker/run >/tmp/k 2>&1 & for i in $(seq 40); do grep -q 'Kafka Server started' /tmp/k && break; sleep 1; done; q() { bash -c 'exec 3<>/dev/tcp/127.0.0.1/9092; printf "$1" >&3; timeout 2 cat <&3 | strings' _ "$1"; }; q '\000\000\000\022\000\003\000\001\000\000\000\001\000\001\143\000\000\000\001\000\001\164'; q '\000\000\000\022\000\003\000\001\000\000\000\001\000\001\143\000\000\000\001\000\001\164'; q '\000\000\000\117\000\000\000\002\000\000\000\001\000\001\143\000\001\000\000\023\210\000\000\000\001\000\001\164\000\000\000\001\000\000\000\000\000\000\000\053\000\000\000\000\000\000\000\000\000\000\000\037\161\334\214\321\001\000\000\000\001\223\366\017\006\000\377\377\377\377\000\000\000\011\156\141\164\151\166\145\055\064\062'; q '\000\000\000\062\000\001\000\002\000\000\000\001\000\001\143\377\377\377\377\000\000\001\364\000\000\000\001\000\000\000\001\000\001\164\000\000\000\001\000\000\000\000\000\000\000\000\000\000\000\000\000\001\000\000'; tail -n 4 /tmp/k
aerospike|60|^after .*baero-42$|aerospike/aerospike-server:7.2.0.4||ulimit -n 15000; s() { /entrypoint.sh asd >/tmp/l$1 2>&1 & for i in $(seq 40); do grep -q 'service ready' /tmp/l$1 && break; sleep 1; done; asinfo -v status; }; q() { perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new("127.0.0.1:3000") or die; print $s pack("H*",shift); sysread $s,$b,999; $b=~s/[^ -~]//g; print length($b)>5?"$b\n":"-\n"' $1; }; s 1; for i in $(seq 9); do q 0203000000000048160001000000000000000000000000001388000200010000000500746573740000001504000102030405060708090a0b0c0d0e0f101112130000000c02030001626165726f2d3432; q 0203000000000038160300000000000000000000000000001388000200000000000500746573740000001504000102030405060708090a0b0c0d0e0f10111213 | grep aero && break; sleep 1; done; pkill -x asd || kill $(pidof asd); while pidof asd >/dev/null; do sleep 0.2; done; s 2; for i in $(seq 9); do a=$(q 0203000000000038160300000000000000000000000000001388000200000000000500746573740000001504000102030405060708090a0b0c0d0e0f10111213); [ "$a" = - ] || break; sleep 1; done; echo "after $a"; ls -ls /opt/aerospike/data; tail -n 4 /tmp/l2 | cut -c1-200
qemuuser|60|^aarch64 sum 499999500000 sig 10 sqrt 1\.41421$|rustembedded/cross:aarch64-unknown-linux-gnu-0.2.1||cd /tmp; printf '#include <stdio.h>\n#include <math.h>\n#include <pthread.h>\n#include <signal.h>\n#include <unistd.h>\n#include <sys/wait.h>\n#include <sys/utsname.h>\nstatic long s;static volatile int g;void h(int n){g=n;}\nvoid*f(void*a){for(long i=(long)a;i<1000000;i+=4)__sync_fetch_and_add(&s,i);return 0;}\nint main(){pthread_t t[4];struct utsname u;uname(&u);signal(SIGUSR1,h);for(long i=0;i<4;i++)pthread_create(t+i,0,f,(void*)i);for(int i=0;i<4;i++)pthread_join(t[i],0);if(!fork()){kill(getppid(),SIGUSR1);_exit(0);}wait(0);volatile double d=2;printf("%%s sum %%ld sig %%d sqrt %%.5f\\n",u.machine,s,g,sqrt(d));return 0;}\n' >a.c; aarch64-linux-gnu-gcc -std=gnu99 -O1 -static -pthread a.c -o a -lm && qemu-aarch64-static ./a && aarch64-linux-gnu-gcc -std=gnu99 -O1 -pthread a.c -o b -lm && qemu-aarch64-static -L /usr/aarch64-linux-gnu ./b
pascal|40|^prime 78498 caught 2$|freepascal/fpc:3.2.2-slim||cd /tmp; printf '{$mode objfpc}\nuses cthreads,classes,sysutils;\nconst N=1000000;\nvar s:array of boolean;i,j,c,e:longint;p:^longint;\nbegin\nsetlength(s,N+1);c:=0;\nfor i:=2 to N do if not s[i] then begin inc(c);j:=i;while int64(j)+i<=N do begin j:=j+i;s[j]:=true;end;end;\ne:=0;p:=nil;\ntry p^:=1; except on x:EAccessViolation do inc(e);end;\nj:=0;try i:=c div j; except on x:EDivByZero do inc(e);end;\nwriteln('"'"'prime '"'"',c,'"'"' caught '"'"',e);\nend.\n' >a.pas; fpc -O2 a.pas | tail -n 3; ./a
firefox|90|GET /r-333833500--1308532288-trap-5050 |jlesage/firefox:v24.11.1||export HOME=/tmp; cd /tmp; echo "<script>let s=0;for(let i=1;i<=1000;i++)s+=i*i;let h=0;for(let i=0;i<3e7;i++)h=(Math.imul(h,31)+i)|0;const w=new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([0,97,115,109,1,0,0,0,1,6,1,96,1,127,1,127,3,2,1,0,5,3,1,0,1,7,5,1,1,102,0,0,10,9,1,7,0,32,0,40,2,0,11])));let t='no';try{w.exports.f(1e6)}catch(e){t='trap'}const k=new Worker(URL.createObjectURL(new Blob(['let n=0;for(let i=1;i<=100;i++)n+=i;postMessage(n)'])));k.onmessage=e=>{new Image().src='http://127.0.0.1:8001/r-'+s+'-'+h+'-'+t+'-'+e.data};</script>" >a.html; firefox --headless --no-remote --profile /tmp/p file:///tmp/a.html >/tmp/l 2>&1 & mkdir -p /tmp/p; timeout 80 nc -l -p 8001 -w 80 | head -3; tail -n 5 /tmp/l
sudo|40|^1000 denied 0 65534 0$|codercom/code-server:4.95.3|-u 0|su coder -c 'id -u; cat /etc/shadow >/dev/null 2>&1 || echo denied; sudo -n id -u; sudo -n -u nobody id -u; sudo -n sh -c "su nobody -s /bin/sh -c \"cat /etc/shadow\"" 2>/dev/null | wc -l' >/tmp/o 2>&1; echo $(cat /tmp/o); su coder -c 'sudo -n sh -c "grep -E \"^(Uid|Cap|NoNew)\" /proc/self/status"; sudo -n -l'
makepkg|60|^fake-42 root 4755 ok$|archlinux:base-devel||useradd -m b; cd /home/b; printf 'pkgname=fk\npkgver=1\npkgrel=1\narch=(x86_64)\nbuild() { echo "int main(){printf(\\"fake-%%d\\\\n\\",6*7);}" | gcc -include stdio.h -xc - -o fk; }\npackage() { install -Dm4755 -o root -g root fk "$pkgdir/usr/bin/fk"; mknod "$pkgdir/usr/n" c 1 3; }\n' >PKGBUILD; chown b PKGBUILD; runuser -u b -- makepkg 2>&1 | tail -n 12; pacman -U --noconfirm *.pkg.tar.* 2>&1 | tail -n 8; ls -l /usr/n; echo "$(fk) $(stat -c '%U %a' /usr/bin/fk) $(pacman -Qkk fk 2>&1 | grep -q ' 0 altered' && echo ok)"
erldist|60|^\{pong,5000050000,20000000,1000,down\}$|erlang:27-alpine||erl -sname b -setcookie c -detached; erl -sname a -setcookie c -noshell -eval 'N=list_to_atom("b@"++lists:nth(2,string:tokens(atom_to_list(node()),"@"))), W=fun W(0)->pang;W(I)->case net_adm:ping(N) of pong->pong;_->timer:sleep(500),W(I-1) end end, P=W(40), S=rpc:call(N,lists,sum,[lists:seq(1,100000)]), B=byte_size(rpc:call(N,binary,copy,[<<"ab">>,10000000])), M=self(), [spawn(N,erlang,send,[M,x]) || _<-lists:seq(1,1000)], C=length([receive x->1 end || _<-lists:seq(1,1000)]), monitor_node(N,true), rpc:cast(N,erlang,halt,[]), D=receive {nodedown,N}->down after 20000->up end, io:format("~w~n",[{P,S,B,C,D}]), halt().'; epmd -names
bgsave|60|^before 1000001 after 1000000 changed 50000$|valkey/valkey:8-alpine||cd /tmp; r="valkey-server --enable-debug-command yes --save --dir /tmp --port 6379 --daemonize yes --logfile /tmp/l"; w() { for i in $(seq 40); do valkey-cli ping 2>/dev/null | grep -q PONG && break; sleep 0.5; done; }; $r; w; valkey-cli debug populate 1000000 k 32; valkey-cli bgsave; seq 50000 | sed 's/.*/set k:& changed/' | valkey-cli --pipe; valkey-cli set new 1; b=$(valkey-cli dbsize); for i in $(seq 60); do valkey-cli info persistence | grep -q 'rdb_bgsave_in_progress:0' && break; sleep 0.5; done; valkey-cli info persistence | grep -E 'cow_size|bgsave_status'; valkey-cli bgrewriteaof; c=$(valkey-cli --raw eval 'local n=0 for i=1,50000 do if redis.call("get","k:"..i)=="changed" then n=n+1 end end return n' 0); valkey-cli shutdown nosave; $r; w; echo "before $b after $(valkey-cli dbsize) changed $c"; tail -n 4 /tmp/l
nssstatic|60|^static-pie: static uid 33 www-data 127\.0\.0\.1 group 42 shadow dl 1\.41421$|gcc:14||cd /tmp; printf '#include <stdio.h>\n#include <pwd.h>\n#include <grp.h>\n#include <netdb.h>\n#include <dlfcn.h>\n#include <iconv.h>\n#include <arpa/inet.h>\n#include <sys/socket.h>\nint main(){struct passwd*p=getpwnam("www-data");struct group*g=getgrgid(42);struct addrinfo*a=0,h={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM};int e=getaddrinfo("localhost","80",&h,&a);char b[99]="-";if(!e)inet_ntop(AF_INET,&((struct sockaddr_in*)a->ai_addr)->sin_addr,b,99);void*l=dlopen("libm.so.6",RTLD_NOW);double(*q)(double)=l?(double(*)(double))dlsym(l,"sqrt"):0;printf("static uid %%d %%s %%s group %%d %%s dl %%.5f\\n",p?p->pw_uid:-1,p?p->pw_name:"-",b,g?g->gr_gid:-1,g?g->gr_name:"-",q?q(2):0);if(!q)puts(dlerror());return 0;}\n' >a.c; gcc -static a.c -o a 2>&1 | grep -c warning; readelf -l a | grep -c INTERP; ./a; gcc -fPIE -static-pie a.c -o b 2>/dev/null; echo "static-pie: $(./b)"
phpjit|60|^jit on 832040 used 4999999950000000 $|php:8.3-cli||cd /tmp; echo '<?php function f($n){return $n<2?$n:f($n-1)+f($n-2);} $r=f(30); $s=0; for($i=0;$i<100000000;$i++)$s+=$i; $j=opcache_get_status()["jit"]; echo "jit ",$j["on"]?"on":"off"," $r ",$j["buffer_size"]-$j["buffer_free"]>1000?"used":"empty"," $s \n";' >a.php; php -d zend_extension=opcache -d opcache.enable_cli=1 -d opcache.jit_buffer_size=64M -d opcache.jit=tracing -d opcache.protect_memory=1 a.php
T
}

one() {
  IFS='|' read -r n to pat img opts cmd <<<"$1"
  log=$L/sweep-$n.log
  # an image on disk is used as it is: every pull counts against Docker Hub's rate limit
  if [ -n "$CLEAN" ]; then
    export WINLINUX_ROOT=$PWD/.harness/sweep/$n
    [ $W = docker ] || trap 'rm -rf "$WINLINUX_ROOT"' EXIT
  fi
  { [ $W = docker ] && docker image inspect "$img" >/dev/null 2>&1; } ||
    $W images | tr -d '\r' | grep -q "\(^\|/\)$img\$" || timeout 900 $W pull "$img" >$L/sweep-$n.pull.log 2>&1 || { echo "PULL-FAIL $n"; return; }
  s=$(date +%s)
  export WINLINUX_WARN=1
  NAME=; [ $W != docker ] || { NAME="--rm --name sweep-$n $DOCKER_OPTS"; docker rm -fv sweep-$n >/dev/null 2>&1; }
  go
  [ -z "$NAME" ] || { docker rm -fv sweep-$n >/dev/null 2>&1; [ -z "$CLEAN" ] || docker rmi -f "$img" >/dev/null 2>&1; }
  r=FAIL; tr -d '\r' <"$log" | grep -qE "$pat" && r=PASS
  took=$(($(date +%s) - s))s code=$rc
  if [ $W != docker ] && [ -f tests/record/$n.gz ] && { [ $r = FAIL ] || [ -n "$TRACE" ]; }; then
    # a program that polls all the time (scylla) would fill the disk
    export WINLINUX_STRACE_MAX=150000
    log=$L/sweep-$n.trace NAME=--strace s=$(date +%s); [ "$to" -le 120 ] || to=120; go
    P=python3; timeout 20 python3 -c '' </dev/null 2>/dev/null || P=python # Windows' python3 may be a link to its shop
    timeout 300 $P scripts/diverge.py tests/record/$n.gz $log >$L/sweep-$n.why 2>&1 </dev/null
    grep '^winlinux: busy' $log | head -80 >>$L/sweep-$n.why
    gzip -f $log
  fi
  echo "$r $n rc=$code $took"
}

# Runs the test; its output goes to $log, its exit code to $rc.
go() {
  if [[ $cmd == @* ]]; then
    read -r port path args <<<"${cmd#@}"
    hp=$((30000 + $(cksum <<<"$n" | cut -d' ' -f1) % 9000))
    $W run $NAME --network bridge -p "127.0.0.1:$hp:$port" $opts "$img" $args >"$log" 2>&1 &
    pid=$!
    while kill -0 $pid 2>/dev/null && [ $(($(date +%s) - s)) -lt "$to" ]; do
      curl -siL -m 5 "http://127.0.0.1:$hp$path" >$log.http 2>/dev/null
      grep -qE "$pat" $log.http && break
      sleep 1
    done
    [ $W != docker ] || docker rm -fv sweep-$n >/dev/null 2>&1
    kill $pid 2>/dev/null; wait $pid 2>/dev/null; rc=-
    cat $log.http >>"$log" 2>/dev/null; rm -f $log.http
  elif [ -n "$cmd" ]; then
    timeout "$to" $W run $NAME --network bridge $opts --entrypoint sh "$img" -c "$cmd" >"$log" 2>&1 </dev/null; rc=$?
  else
    timeout "$to" $W run $NAME --network bridge $opts "$img" >"$log" 2>&1 </dev/null; rc=$?
  fi
}
export -f one go; export W L CLEAN DOCKER_OPTS TRACE

want=" $* "
at=${SHARD%/*} of=${SHARD#*/} i=0
tests | while IFS= read -r line; do
  n=${line%%|*}
  [ "$want" = "  " ] || [[ $want == *" $n "* ]] || continue
  i=$((i + 1)); [ -z "$SHARD" ] || [ $((i % of)) = "$at" ] || continue
  printf '%s\0' "$line"
done | xargs -0 -P "$J" -I{} bash -c 'one "$1"' _ {} | tee $L/sweep-summary.txt
