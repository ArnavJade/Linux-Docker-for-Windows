#!/bin/sh
# One round of the gate step s3-postgres with the same waits, and the time of each phase; runs inside
# postgres:16-alpine. $1: port (`winlinux run` shares the host's network: one for each round at a time)
now() { read -r u _ < /proc/uptime; echo "${u%.*}${u#*.}"; }   # hundredths of a second
t0=$(now); L=/tmp/pg.log; D=/tmp/pg; P=$1
su postgres -c "initdb -D $D" > /tmp/initdb.log 2>&1 || { echo "initdb rc $?"; tail -5 /tmp/initdb.log; }
t1=$(now)
su postgres -c "postgres -D $D -c listen_addresses=127.0.0.1 -p $P" >> $L 2>&1 &
sleep 6; t2=$(now)
a=$(psql -U postgres -h 127.0.0.1 -p $P -tAc 'select 40+2' 2>&1)
b=$(psql -U postgres -h /var/run/postgresql -p $P -tAc 'create table t(a int); insert into t select generate_series(1,1000); select sum(a) from t' 2>&1 | tail -1)
t3=$(now); kill -TERM "$(head -1 $D/postmaster.pid)"; sleep 4
s=ok; { grep -q 'system is shut down' $L && ! pgrep postgres > /dev/null && [ "$a-$b" = 42-500500 ]; } || s=BAD
if [ $s = BAD ]; then
  ps -o pid,ppid,stat,args 2>&1 | grep -v 'sh /s/'
  for p in $(pgrep postgres); do echo "-- $p $(grep -E 'State|SigPnd|ShdPnd|SigBlk' /proc/$p/status | tr '\n\t' '  ') $(cat /proc/$p/wchan 2>&1)"; done
fi
i=0; while pgrep postgres > /dev/null && [ $i != 400 ]; do sleep 0.1; i=$((i + 1)); done
t4=$(now)
# from the server's own log: request to end, and what the last checkpoint waited for
at() { sed -n "s/^[0-9-]* \([0-9]*\):\([0-9]*\):\([0-9.]*\) .*$1.*/\1 \2 \3/p" $L | tail -1 | awk '{print int(($1*3600+$2*60+$3)*100)}'; }
stop=$(($(at 'system is shut down') - $(at 'smart shutdown request')))
echo "@ $s initdb $((t1 - t0)) start $(($(at 'ready to accept') - $(at 'starting PostgreSQL'))) query $((t3 - t2)) stop $stop gone $((t4 - t3)) left $(pgrep postgres | wc -l) answer $a-$b"
[ $s = ok ] || { echo "-- log"; tail -45 $L; }
