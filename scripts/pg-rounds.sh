#!/bin/sh
# One round of the gate step s3-postgres with the time of each phase; runs inside postgres:16-alpine.
# $1: seconds to wait between ready and the first query, $2: log_min_messages
now() { read -r u _ < /proc/uptime; echo "${u%.*}${u#*.}"; }   # hundredths of a second
t0=$(now); L=/tmp/pg.log; D=/tmp/pg
su postgres -c "initdb -D $D" > /tmp/initdb.log 2>&1 || { echo "initdb rc $?"; tail -5 /tmp/initdb.log; }
t1=$(now)
su postgres -c "postgres -D $D -c listen_addresses=127.0.0.1 -p 15432 -c log_min_messages=$2 -c log_line_prefix='%m [%p] %b '" >> $L 2>&1 &
i=0; until grep -q 'ready to accept' $L || [ $i = 600 ]; do sleep 0.1; i=$((i + 1)); done
t2=$(now); sleep "$1"; t3=$(now)
a=$(psql -U postgres -h 127.0.0.1 -p 15432 -tAc 'select 40+2' 2>&1)
b=$(psql -U postgres -h /var/run/postgresql -p 15432 -tAc 'create table t(a int); insert into t select generate_series(1,1000); select sum(a) from t' 2>&1 | tail -1)
t4=$(now); kill -TERM "$(head -1 $D/postmaster.pid)"
i=0; while pgrep postgres > /dev/null && [ $i != 200 ]; do sleep 0.1; i=$((i + 1)); done
t5=$(now); left=$(pgrep postgres | wc -l); s=ok; [ $left = 0 ] && [ "$a-$b" = 42-500500 ] && grep -q 'system is shut down' $L || s=BAD
[ $((t2 - t1)) -lt 550 ] && [ $((t5 - t4)) -lt 390 ] || s="$s SLOW"
echo "@ $s initdb $((t1 - t0)) start $((t2 - t1)) query $((t4 - t3)) stop $((t5 - t4)) left $left answer $a-$b"
[ "$s" = ok ] && exit
ps -o pid,ppid,stat,args 2>&1 | head -30
for p in $(pgrep postgres); do echo "-- $p $(tr '\0' ' ' < /proc/$p/cmdline) :: $(cat /proc/$p/wchan 2>/dev/null) $(grep -E 'State|SigPnd|ShdPnd|SigBlk|SigCgt' /proc/$p/status | tr '\n\t' '  ')"; ls -l /proc/$p/fd 2>/dev/null | sed 's/.*[0-9] \([0-9]* ->\)/\1/' | tr '\n' ' ' | cut -c1-600; echo; done
echo "-- log"; tail -45 $L
