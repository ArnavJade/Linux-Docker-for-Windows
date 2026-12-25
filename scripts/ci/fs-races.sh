# C-G1..G3 real-container race check (init.ps1 s3-fs-races). Prints one summary line.
go() { while [ ! -e /tmp/go$1 ]; do :; done; }
for r in 1 2 3 4; do
  for i in $(seq 10); do (go $r; mkdir /etc/lk$r 2>/dev/null && echo M >> /tmp/mk; set -C; (echo $i > /etc/ex$r) 2>/dev/null && echo E >> /tmp/ex) & done
  sleep 0.5; touch /tmp/go$r; wait
done
for i in $(seq 0 15); do (go c; printf X | dd of=/etc/os-release bs=1 seek=$i conv=notrunc 2>/dev/null) & done
sleep 0.5; touch /tmp/goc; wait
for k in 1 2 3; do (go r; m=0; while [ ! -f /tmp/wdone ]; do [ -e /etc/motd ] || m=$((m+1)); done; echo $m >> /tmp/miss) & done
(go r; for i in $(seq 40); do echo v$i > /etc/t.tmp; mv /etc/t.tmp /etc/motd; done; echo done > /tmp/wdone) &
sleep 0.5; touch /tmp/gor; wait
echo races mkdir=$(wc -l < /tmp/mk) excl=$(wc -l < /tmp/ex) copyup=$(head -c 16 /etc/os-release) missing=$(sort -u /tmp/miss | tr -d '\n') final=$(cat /etc/motd)
