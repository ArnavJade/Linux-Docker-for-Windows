export MSYS_NO_PATHCONV=1
W="D:/Linux Docker Container to Windows/.harness/sweep/wl2.exe"
L="D:/Linux Docker Container to Windows/.harness/logs"
# t name timeout image args...  (pull then run); writes result line to $L/sweep-name.res
t(){ n=$1; to=$2; img=$3; shift 3
  s=$(date +%s)
  timeout 400 "$W" pull $img > "$L/sweep-$n.pull.log" 2>&1; pr=$?
  s2=$(date +%s)
  WINLINUX_WARN=1 timeout $to "$W" run "$@" > "$L/sweep-$n.log" 2>&1; rc=$?
  e=$(date +%s)
  echo "$n pull=$pr($((s2-s))s) rc=$rc run=$((e-s2))s" > "$L/sweep-$n.res"
}
