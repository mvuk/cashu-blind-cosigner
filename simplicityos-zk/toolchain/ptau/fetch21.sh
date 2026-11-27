#!/usr/bin/env bash
# Resume ppot_0080_21.ptau with P parallel ranged parts; each part retried/resumed until it has exactly its size.
set -uo pipefail
U=https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_21.ptau
touch ppot_0080_21.ptau; TOTAL=2416012434; HAVE=$(stat -f %z ppot_0080_21.ptau); P=12
CH=$(( (TOTAL - HAVE + P - 1) / P ))
fetch() {
  local i=$1 S=$2 E=$3 want=$(( $3 - $2 + 1 ))
  for try in $(seq 1 50); do
    local got=$(stat -f %z part.$i 2>/dev/null || echo 0)
    [ "$got" -eq "$want" ] && return 0
    curl -sS --connect-timeout 20 --speed-time 60 --speed-limit 10000 -r $((S + got))-$E $U >> part.$i
  done
  return 1
}
for i in $(seq 0 $((P-1))); do
  S=$((HAVE + i*CH)); E=$((S + CH - 1)); [ $E -ge $TOTAL ] && E=$((TOTAL-1))
  fetch $i $S $E &
done
wait
for i in $(seq 0 $((P-1))); do
  S=$((HAVE + i*CH)); E=$((S + CH - 1)); [ $E -ge $TOTAL ] && E=$((TOTAL-1))
  [ "$(stat -f %z part.$i)" -eq $((E - S + 1)) ] || { echo "part $i short"; exit 1; }
done
for i in $(seq 0 $((P-1))); do cat part.$i >> ppot_0080_21.ptau && rm part.$i; done
ls -la ppot_0080_21.ptau
