#!/bin/sh
# M1 worst-case probes, one GPU job at a time. smoke_grpo.py aborts if the card is already busy.
set -u
cd "$(dirname "$0")/.."
export HF_HUB_OFFLINE=1
run() {
    name=$1; shift
    nvidia-smi --query-gpu=memory.used --format=csv,noheader
    rm -rf "outputs/$name"
    .venv/bin/python scripts/smoke_grpo.py --out "outputs/$name" "$@" > "logs/$name.log" 2>&1
    echo "$name exit=$?"
    grep -h '^SUMMARY' "logs/$name.log"
}
run probe_g6_p8 --steps 4 --prompts-per-step 8 --force-full-length --save-steps 1000
run probe_g16 --steps 3 --group-size 16 --force-full-length --save-steps 1000
run probe_g8_util80 --steps 3 --group-size 8 --gpu-mem-util 0.80 --force-full-length --save-steps 1000
run probe_chat --steps 1 --conversational --save-steps 1000
