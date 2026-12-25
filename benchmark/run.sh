#!/usr/bin/env bash

set -e
cd "$(dirname "$0")/.."

DATA_DIR="benchmark/dataset"
if [ ! -d "$DATA_DIR" ] || [ -z "$(ls -A "$DATA_DIR"/*.dd "$DATA_DIR"/*.img "$DATA_DIR"/*.raw 2>/dev/null)" ]; then
    bash benchmark/fetch-data.sh
fi

ORDER=(
    "6-fat-undel.dd"
    "6-fat-undel-novbr.dd"
    "7-ntfs-undel.dd"
    "7-ntfs-undel-novbr.dd"
    "11-carve-fat.dd"
    "dfr-02-fat.dd"
    "dfr-02-fat-nombr.dd"
    "dfr-07-fat.dd"
    "dfrws-2006-challenge.raw"
    "dfrws-2007-challenge.img"
    "nps-2009-canon2.dd"
    "cfreds-rm2-fat32.dd"
)

LLM_IMGS=" 6-fat-undel.dd dfr-02-fat.dd dfr-07-fat.dd nps-2009-canon2.dd "

MODE="bench"
if [ "$1" = "--ablation" ]; then
    MODE="ablation"
    shift
fi

if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=("${ORDER[@]}")
fi

run_one() {
    local img="$1"
    local flag="$2"
    local name
    name="$(basename "$img")"
    local stem="${name%.*}"
    local out_dir="outputs/$stem"

    if [ -n "$flag" ]; then
        out_dir="outputs/${stem}-${flag#--}"
        echo "=== $name [$flag] ==="
        python main.py "$img" "$flag"
    else
        echo "=== $name [full] ==="
        python main.py "$img"
    fi

    if [ -f "$out_dir/proof.json" ]; then
        python verify.py "$img" "$out_dir/proof.json"
    fi
}

for name in "${TARGETS[@]}"; do
    img="$DATA_DIR/$name"
    [ -f "$img" ] || continue

    if [ "$MODE" = "ablation" ]; then
        run_one "$img" "--native"
        run_one "$img" "--carver"
        run_one "$img" "--no-llm-with-ml"
        if [[ "$LLM_IMGS" == *" $name "* ]]; then
            run_one "$img" "--with-llm-no-ml"
            run_one "$img" "--llm-ml"
        fi
        run_one "$img" ""
    else
        run_one "$img" ""
    fi
done