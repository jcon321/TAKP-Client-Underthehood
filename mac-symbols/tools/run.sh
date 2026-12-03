#!/usr/bin/env bash
# Rebuild the Mac-symbol rename proposals for eqgame.exe.
# Needs: ../../../kevr-eqmac (git clone https://github.com/kevrgithub/eqmac), objdump, python3. No pip packages.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export MACMATCH_WORK="${MACMATCH_WORK:-$HERE/work}"
W="$MACMATCH_WORK"; mkdir -p "$W"
PE="$HERE/../../eqgame.exe"

python3 -I "$HERE/prep.py" "${1:-$HERE/../../../kevr-eqmac/ida}"
objdump -d -M intel --no-show-raw-insn "$PE" > "$W/pc.asm"
# Mac __text section is 0x1e70..0x4174b0
objdump -D -M intel --no-show-raw-insn -b binary -m i386 --start-address=0x1e70 --stop-address=0x4174b0 "$W/mac.bin" > "$W/mac.asm"
python3 -I "$HERE/features.py" mac & python3 -I "$HERE/features.py" pc; wait
# cross-validation: seed with half of the names that already match Mac symbols, score on the other half
python3 -I "$HERE/match.py" 0 m_f0.tsv > /dev/null
python3 -I "$HERE/match.py" 1 m_f1.tsv > /dev/null
grep -hv seed "$W/m_f0.tsv" "$W/m_f1.tsv" > "$W/m_cv.tsv"
python3 -I "$HERE/eval2.py" m_cv.tsv
python3 -I "$HERE/match.py" -1 matches.tsv
python3 -I "$HERE/report.py" "$HERE/.."
