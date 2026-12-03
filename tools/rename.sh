#!/usr/bin/env bash
# Apply function-list edits to the already-analyzed binary in
# ghidra-projects/takp (no re-import/re-analysis), then re-run the class/type
# refinement and re-export decompiled C. Use after editing a *_takp_function_list.txt.
#   tools/rename.sh eqgame.exe [function_list.txt]
# Renames functions and creates missing ones. Entries deleted from the list are
# NOT removed from the project; run analyze.sh for a clean rebuild.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$HERE")"
source "$HERE/env.sh"
source "$HERE/sources.sh"
NAME="$1"
LIST="$(realpath "${2:-$REPO/${NAME}_takp_function_list.txt}")"
OUT="$REPO/decomp/$NAME"
mkdir -p "$OUT"
python3 -I "$HERE/scripts/eqstructs_to_json.py" "$HERE/eqstructs.json" "${STRUCT_HEADERS[@]}"

analyzeHeadless "$REPO/ghidra-projects" takp \
	-process "$NAME" -noanalysis \
	-scriptPath "$HERE/scripts" \
	-postScript ImportTakpFunctionList.java "$LIST" \
	-postScript FixMsvcHelpers.java \
	-postScript ApplyTakpTypes.java "$MQ2_H" "$ZEAL_H" \
	-postScript ApplyEqStructs.java "$HERE/eqstructs.json" "$MQ2_GLOBALS" \
	-postScript ExportDecompiled.java "$OUT" \
	-log "$REPO/ghidra-projects/$NAME.rename.log" \
	-scriptlog "$REPO/ghidra-projects/$NAME.rename.script.log"
grep -h 'TAKP import:' "$REPO/ghidra-projects/$NAME.rename.script.log" | tail -1 || true
