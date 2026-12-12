#!/bin/bash
# Opens ONE program of the project and serves it over MCP until it is asked to stop.
# Started by `cti-team ghidra open`; every value comes from that command, none from the sample.
#   GHIDRA_PROGRAM    the sample's SHA256: name of the program, and of its own project under /projects
#   GHIDRA_LANGUAGE   set for a raw blob: Ghidra language id (x86:LE:64:default), loaded as plain bytes
#   GHIDRA_BASE       optional base address of a raw blob (0x...)
set -uo pipefail

program="${GHIDRA_PROGRAM:?no program given: this container is started by cti-team ghidra open}"
project="$program"
done_file=/tmp/cti-team-ghidra-done
scripts=/ghidra/Ghidra/Extensions/GhidrAssistMCP/ghidra_scripts
serve=(-scriptPath "$scripts" -postScript GAMCPStartServerScript.java
       host=0.0.0.0 port=8080 wait=true tool_profile=agent_lab "completion_file=${done_file}")

if grep -qsF ":${program}:" "/projects/${project}.rep/idata/~index.dat"; then
    echo "cti-team: ${program} is has a project: opened as analysed"
    what=(-process "$program" -noanalysis)
else
    echo "cti-team: importing and analysing ${program}"
    what=(-import "/sample/${program}")
    if [ -n "${GHIDRA_LANGUAGE:-}" ]; then
        what+=(-loader BinaryLoader -processor "$GHIDRA_LANGUAGE")
        [ -n "${GHIDRA_BASE:-}" ] && what+=(-loader-baseAddr "$GHIDRA_BASE")
    fi
fi

# The container runs under the analyst's uid, which has no account here: Java is told where home is
# (a tmpfs) and who the user is. That name owns the project, so the analyst's desktop Ghidra can
# open it once this one is closed. JAVA_TOOL_OPTIONS reaches Ghidra's launcher JVM as well.
export JAVA_TOOL_OPTIONS="-Duser.home=${HOME} -Duser.name=${GHIDRA_OWNER:-analyst}"

# Ghidra saves the program only when the server ends by its completion file. A stop signal
# (`docker stop`, a shutdown) is turned into that file, so renames and comments are never lost
# to a stop. `cti-team ghidra close` creates the same file.
rm -f "$done_file"
/ghidra/support/analyzeHeadless /projects "$project" "${what[@]}" "${serve[@]}" &
child=$!
trap 'echo "cti-team: stop asked, saving"; touch "$done_file"' TERM INT
while :; do
    wait "$child"
    status=$?
    kill -0 "$child" 2>/dev/null || break
done
exit "$status"
