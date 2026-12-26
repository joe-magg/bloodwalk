# Source me: toolchain + oracle locations (persistent, outside the repo).
_bw_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export BW_TOOLCHAIN="${BW_TOOLCHAIN:-$_bw_here/../toolchain}"
[ -d "$BW_TOOLCHAIN" ] && BW_TOOLCHAIN="$(cd "$BW_TOOLCHAIN" && pwd)"
export PATH="$BW_TOOLCHAIN/clang-root/usr/bin:$PATH"
export LD_LIBRARY_PATH="$BW_TOOLCHAIN/clang-root/usr/lib64"
export BLOOD_CC="$BW_TOOLCHAIN/clang-root/usr/bin/clang"
export BLOOD="$BW_TOOLCHAIN/blood-bin/blood"
export BW_SRC="$BW_TOOLCHAIN/binwalk-dev/src"
export BW_SAMPLES="$BW_TOOLCHAIN/samples"
export BW_REF="${BW_REF:-$BW_TOOLCHAIN/binwalk-dev/binwalk}"
# Extraction tools, when present, for both bloodwalk and the oracle.
[ -d "$BW_TOOLCHAIN/tools/bin" ] && export PATH="$BW_TOOLCHAIN/tools/bin:$PATH"
# Where Blood keeps what it built. Delete it for a clean build.
export BLOOD_DB="${BLOOD_DB:-$HOME/.cache/bloodwalk-build/$(basename "$_bw_here")}"
