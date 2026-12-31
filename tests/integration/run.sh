#!/bin/bash
# Start a throw-away Samba AD in private namespaces and run the tests in it.
# Needs no root and touches neither the host's network nor its files.
#   SAMBA_ROOT=/dir  use Debian packages unpacked with "dpkg -x" into /dir
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" != --inside ]; then
    exec unshare --user --map-root-user --mount --net --pid --uts --fork \
        --kill-child --mount-proc "$0" --inside
fi

work=$(mktemp -d /tmp/dfsr-it.XXXXXX)
mount -t tmpfs tmpfs "$work"
mkdir "$work/upper" "$work/work"
if [ -n "${SAMBA_ROOT:-}" ]; then
    mount -t overlay overlay -o \
        "lowerdir=$SAMBA_ROOT/usr:/usr,upperdir=$work/upper,workdir=$work/work" /usr
    export LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu/samba
fi
mount -t tmpfs tmpfs /run
printf '127.0.0.1 localhost\n127.0.0.1 dc1.dfsrlab.test dc1\n127.0.0.2 fs1.dfsrlab.test\n' > "$work/hosts"
mount --bind "$work/hosts" /etc/hosts
ip link set lo up
hostname dc1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

gcc -shared -fPIC -o "$work/nochown.so" "$here/nochown.c"
cd "$here/../.."
WORK=$work NOCHOWN=$work/nochown.so /usr/bin/python3 -X faulthandler -m tests.integration.samba_ad
