#!/bin/bash
# M4: builds a Debian/Ubuntu userland package set with qld as the system
# linker, runs the packages' own test suites, and compares the packages with
# the ones the distribution built with GNU ld. Results: docs/testing.md.
#
# Everything runs unprivileged (user namespaces and bubblewrap) in an Ubuntu
# 24.04 root kept in SCRATCH/root; nothing on the host changes. With
# DIST=debian the root is Debian sid instead, for the architectures Ubuntu
# does not have: loong64, and m68k and ppc64 (big-endian) from Debian ports.
#
# Usage:
#   debian.sh setup   QLD SCRATCH             make the root, install the linker
#   debian.sh linker  QLD SCRATCH             replace the qld binary only
#   debian.sh cross   SCRATCH ARCH...         add foreign architectures; with
#                     DIST=debian, one SCRATCH for each: ports lag behind sid
#                     by different amounts, and libraries must match amd64's
#   debian.sh deps    SCRATCH PKG...          install build dependencies
#   debian.sh build   SCRATCH PKG...          build, test and compare
#   debian.sh smoke   SCRATCH ARCH...         run cross-built programs under qemu
#   debian.sh shell   SCRATCH [CMD...]        run a command as the builder
#
# Environment:
#   DIST=debian     for setup: a Debian sid root (remembered in SCRATCH/dist)
#   ARCH=arm64      cross-build for that architecture (deps and build)
#   LINKER=gnu      build with the distribution's GNU ld instead, to tell a
#                   qld problem from a sandbox problem
#   JOBS=2          DEB_BUILD_OPTIONS=parallel=
#   CPUS=0-3        CPUs a build may use (qld takes its thread count from it)
#   NOCHECK=1       build without the test suite (implied for ARCH=)
#   NODEPS=1        do not check the build dependencies: some tools, such as
#                   less, cannot be installed for two architectures at once
#   KEEP=1          keep the build tree
#   HIDE="FILE..."  files to hide from the build: with every package's build
#                   dependencies in one root, configure scripts and test
#                   suites find tools that the distribution's builders lack
#   MIN_FREE_GB=25  wait until this much memory is available
#
# All names a compiler driver can ask for (ld, ld.bfd, ld.gold, and the
# cross ones) are one logging wrapper, so nothing can fall back to another
# linker unseen. The originals are in /usr/lib/qld-debian/real in the root.
# SCRATCH/results/PKG_ARCH_LINKER/ keeps build.log, links.log (requested
# name, linker, output, exit status), the .deb files and compare.txt, and
# compare-gnu.txt when the package was built with LINKER=gnu before: the better
# reference where the archive's packages come from many states of sid.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cmd=${1:?usage: see the head of $0}; shift
if [ "$cmd" = setup ] || [ "$cmd" = linker ]; then
  QLD=$(realpath "$1"); shift
fi
mkdir -p "$1"; SCRATCH=$(cd "$1" && pwd); shift
R=$SCRATCH/root
D=/usr/lib/qld-debian
BASE=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release
[ "$cmd" != setup ] || [ -e "$SCRATCH/dist" ] || echo "${DIST:-ubuntu}" > "$SCRATCH/dist"
DIST=$(cat "$SCRATCH/dist" 2>/dev/null || echo ubuntu)
UBUNTU=http://archive.ubuntu.com/ubuntu/
if [ "$DIST" = debian ]; then
  MIRROR=${MIRROR:-http://deb.debian.org/debian/}
  PORTS=${PORTS:-http://deb.debian.org/debian-ports/}
else
  MIRROR=${MIRROR:-$UBUNTU}
  PORTS=${PORTS:-http://ports.ubuntu.com/ubuntu-ports/}
fi
LINKER=${LINKER:-qld}
ARCH=${ARCH:-amd64}
JOBS=${JOBS:-2}

# as_root CMD...: as (fake) root in the root, writable, for apt.
as_root() {
  flock "$SCRATCH/root.lock" unshare --user --map-root-user --map-auto --mount --pid --fork \
    bash -c '
      R=$1; shift
      mount --rbind /dev "$R/dev"; mount -t proc proc "$R/proc"
      cp -L /etc/resolv.conf "$R/etc/resolv.conf"
      exec chroot "$R" /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 "$@"' _ "$R" "$@"
}

# as_builder BUILD LOGS CMD...: as an ordinary user, root read-only, no
# network, BUILD at /build and LOGS at /var/log/qld-debian. The namespace also
# has other user IDs, although nothing runs as them: fakeroot ignores the EPERM
# of a chown to an ID that exists, but not the EINVAL for one that does not.
as_builder() {
  local build=$1 logs=$2; shift 2
  local uid gid sub subg
  uid=$(id -u); gid=$(id -g)
  sub=$(sed -n "s/^$(id -un):\\([0-9]*\\):.*/\\1/p" /etc/subuid | head -n1)
  subg=$(sed -n "s/^$(id -un):\\([0-9]*\\):.*/\\1/p" /etc/subgid | head -n1)
  local hide=()
  for f in ${HIDE:-}; do hide+=(--ro-bind /dev/null "$f"); done
  nice -n 19 ionice -c 3 ${CPUS:+taskset -c "$CPUS"} \
    unshare --user --setuid 0 --setgid 0 \
      --map-users "0:$sub:1000" --map-users "1000:$uid:1" --map-users "1001:$((sub + 1001)):64000" \
      --map-groups "0:$subg:1000" --map-groups "1000:$gid:1" --map-groups "1001:$((subg + 1001)):64000" \
    bwrap --cap-add CAP_SETUID --cap-add CAP_SETGID --ro-bind "$R" / --dev /dev --proc /proc --ro-bind /sys /sys --perms 1777 --tmpfs /tmp --tmpfs /run \
      --perms 1777 --tmpfs /var/tmp --perms 1777 --tmpfs /dev/shm \
      --bind "$build" /build --bind "$logs" /var/log/qld-debian \
      "${hide[@]}" --unshare-pid --unshare-net --unshare-ipc \
      --unshare-uts --hostname builder --die-with-parent --chdir /build --clearenv \
      --setenv HOME /build/home --setenv USER builder --setenv LOGNAME builder \
      --setenv LC_ALL C.UTF-8 --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin \
      setpriv --reuid 1000 --regid 1000 --clear-groups --inh-caps=-all "$@"
}

install_linker() {
  local tmp=$SCRATCH/wrapper
  cat > "$tmp" <<'EOW'
#!/bin/sh
# Installed by qld's tests/projects/debian.sh in place of every linker.
name=${0##*/}
[ -L "$0" ] && name=$(readlink "$0") && name=${name##*/}
D=/usr/lib/qld-debian
L=/var/log/qld-debian
if [ "$(cat $L/linker 2>/dev/null)" = gnu ]; then
  used=$name
  $D/real/"$name" "$@"
else
  used=qld
  $D/qld "$@"
fi
status=$?
case "$used  $* " in "qld "*" --version "*) cat $L/version-note 2>/dev/null ;; esac
if [ -d $L ]; then
  out=a.out prev=
  for a in "$@"; do
    [ "$prev" = -o ] && out=$a
    case $a in --version|-v|-V|--help) out=$a ;; esac
    prev=$a
  done
  echo "$status ${0##*/} $used $PWD $out" >> $L/links.log
  if [ $status -ne 0 ]; then
    { echo "cd $PWD"; printf '%s\n' "$name" "$@"
      for a in "$@"; do case $a in @*) echo "== $a"; cat "${a#@}" ;; esac; done
    } > "$L/failed-link.$$" 2>/dev/null
  fi
fi
exit $status
EOW
  mkdir -p "$SCRATCH/xfer"
  cp "$tmp" "$SCRATCH/xfer/ld-wrapper"; cp "$QLD" "$SCRATCH/xfer/qld.new"
  strip "$SCRATCH/xfer/qld.new"
  # Through a tar pipe, as the root's own (fake) root user.
  tar -C "$SCRATCH/xfer" -c ld-wrapper qld.new | as_root sh -c "
    mkdir -p $D/real && tar -C $D -x --no-same-owner && chmod 755 $D/ld-wrapper $D/qld.new && mv $D/qld.new $D/qld
    cd /usr/bin
    for f in *-linux-gnu*-ld.bfd *-linux-gnu*-ld.gold; do
      [ -f \"\$f\" ] && [ ! -L \"\$f\" ] || continue
      dpkg-divert --quiet --local --rename --divert $D/real/\$f --add /usr/bin/\$f
    done
    for f in $D/real/*-ld.*; do
      cp $D/ld-wrapper /usr/bin/ld-wrapper.new && mv /usr/bin/ld-wrapper.new /usr/bin/\${f##*/}; done
    for f in $D/real/*-ld.bfd; do ln -sf \${f##*/} \${f%.bfd}; done"
}

# ubuntu_base DIR: unpacks Ubuntu's base image there.
ubuntu_base() {
  mkdir -p "$SCRATCH/dl" "$1"
  curl -fsSL -o "$SCRATCH/dl/SHA256SUMS" "$BASE/SHA256SUMS"
  f=$(sed -n 's/.*\*\(ubuntu-base-.*-base-amd64.tar.gz\)$/\1/p' "$SCRATCH/dl/SHA256SUMS" | sort -V | tail -n1)
  curl -fsSL -o "$SCRATCH/dl/$f" "$BASE/$f"
  (cd "$SCRATCH/dl" && grep -F "*$f" SHA256SUMS | sha256sum -c -)
  unshare --user --map-root-user --map-auto tar -C "$1" -xzf "$SCRATCH/dl/$f"
}

# debian_base DIR: a minimal Debian sid. Ubuntu's archive has the program that
# makes it and Debian's archive key, so apt checks every signature on the way.
debian_base() {
  local final=$R
  R=$SCRATCH/bootstrap
  [ -d "$R/usr" ] || ubuntu_base "$R"
  as_root sh -c "
    printf '%s\n' 'Types: deb' 'URIs: $UBUNTU' 'Suites: noble noble-updates' \
      'Components: main universe' 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
      > /etc/apt/sources.list.d/ubuntu.sources
    echo 'APT::Sandbox::User \"root\";' > /etc/apt/apt.conf.d/90qld-debian
    apt-get update -q"
  install_packages mmdebstrap debian-archive-keyring
  as_root mmdebstrap --mode=root --variant=apt --format=tar \
    --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
    --aptopt='APT::Sandbox::User "root"' \
    sid - "$MIRROR" > "$SCRATCH/dl/debian.tar"
  R=$final
  mkdir -p "$1"
  unshare --user --map-root-user --map-auto tar -C "$1" --exclude='./dev/*' -xf "$SCRATCH/dl/debian.tar"
  rm "$SCRATCH/dl/debian.tar"
  unshare --user --map-root-user --map-auto rm -rf "$SCRATCH/bootstrap"
}

install_packages() {
  as_root apt-get install -y --no-install-recommends "$@"
}

case $cmd in
setup)
  if [ ! -d "$R/usr" ]; then
    if [ "$DIST" = debian ]; then debian_base "$R"; else ubuntu_base "$R"; fi
  fi
  if [ "$DIST" = debian ]; then
    # testing is there for `cross`, which may need an older C library.
    file=debian.sources suites='sid testing' components=main key=debian-archive-keyring
  else
    file=ubuntu.sources suites='noble noble-updates noble-security'
    components='main universe' key=ubuntu-archive-keyring
  fi
  as_root sh -c "
    printf '%s\n' 'Types: deb deb-src' 'URIs: $MIRROR' \
      'Suites: $suites' 'Components: $components' \
      'Architectures: amd64' \
      \"Signed-By: \$(ls /usr/share/keyrings/$key.* | head -n1)\" \
      > /etc/apt/sources.list.d/$file
    [ $DIST = ubuntu ] || rm -f /etc/apt/sources.list
    [ $DIST = ubuntu ] || printf '%s\n' 'Package: *' 'Pin: release n=sid' 'Pin-Priority: 700' \
      > /etc/apt/preferences.d/qld-debian
    # Test suites need a user with a name; apt cannot drop privileges here.
    grep -q '^builder:' /etc/passwd || {
      echo 'builder:x:1000:1000:builder:/build/home:/bin/bash' >> /etc/passwd
      echo 'builder:x:1000:' >> /etc/group; }
    # The base image has no /etc/hosts, which server tests look localhost up in.
    printf '%s\n' '127.0.0.1 localhost builder' '::1 localhost' > /etc/hosts
    # The base image replaces man with a notice, which perl's tests run into.
    ! dpkg-divert --list /usr/bin/man | grep -q . || {
      rm -f /usr/bin/man; dpkg-divert --quiet --rename --remove /usr/bin/man; }
    mkdir -p /build /var/log/qld-debian
    echo 'APT::Sandbox::User \"root\";' > /etc/apt/apt.conf.d/90qld-debian
    apt-get update -q"
  install_packages build-essential fakeroot debhelper devscripts lintian dwz python3
  [ "$DIST" = ubuntu ] || install_packages debian-ports-archive-keyring openssl
  install_linker
  ;;
linker) install_linker ;;
cross)
  if [ "$DIST" = debian ]; then
    for a in "$@"; do
      mirror=$PORTS key=debian-ports-archive-keyring suites='sid unreleased'
      case $a in loong64) mirror=$MIRROR key=debian-archive-keyring suites=sid ;; esac
      as_root sh -c "
        set -e
        dpkg --add-architecture $a
        printf '%s\n' 'Types: deb' 'URIs: $mirror' 'Suites: $suites' 'Components: main' \
          'Architectures: $a' \"Signed-By: \$(ls /usr/share/keyrings/$key.* | head -n1)\" \
          > /etc/apt/sources.list.d/$a.sources
        apt-get update -q
        # The C library must have one version for both architectures, and a
        # port may be behind sid by an upload; testing often still has that one.
        v=\$(apt-cache show libc6:$a | sed -n 's/^Version: //p' | head -n1)
        printf '%s\n' 'Package: src:glibc' \"Pin: version \$v\" 'Pin-Priority: 1001' \
          > /etc/apt/preferences.d/qld-glibc
        # Debian has crossbuild-essential for its own architectures only, but
        # apt-get build-dep asks for it.
        if ! apt-cache show crossbuild-essential-$a > /dev/null 2>&1; then
          t=\$(dpkg-architecture -a $a -q DEB_HOST_GNU_TYPE 2> /dev/null)
          rm -rf /tmp/cbe; mkdir -p /tmp/cbe/DEBIAN
          printf '%s\n' 'Package: crossbuild-essential-$a' 'Version: 0qld' \
            'Architecture: all' 'Maintainer: qld' 'Description: qld debian.sh' \
            \"Depends: gcc-\$t, g++-\$t, dpkg-cross, libc6-dev:$a\" > /tmp/cbe/DEBIAN/control
          dpkg-deb --root-owner-group -b /tmp/cbe /tmp/cbe.deb
          apt-get install -y --allow-downgrades --no-install-recommends /tmp/cbe.deb
        else
          apt-get install -y --allow-downgrades --no-install-recommends crossbuild-essential-$a libc6-dev:$a
        fi
        # dpkg-shlibdeps looks C++ programs' library up in the root.
        apt-get install -y --no-install-recommends libstdc++6:$a"
    done
    QLD=$(mktemp); cp "$R$D/qld" "$QLD"; install_linker; rm -f "$QLD"
    exit
  fi
  for a in "$@"; do
    as_root sh -c "
      dpkg --add-architecture $a
      printf '%s\n' 'Types: deb' 'URIs: $PORTS' \
        'Suites: noble noble-updates noble-security' 'Components: main universe' \
        'Architectures: $a' \
        'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/$a.sources"
  done
  as_root apt-get update -q
  # dpkg-shlibdeps looks the libraries of what was built up in the root.
  for a in "$@"; do install_packages "crossbuild-essential-$a" "libc6-dev:$a" "libstdc++6:$a"; done
  QLD=$(mktemp); cp "$R$D/qld" "$QLD"; install_linker; rm -f "$QLD"
  ;;
deps)
  if [ "$ARCH" = amd64 ]; then
    as_root apt-get build-dep -y "$@"
  else
    as_root apt-get build-dep -y -a "$ARCH" -P cross,nocheck "$@"
  fi
  ;;
smoke)
  # Debian's qemu-user is static, and its programs have no suffix.
  if [ "$DIST" = debian ]; then
    static=; as_root sh -c 'command -v qemu-m68k' > /dev/null || install_packages qemu-user
  else
    static=-static
    as_root sh -c 'command -v qemu-aarch64-static' > /dev/null || install_packages qemu-user-static
  fi
  for a in "$@"; do
    build=$SCRATCH/build/smoke_$a
    rm -rf "$build"; mkdir -p "$build/debs" "$build/logs"
    cp "$SCRATCH"/results/*_"${a}"_qld/*_"$a".deb "$build/debs/"
    case $a in arm64) q=aarch64 ;; armhf) q=arm ;; ppc64el) q=ppc64le ;; loong64) q=loongarch64 ;; *) q=$a ;; esac
    cp "$here/debian-smoke.sh" "$build/"
    status=0
    as_builder "$build" "$build/logs" bash debian-smoke.sh "qemu-$q$static" || status=$?
    [ $status -eq 0 ] && r=PASS || r=FAIL
    echo "$r smoke $a"
    chmod -R u+rwX "$build"; rm -rf "$build"
  done
  ;;
shell)
  mkdir -p "$SCRATCH/shell" "$SCRATCH/shell-logs"; echo "$LINKER" > "$SCRATCH/shell-logs/linker"
  as_builder "$SCRATCH/shell" "$SCRATCH/shell-logs" "${@:-bash}"
  ;;
build)
  failed=0
  for pkg in "$@"; do
    out=$SCRATCH/results/${pkg}_${ARCH}_$LINKER
    build=$SCRATCH/build/${pkg}_${ARCH}_$LINKER
    rm -rf "$out"; [ ! -d "$build" ] || { chmod -R u+rwX "$build"; rm -rf "$build"; }
    mkdir -p "$out/logs" "$build/home" "$build/debs" "$build/archive"
    echo "$LINKER" > "$out/logs/linker"
    while [ "$(free -g | awk '/^Mem/{print $7}')" -lt "${MIN_FREE_GB:-25}" ]; do sleep 30; done
    # The source and the distribution's own binary packages, while there is
    # network access. Downloaded as the root's user, copied out through a pipe.
    as_root sh -c "
      rm -rf /var/tmp/dl; mkdir -p /var/tmp/dl/src /var/tmp/dl/deb; cd /var/tmp/dl/src
      apt-get source -q --download-only $pkg >&2
      cd ../deb
      for p in \$(sed -n '/^Package-List:/,/^[^ ]/s/^ \\([^ ]*\\) deb .*/\\1/p' ../src/*.dsc); do
        apt-get download -q \$p:$ARCH >&2 || apt-get download -q \$p >&2 || true
      done
      cd ..; tar c src deb" > "$out/dl.tar" 2> "$out/download.log" ||
      { echo "FAIL $pkg: download"; failed=1; continue; }
    tar -C "$build/archive" -xf "$out/dl.tar"; rm "$out/dl.tar"
    options="parallel=$JOBS" profiles= flags="-b"
    if [ "$ARCH" != amd64 ]; then
      options="$options nocheck"; profiles="cross nocheck"; flags="-b -a$ARCH"
      # The biarch packages of ppc64 are 32-bit PowerPC, which qld does not link.
      [ "$ARCH" != ppc64 ] || profiles="$profiles nobiarch"
    elif [ -n "${NOCHECK:-}" ]; then
      options="$options nocheck"
    fi
    case $pkg in
      # Its configure script turns symbol versions off unless `ld --version`
      # has a GNU ld version, "GNU gold" or "LLD " somewhere, whatever
      # --enable-symvers says. See "Version probing" in docs/compatibility.md.
      libffi) echo 'Options as in LLD and GNU ld.' > "$out/logs/version-note" ;;
    esac
    start=$(date +%s)
    status=0
    # `nohup` and `&` leave signals ignored that some suites test.
    as_builder "$build" "$out/logs" \
      env DEB_BUILD_OPTIONS="$options" ${profiles:+DEB_BUILD_PROFILES="$profiles"} \
        setsid -w env --default-signal=HUP,INT,QUIT sh -c "
        set -e
        dpkg-source -x archive/src/*.dsc source
        cd source
        dpkg-buildpackage $flags ${NODEPS:+-d} -us -uc -rfakeroot" > "$out/build.log" 2>&1 < /dev/null || status=$?
    end=$(date +%s)
    version=$(sed -n 's/^dpkg-buildpackage: info: source version //p' "$out/build.log")
    if [ $status -eq 0 ]; then
      mv "$build"/*.deb "$build"/*.ddeb "$out/" 2>/dev/null || true
      python3 -I "$here/debian-compare.py" "$build" "$out" "$LINKER" > "$out/compare.txt" 2>&1 ||
        echo "compare: differences" >> "$out/compare.txt"
      # What GNU ld makes of the same source with the same tools, if built.
      gnu=$SCRATCH/results/${pkg}_${ARCH}_gnu
      if [ "$LINKER" = qld ] && ls "$gnu"/*.deb > /dev/null 2>&1; then
        python3 -I "$here/debian-compare.py" "$build" "$out" qld "$gnu" > "$out/compare-gnu.txt" 2>&1 ||
          echo "compare: differences" >> "$out/compare-gnu.txt"
      fi
      result=PASS
    else
      result="FAIL($status)"; failed=1
    fi
    links=$(grep -c . "$out/logs/links.log" 2>/dev/null || true)
    bad=$(awk '$1 != 0' "$out/logs/links.log" 2>/dev/null | wc -l)
    other=$(awk '$3 != "qld"' "$out/logs/links.log" 2>/dev/null | wc -l)
    echo "$result $pkg $version $ARCH linker=$LINKER $((end - start))s links=$links failed-links=$bad not-qld=$other" |
      tee -a "$SCRATCH/results/summary.txt"
    if [ -z "${KEEP:-}" ] && [ $status -eq 0 ]; then
      chmod -R u+rwX "$build"; rm -rf "$build"
    fi
  done
  exit $failed
  ;;
*) echo "$0: unknown command $cmd" >&2; exit 2 ;;
esac
