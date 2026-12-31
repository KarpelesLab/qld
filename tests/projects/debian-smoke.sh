#!/bin/bash
# Run by `debian.sh smoke`, inside its root, with the rebuilt .deb files of
# one architecture in debs/: unpacks them and runs their programs, with their
# own rebuilt shared libraries, under qemu-user. The expected results come
# from the root's native tools, or are constants.
#
# Usage: debian-smoke.sh QEMU
qemu=$1
for d in debs/*.deb; do dpkg-deb -x "$d" x; done
lib=$PWD/$(ls -d x/usr/lib/*-linux-gnu* | head -n1)
pass=0 fail=0 skip=0

path_of() { ls -d "x/usr/bin/$1" "x/bin/$1" 2> /dev/null | head -n1; }
run() {
  local p; p=$(path_of "$1"); shift
  # LC_ALL=C: the native locale files have the wrong byte order for s390x.
  # A broken program may as well never end.
  timeout 300 "$qemu" -E LD_LIBRARY_PATH="$lib" -E LC_ALL=C "$p" "$@"
}
# check PROGRAM EXPECTED FUNCTION: FUNCTION prints EXPECTED.
check() {
  if [ -z "$(path_of "$1")" ]; then skip=$((skip + 1)); return; fi
  local got; got=$("$3" 2>> errors)
  if [ "$got" = "$2" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1)); echo "FAIL $3: expected '$2', got '$got'"
  fi
}

head -c 3000000 /usr/bin/perl > in
seq 1 20000 > n
printf 'a:\n\t@echo ok\n' > mk
echo '<a><b/></a' > bad.xml
sum=$(sha256sum < in)
sha3=$(openssl dgst -sha3-256 -r in | cut -d' ' -f1)

t_hello() { run hello -g hi; }
t_bzip2() { run bzip2 -c in | run bzip2 -dc | sha256sum; }
t_xz() { run xz -T2 -c in | run xz -dc | sha256sum; }
t_zstd() { run zstd -T2 -qc in | run zstd -dqc | sha256sum; }
# C++ (the alternatives system makes `lzip` a link to it).
t_lzip() { run lzip.lzip -c in | run lzip.lzip -dc | sha256sum; }
t_sed() { run sed -nE 's/^(7)+$/<&>/p' n | tr -d '\n'; }
t_grep() { run grep -cP '^1(?=9)' n; }
t_pcre2grep() { run pcre2grep -c '^1(?=9)' n; }
t_dash() { run dash -c 'echo $((6*7))'; }
t_bash() { run bash -c 'declare -A a; a[x]=5; echo ${a[x]}'; }
t_find() { run find debs -name '*.deb' | wc -l; }
t_file() { run file -b -m x/usr/lib/file/magic.mgc in | cut -d' ' -f1; }
t_make() { run make -sf mk; }
t_tar() { run tar -cf t.tar n in && run tar -xOf t.tar in | sha256sum; }
t_sort() { run sort -rn n | head -n1; }
t_sha256sum() { run sha256sum < in; }
t_factor() { run factor 18446744073709551617; }
t_tput() { run tput -T xterm cols; }
t_less() { run less --version | head -n1 | cut -d' ' -f1; }
t_xmlwf() { run xmlwf bad.xml | cut -d: -f1; }
t_openssl_sha3() { run openssl dgst -sha3-256 -r in | cut -d' ' -f1; }
t_openssl_ecdsa() {
  run openssl ecparam -name prime256v1 -genkey -noout -out key.pem &&
    run openssl dgst -sha256 -sign key.pem -out sig in &&
    run openssl ec -in key.pem -pubout -out pub.pem &&
    openssl dgst -sha256 -verify pub.pem -signature sig in
}

check hello hi t_hello
check bzip2 "$sum" t_bzip2
check xz "$sum" t_xz
check zstd "$sum" t_zstd
check lzip.lzip "$sum" t_lzip
check sed '<7><77><777><7777>' t_sed
check grep 1111 t_grep
check pcre2grep 1111 t_pcre2grep
check dash 42 t_dash
check bash 5 t_bash
check find "$(find debs -name '*.deb' | wc -l)" t_find
check file ELF t_file
check make ok t_make
check tar "$sum" t_tar
check sort 20000 t_sort
check sha256sum "$sum" t_sha256sum
check factor "$(factor 18446744073709551617)" t_factor
check tput 80 t_tput
check less less t_less
check xmlwf bad.xml t_xmlwf
check openssl "$sha3" t_openssl_sha3
check openssl 'Verified OK' t_openssl_ecdsa

echo "$pass passed, $fail failed, $skip not built"
[ $fail -eq 0 ] || { tail -n 20 errors; exit 1; }
