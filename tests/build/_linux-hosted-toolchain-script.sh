#!@targetBash@/bin/bash
set -euxo pipefail

export PATH=@targetCc@/bin:@targetGcc@/bin:@targetBinutils@/bin:@targetCoreutils@/bin:@targetGrep@/bin:@targetUtilLinux@/bin
export HOME=/tmp
export TMPDIR=/tmp
export LC_ALL=C

mount -t proc proc /proc
mount -t sysfs sysfs /sys
cd /tmp

test "$(gcc -dumpmachine)" = aarch64-unknown-linux-gnu
test "$(ld --version | head -n 1)" = "GNU ld (GNU Binutils) 2.41"
for driver in gcc g++ cc c++; do
  for program in as ld; do
    selected=$("$driver" -print-prog-name="$program")
    expected="@targetBinutils@/bin/$program"
    test "$(readlink -f "$selected")" = "$(readlink -f "$expected")"
  done
done

cat > hosted.c <<'SOURCE'
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) static int compute(const char *text) {
    char buffer[32];
    strcpy(buffer, text);
    return (int)strlen(buffer) + 36;
}

int main(void) {
    return printf("hosted C result: %d\n", compute("ANDYL!")) < 0;
}
SOURCE
cc hosted.c -o hosted-c
test "$(./hosted-c)" = "hosted C result: 42"

cat > hosted.cc <<'SOURCE'
#include <algorithm>
#include <iostream>
#include <vector>

int main() {
    std::vector<int> values{23, 19};
    std::sort(values.begin(), values.end());
    std::cout << "hosted C++ result: " << values[0] + values[1] << '\n';
}
SOURCE
c++ hosted.cc -o hosted-cxx
test "$(./hosted-cxx)" = "hosted C++ result: 42"

for script in ldd sotruss xtrace; do
  test "$(head -n 1 @targetGlibcBin@/bin/$script)" = '#!@targetBash@/bin/bash'
  @targetGlibcBin@/bin/$script --help > /tmp/libc-$script-help.txt
  test -s /tmp/libc-$script-help.txt
done
test "$(head -n 1 @targetGlibcBin@/bin/mtrace)" = '#!@targetPerl@/bin/perl'
@targetGlibcBin@/bin/mtrace --help > /tmp/libc-mtrace-help.txt
test -s /tmp/libc-mtrace-help.txt
printf '+ 0x1234 0x10\n- 0x1234\n' > /tmp/allocations.trace
@targetGlibcBin@/bin/mtrace /tmp/allocations.trace > /tmp/mtrace-balanced.txt
grep -Fq 'No memory leaks.' /tmp/mtrace-balanced.txt
printf '+ 0x1234 0x10\n' > /tmp/allocations.trace
mtrace_status=0
@targetGlibcBin@/bin/mtrace /tmp/allocations.trace > /tmp/mtrace-leak.txt || mtrace_status=$?
test "$mtrace_status" -eq 1
grep -Fq 'Memory not freed:' /tmp/mtrace-leak.txt

@targetGlibcBin@/bin/ldd ./hosted-c > /tmp/hosted-c-libraries.txt
grep -Fq libc.so.6 /tmp/hosted-c-libraries.txt

readelf -h hosted-c > hosted.header
readelf -W -l hosted-c > hosted.segments
readelf -d hosted-c > hosted.dynamic
objdump -d hosted-c > hosted.disassembly

grep -Eq 'Type:.*DYN' hosted.header
grep -Eq 'GNU_STACK.*RW ' hosted.segments
grep -Fq 'GNU_RELRO' hosted.segments
grep -Fq 'BIND_NOW' hosted.dynamic
grep -Fq 'paciasp' hosted.disassembly

cc -fno-PIE -no-pie hosted.c -o hosted-no-pie
readelf -h hosted-no-pie > hosted-no-pie.header
grep -Eq 'Type:.*EXEC' hosted-no-pie.header
test "$(./hosted-no-pie)" = "hosted C result: 42"

printf 'int main(void) { int value = ; return value; }\n' > invalid.c
if cc invalid.c -o invalid-program >/tmp/invalid.stdout 2>/tmp/invalid.stderr; then
  echo 'hosted compiler accepted malformed C' >&2
  exit 1
fi
test -s /tmp/invalid.stderr

@llvmScript@
@rustScript@

echo AOS_HOSTED_TOOLCHAIN_VM_PASS
sync
echo b > /proc/sysrq-trigger
while :; do sleep 1; done
