#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

OUT_DIR="${1:-audit-results}"
mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/runtime-report.txt"
: > "$REPORT"

log() { printf '%s\n' "$*" | tee -a "$REPORT"; }
section() { log ""; log "===== $* ====="; }

section "RUNNER IDENTITY"
date -u '+UTC=%Y-%m-%dT%H:%M:%SZ' | tee -a "$REPORT"
uname -a | tee -a "$REPORT"
if [[ -r /etc/os-release ]]; then cat /etc/os-release | tee -a "$REPORT"; fi
printf 'ARCH=%s\n' "$(uname -m)" | tee -a "$REPORT"

section "TOOL AVAILABILITY"
for tool in bash ruby perl gcc getfacl setfacl getfattr setfattr; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%s=%s\n' "$tool" "$(command -v "$tool")" | tee -a "$REPORT"
  else
    printf '%s=MISSING\n' "$tool" | tee -a "$REPORT"
  fi
done

section "RUBY / FIDDLE API"
if command -v ruby >/dev/null 2>&1; then
  ruby -v | tee -a "$REPORT"
  ruby - <<'RUBY' 2>&1 | tee -a "$REPORT"
begin
  require "fiddle"
  puts "RUBY_ENGINE=#{defined?(RUBY_ENGINE) ? RUBY_ENGINE : 'unknown'}"
  puts "FIDDLE_VERSION=#{defined?(Fiddle::VERSION) ? Fiddle::VERSION : 'UNDEFINED'}"
  %i[Function Handle Pointer].each { |n| puts "Fiddle::#{n}=#{!!Fiddle.const_defined?(n)}" }
  %i[last_error last_error= dlopen].each { |n| puts "Fiddle.#{n}=#{Fiddle.respond_to?(n)}" }
  puts "FIDDLE_METHODS=#{Fiddle.methods(false).sort.join(',')}"
rescue Exception => e
  warn "FIDDLE_LOAD_ERROR=#{e.class}:#{e.message}"
  exit 2
end
RUBY
else
  log "RUBY=UNAVAILABLE"
fi

section "NATIVE ERRNO CAPTURE PROBE"
if command -v ruby >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  cat > "$TMP/errno_probe.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
void *probe_enodata(void) { errno = ENODATA; return NULL; }
void *probe_einval(void) { errno = EINVAL; return NULL; }
void *probe_success(void) { errno = 0; return (void *)(size_t)0x4d54524c; }
C
  gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o "$TMP/liberrno_probe.so" "$TMP/errno_probe.c"
  LIB_PATH="$TMP/liberrno_probe.so" ruby - <<'RUBY' 2>&1 | tee -a "$REPORT"
require "fiddle"
lib = ENV.fetch("LIB_PATH")
handle = Fiddle::Handle.new(lib)
%w[probe_enodata probe_einval probe_success].each do |name|
  fn = Fiddle::Function.new(handle[name], [], Fiddle::TYPE_VOIDP)
  begin
    result = fn.call
    errno_snapshot = Fiddle.respond_to?(:last_error) ? Fiddle.last_error : "UNAVAILABLE"
    puts "#{name}:return=#{result.to_i}:Fiddle.last_error=#{errno_snapshot}"
  rescue Exception => e
    puts "#{name}:CALL_ERROR=#{e.class}:#{e.message}"
  end
end
RUBY
else
  log "NATIVE_ERRNO_PROBE=SKIPPED (ruby and gcc required)"
fi

section "PERL POSIX ACL / XATTR READ-ONLY PROBE"
if command -v perl >/dev/null 2>&1; then
  perl -v | head -n 2 | tee -a "$REPORT"
  perl -e '
    use strict; use warnings;
    for my $name (qw(getxattr lgetxattr listxattr llistxattr syscall)) {
      my $ok = eval "require $name; 1";
      print "$name=", ($ok ? "MODULE_AVAILABLE" : "MODULE_UNAVAILABLE"), "\n";
    }
    print "SYS_getxattr=", (defined &SYS_getxattr ? SYS_getxattr() : "UNDEFINED"), "\n";
    print "SYS_lgetxattr=", (defined &SYS_lgetxattr ? SYS_lgetxattr() : "UNDEFINED"), "\n";
    print "SYS_llistxattr=", (defined &SYS_llistxattr ? SYS_llistxattr() : "UNDEFINED"), "\n";
  ' 2>&1 | tee -a "$REPORT" || true
else
  log "PERL=UNAVAILABLE"
fi

section "LIBACL / XATTR LIBRARY AVAILABILITY"
for lib in /lib64/libacl.so.1 /usr/lib64/libacl.so.1 /lib/x86_64-linux-gnu/libacl.so.1; do
  if [[ -r "$lib" ]]; then printf 'READABLE=%s\n' "$lib" | tee -a "$REPORT"; fi
done
if ! grep -q '^READABLE=' "$REPORT"; then log "LIBACL_SHARED_OBJECT=NOT_FOUND_IN_COMMON_PATHS"; fi

section "SUMMARY"
log "HARNESS_RESULT=COMPLETED"
log "INTERPRETATION=Diagnostic runner evidence only; not RumahWeb target proof."
