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
rpm -q almalinux-release 2>&1 | tee -a "$REPORT" || true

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
  TMP_ERRNO="$(mktemp -d)"
  trap 'rm -rf "${TMP_ERRNO:-}" "${TMP_ACL:-}"' EXIT
  cat > "$TMP_ERRNO/errno_probe.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
void *probe_enodata(void) { errno = ENODATA; return NULL; }
void *probe_einval(void) { errno = EINVAL; return NULL; }
void *probe_success(void) { errno = 0; return (void *)(size_t)0x4d54524c; }
C
  gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o "$TMP_ERRNO/liberrno_probe.so" "$TMP_ERRNO/errno_probe.c"
  LIB_PATH="$TMP_ERRNO/liberrno_probe.so" ruby - <<'RUBY' 2>&1 | tee -a "$REPORT"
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
  LIB_PATH="$TMP_ERRNO/liberrno_probe.so" ruby - <<'RUBY' 2>&1 | tee -a "$REPORT"
require "fiddle"
begin
  default_handle = Fiddle::Handle.new(Fiddle::Handle::DEFAULT)
  errno_location = Fiddle::Function.new(
    default_handle["__errno_location"], [], Fiddle::TYPE_VOIDP
  )
  probe_handle = Fiddle::Handle.new(ENV.fetch("LIB_PATH"))
  %w[probe_enodata probe_einval probe_success].each do |name|
    fn = Fiddle::Function.new(probe_handle[name], [], Fiddle::TYPE_VOIDP)
    begin
      Fiddle.singleton_class.send(:undef_method, :last_error) if Fiddle.respond_to?(:last_error)
      Fiddle.singleton_class.send(:undef_method, :last_error=) if Fiddle.respond_to?(:last_error=)
      fn.call
      errno_pointer = errno_location.call
      errno_value = Fiddle::Pointer.new(errno_pointer.to_i)[0, 4].unpack1("i")
      puts "direct_errno_location_#{name}=#{errno_value}"
    rescue Exception => e
      puts "direct_errno_location_#{name}=CALL_ERROR:#{e.class}:#{e.message}"
    end
  end
rescue Exception => e
  puts "DIRECT_ERRNO_LOCATION_SETUP_ERROR=#{e.class}:#{e.message}"
end
RUBY
else
  log "NATIVE_ERRNO_PROBE=SKIPPED (ruby and gcc required)"
fi

section "PERL POSIX ACL / XATTR END-TO-END READ PROBE"
if command -v perl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
  TMP_ACL="$(mktemp -d)"
  chmod 0700 "$TMP_ACL"
  touch "$TMP_ACL/access-fixture"
  chmod 0600 "$TMP_ACL/access-fixture"

  # Mutations are confined to disposable fixtures inside the ephemeral GitHub-hosted runner.
  setfacl -m u:12345:r--,g:12346:r-x,m:r-x "$TMP_ACL/access-fixture"
  setfacl -m d:u:12345:r--,d:g:12346:r-x,d:m:r-x "$TMP_ACL"

  getfacl -n -c "$TMP_ACL/access-fixture" | tee -a "$REPORT"
  getfacl -n -c "$TMP_ACL" | tee -a "$REPORT"

  perl - "$TMP_ACL/access-fixture" "$TMP_ACL" <<'PERL' 2>&1 | tee -a "$REPORT"
use strict;
use warnings;
use Errno qw(ENODATA EINVAL);

my ($file, $dir) = @ARGV;
my %tag_name = (
  0x01 => 'USER_OBJ',
  0x02 => 'USER',
  0x04 => 'GROUP_OBJ',
  0x08 => 'GROUP',
  0x10 => 'MASK',
  0x20 => 'OTHER',
);
my %rank = (0x01=>1,0x02=>2,0x04=>3,0x08=>4,0x10=>5,0x20=>6);

sub llist_names {
  my ($path) = @_;
  my $probe = "\0";
  my $size = syscall(195, $path, $probe, 0);
  die "llistxattr_size_failed path=$path errno=" . (0+$!) . " ($!)" if $size < 0;
  my $buf = "\0" x ($size || 1);
  my $got = syscall(195, $path, $buf, $size);
  die "llistxattr_read_failed path=$path errno=" . (0+$!) . " ($!)" if $got < 0;
  return grep { length($_) } split(/\0/, substr($buf, 0, $got));
}

sub lget_value {
  my ($path, $name) = @_;
  my $probe = "\0";
  my $size = syscall(192, $path, $name, $probe, 0);
  if ($size < 0) {
    my $err = 0 + $!;
    return (undef, $err) if $err == ENODATA;
    die "lgetxattr_size_failed path=$path name=$name errno=$err ($!)";
  }
  my $buf = "\0" x ($size || 1);
  my $got = syscall(192, $path, $name, $buf, $size);
  die "lgetxattr_read_failed path=$path name=$name errno=" . (0+$!) . " ($!)" if $got < 0;
  die "lgetxattr_size_changed path=$path name=$name expected=$size got=$got" if $got != $size;
  return (substr($buf, 0, $got), 0);
}

sub parse_acl {
  my ($scope, $raw) = @_;
  die "$scope acl xattr too short" if length($raw) < 4;
  my $version = unpack('V', substr($raw, 0, 4));
  die "$scope acl header version=$version expected=2" if $version != 2;
  my $payload = length($raw) - 4;
  die "$scope acl payload misaligned size=$payload" if $payload % 8;
  my (@entries, %seen_uid, %seen_gid);
  my ($last_rank, $last_uid, $last_gid) = (0, -1, -1);

  for (my $off=4; $off<length($raw); $off+=8) {
    my ($tag, $perm, $id) = unpack('v v V', substr($raw, $off, 8));
    die "$scope unknown tag=$tag" unless exists $tag_name{$tag};
    die "$scope invalid permission bits=$perm" if ($perm & ~7) != 0;
    my $r = $rank{$tag};
    die "$scope noncanonical tag order" if $r < $last_rank;
    $last_rank = $r;

    if ($tag == 0x02) {
      die "$scope named user has undefined id" if $id == 0xffffffff;
      die "$scope duplicate UID=$id" if $seen_uid{$id}++;
      die "$scope nonascending UID=$id" if $id <= $last_uid;
      $last_uid = $id;
    } elsif ($tag == 0x08) {
      die "$scope named group has undefined id" if $id == 0xffffffff;
      die "$scope duplicate GID=$id" if $seen_gid{$id}++;
      die "$scope nonascending GID=$id" if $id <= $last_gid;
      $last_gid = $id;
    } else {
      die "$scope base/mask entry has invalid id=$id" if $id != 0xffffffff;
    }

    my $bits = (($perm & 4) ? 'r' : '-') . (($perm & 2) ? 'w' : '-') . (($perm & 1) ? 'x' : '-');
    push @entries, sprintf('%s:%s:%s:%s', $scope, $tag_name{$tag},
      (($tag == 0x02 || $tag == 0x08) ? $id : '-'), $bits);
  }
  my %counts;
  $counts{$_}++ for map { (split /:/, $_)[1] } @entries;
  for my $required (qw(USER_OBJ GROUP_OBJ OTHER)) {
    die "$scope missing required $required" unless $counts{$required} == 1;
  }
  die "$scope named user fixture absent" unless $seen_uid{12345};
  die "$scope named group fixture absent" unless $seen_gid{12346};
  die "$scope mask missing" unless $counts{MASK} == 1;
  return @entries;
}

my @file_names = llist_names($file);
die "file xattr list missing system.posix_acl_access" unless grep { $_ eq 'system.posix_acl_access' } @file_names;
my ($access_raw, $access_err) = lget_value($file, 'system.posix_acl_access');
die "file access ACL returned ENODATA" unless defined $access_raw;
my @access = parse_acl('access', $access_raw);
print "PERL_SYSCALL_llistxattr=PASS syscall=195 names=", join(',', sort @file_names), "\n";
print "PERL_SYSCALL_lgetxattr_ACCESS=PASS syscall=192\n";
print "$_\n" for @access;

my @dir_names = llist_names($dir);
die "directory xattr list missing system.posix_acl_default" unless grep { $_ eq 'system.posix_acl_default' } @dir_names;
my ($default_raw, $default_err) = lget_value($dir, 'system.posix_acl_default');
die "directory default ACL returned ENODATA" unless defined $default_raw;
my @default = parse_acl('default', $default_raw);
print "PERL_SYSCALL_lgetxattr_DEFAULT=PASS syscall=192\n";
print "$_\n" for @default;

my ($no_default, $missing_errno) = lget_value($file, 'system.posix_acl_default');
die "regular file default ACL unexpectedly exists" if defined $no_default;
die "missing default ACL errno=$missing_errno expected ENODATA=" . ENODATA unless $missing_errno == ENODATA;
print "PERL_ENODATA_DEFAULT_ACL=PASS errno=$missing_errno\n";
print "PERL_ACL_BINARY_VALIDATION=PASS\n";
PERL
else
  log "PERL_ACL_XATTR_PROBE=SKIPPED (Perl, acl tools required)"
fi

section "LIBACL / XATTR LIBRARY AVAILABILITY"
for lib in /lib64/libacl.so.1 /usr/lib64/libacl.so.1 /lib/x86_64-linux-gnu/libacl.so.1; do
  if [[ -r "$lib" ]]; then printf 'READABLE=%s\n' "$lib" | tee -a "$REPORT"; fi
done
if ! grep -q '^READABLE=' "$REPORT"; then log "LIBACL_SHARED_OBJECT=NOT_FOUND_IN_COMMON_PATHS"; fi

section "SUMMARY"
log "HARNESS_RESULT=COMPLETED"
log "INTERPRETATION=Diagnostic runner evidence only; not proof of identical RumahWeb account namespace/runtime."
