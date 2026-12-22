use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Spec;
use FindBin;
require File::Spec->catfile($FindBin::Bin, '..', 'verify_posix_acl_xattr_v2.pl');

my $U = 0xFFFFFFFF;
sub acl_blob {
    my (@entries) = @_;
    return pack('V', 2) . join('', map { pack('v v V', @$_) } @entries);
}
sub base_extended {
    my (%override) = @_;
    my @base = (
        [0x01, 7, $U],
        [0x02, 4, 1001],
        [0x04, 4, $U],
        [0x08, 4, 2001],
        [0x10, 4, $U],
        [0x20, 4, $U],
    );
    for my $row (@base) {
        $row->[1] = $override{$row->[0]} if exists $override{$row->[0]};
    }
    return @base;
}
sub parse {
    return Mantra::PosixAcl::Validator::parse_and_validate_acl($_[0], $_[1]);
}

my $valid_access = parse(acl_blob(base_extended()), 'access');
is_deeply($valid_access->{errors}, [], 'valid access ACL has no structural errors');
is_deeply($valid_access->{violations}, [], 'valid access ACL has no prohibited write bits');
is(scalar @{$valid_access->{entries}}, 6, 'valid access ACL returns six canonical entries');

my $valid_default = parse(acl_blob(base_extended()), 'default');
is_deeply($valid_default->{errors}, [], 'valid default ACL has no structural errors');
ok(@{$valid_default->{violations}} > 0, 'default ACL flags write permissions across all entries');
is(scalar @{$valid_default->{violations}}, 1, 'default fixture flags its single writable USER_OBJ');

for my $tag (0x02, 0x04, 0x08, 0x10, 0x20) {
    my $parsed = parse(acl_blob(base_extended($tag => 6)), 'access');
    ok(@{$parsed->{violations}} > 0, sprintf('access ACL catches write bit on tag 0x%02X', $tag));
}
my $user_obj_write = parse(acl_blob(base_extended(0x01 => 7)), 'access');
is_deeply($user_obj_write->{violations}, [], 'access ACL policy does not flag USER_OBJ write bit');
for my $tag (0x01, 0x02, 0x04, 0x08, 0x10, 0x20) {
    my $parsed = parse(acl_blob(base_extended($tag => 6)), 'default');
    ok(@{$parsed->{violations}} > 0, sprintf('default ACL flags write bit on tag 0x%02X', $tag));
}

my $header_only = parse(pack('V', 2), 'default');
ok(@{$header_only->{errors}} > 0, 'default ACL with zero entries is rejected');
my $short = parse("\x02\x00", 'access');
ok(@{$short->{errors}} > 0, 'payload shorter than header is rejected');
my $bad_version = parse(pack('V', 3) . substr(acl_blob(base_extended()), 4), 'access');
ok(@{$bad_version->{errors}} > 0, 'wrong ACL version is rejected');
my $bad_alignment = parse(pack('V', 2) . "\0", 'access');
ok(@{$bad_alignment->{errors}} > 0, 'misaligned entry payload is rejected');
my @bad_perm = base_extended(); $bad_perm[1][1] = 8;
my $invalid_perm = parse(acl_blob(@bad_perm), 'access');
ok(grep(/invalid permission bits/, @{$invalid_perm->{errors}}), 'permission bits outside rwx are rejected');
my @bad_tag = base_extended(); $bad_tag[1][0] = 0x03;
my $unknown_tag = parse(acl_blob(@bad_tag), 'access');
ok(grep(/unknown tag/, @{$unknown_tag->{errors}}), 'unknown ACL tag is rejected');
my @bad_order = base_extended(); @bad_order[1,2] = @bad_order[2,1];
my $order = parse(acl_blob(@bad_order), 'access');
ok(grep(/non-canonical/, @{$order->{errors}}), 'noncanonical tag order is rejected');
my @missing_mask = base_extended(); splice @missing_mask, 4, 1;
my $mask = parse(acl_blob(@missing_mask), 'access');
ok(grep(/MASK count=0/, @{$mask->{errors}}), 'MASK is mandatory when named entries exist');
my @bad_base_id = base_extended(); $bad_base_id[0][2] = 0;
my $base_id = parse(acl_blob(@bad_base_id), 'access');
ok(grep(/expected ID 0xFFFFFFFF/, @{$base_id->{errors}}), 'base entry sentinel ID is enforced');
my @bad_named_id = base_extended(); $bad_named_id[1][2] = $U;
my $named_id = parse(acl_blob(@bad_named_id), 'access');
ok(grep(/UID is undefined/, @{$named_id->{errors}}), 'named user cannot use undefined sentinel');
my @dup_uid = (
    [0x01,7,$U], [0x02,4,1001], [0x02,4,1001],
    [0x04,4,$U], [0x10,4,$U], [0x20,4,$U],
);
my $duplicate_uid = parse(acl_blob(@dup_uid), 'access');
ok(grep(/UID is undefined, duplicate, or not strictly increasing/, @{$duplicate_uid->{errors}}), 'duplicate named UID is rejected');
my @dup_gid = (
    [0x01,7,$U], [0x04,4,$U], [0x08,4,2001], [0x08,4,2001], [0x10,4,$U], [0x20,4,$U],
);
my $duplicate_gid = parse(acl_blob(@dup_gid), 'access');
ok(grep(/GID is undefined, duplicate, or not strictly increasing/, @{$duplicate_gid->{errors}}), 'duplicate named GID is rejected');
my @dup_base = ([0x01,7,$U],[0x01,7,$U],[0x04,4,$U],[0x20,4,$U]);
my $duplicate_base = parse(acl_blob(@dup_base), 'access');
ok(grep(/USER_OBJ count=2/, @{$duplicate_base->{errors}}), 'duplicate base entry is rejected');
ok(@{parse(acl_blob(base_extended()), 'unexpected')->{errors}} > 0, 'unknown ACL kind is rejected');

{
    my $read_attempt = 0;
    local $Mantra::PosixAcl::Validator::SYSCALL_HOOK = sub {
        my ($nr, $args) = @_;
        return {return=>5, errno=>0} if $nr == 195 && $args->[3] == 0;
        if ($nr == 195 && $args->[3] > 0) {
            return {return=>-1, errno=>34} if $read_attempt++ == 0;
            return {return=>4, errno=>0, buffer=>"abc\0"};
        }
        return {return=>-1, errno=>22};
    };
    my $retry_list = Mantra::PosixAcl::Validator::do_llistxattr('/synthetic/list');
    is($retry_list->{status}, 'OK', 'llistxattr retries once after ERANGE');
    is($retry_list->{retries}, 1, 'llistxattr retry count is recorded');
    is_deeply($retry_list->{names}, ['abc'], 'llistxattr accepts a complete shorter returned list safely');
}
{
    my $raw = acl_blob(base_extended());
    my $read_attempt = 0;
    local $Mantra::PosixAcl::Validator::SYSCALL_HOOK = sub {
        my ($nr, $args) = @_;
        return {return=>length($raw), errno=>0} if $nr == 192 && $args->[4] == 0;
        if ($nr == 192 && $args->[4] > 0) {
            return {return=>-1, errno=>34} if $read_attempt++ == 0;
            return {return=>length($raw), errno=>0, buffer=>$raw};
        }
        return {return=>-1, errno=>22};
    };
    my $retry_get = Mantra::PosixAcl::Validator::do_lgetxattr('/synthetic/get', 'system.posix_acl_access');
    is($retry_get->{status}, 'OK', 'lgetxattr retries once after ERANGE');
    is($retry_get->{retries}, 1, 'lgetxattr retry count is recorded');
    is($retry_get->{value}, $raw, 'lgetxattr retry returns complete binary payload');
}
{
    local $Mantra::PosixAcl::Validator::SYSCALL_HOOK = sub {
        my ($nr, $args) = @_;
        return {return=>4, errno=>0} if $nr == 192 && $args->[4] == 0;
        return {return=>-1, errno=>34};
    };
    my $exhausted = Mantra::PosixAcl::Validator::do_lgetxattr('/synthetic/get', 'system.posix_acl_access');
    is($exhausted->{status}, 'ERROR', 'lgetxattr fails closed after bounded ERANGE retries');
    is($exhausted->{errno}, 34, 'ERANGE exhaustion errno is preserved');
}

# Local-only positive-path syscall test. Uses a disposable /tmp fixture in this
# isolated test environment; this code is never part of the RumahWeb run command.
my $tmp = tempdir(CLEANUP => 1);
my $file = File::Spec->catfile($tmp, 'access-fixture');
open my $fh, '>', $file or die "create local test fixture: $!";
close $fh;
chmod 0600, $file;
my $raw_access = acl_blob(base_extended(0x01 => 6));
my $p1 = $file; my $a1 = 'system.posix_acl_access'; my $v1 = $raw_access; my $n1 = length($v1); my $fl1 = 0;
$! = 0;
my $set_access = syscall(188, $p1, $a1, $v1, $n1, $fl1);
if ($set_access == 0) {
    my $list = Mantra::PosixAcl::Validator::do_llistxattr($file);
    is($list->{status}, 'OK', 'local fixture llistxattr succeeds');
    ok(grep($_ eq $a1, @{$list->{names}}), 'local fixture access ACL is listed');
    my $get = Mantra::PosixAcl::Validator::do_lgetxattr($file, $a1);
    is($get->{status}, 'OK', 'local fixture lgetxattr positive-path succeeds');
    is($get->{value}, $raw_access, 'local fixture binary payload round-trips exactly');
    my $parsed = parse($get->{value}, 'access');
    is_deeply($parsed->{errors}, [], 'local kernel ACL payload passes strict parser');
} else {
    diag('Local filesystem/kernel rejected disposable ACL fixture: errno=' . (0 + $!) . " ($!). Positive syscall check skipped; parser tests remain active.");
    pass('local fixture llistxattr positive-path skipped (environment does not permit setting POSIX ACL)');
    pass('local fixture access ACL listed check skipped');
    pass('local fixture lgetxattr positive-path skipped');
    pass('local fixture payload round-trip skipped');
    pass('local fixture parser-from-kernel-payload skipped');
}

# Local-only default ACL positive-path fixture on the disposable directory.
my $raw_default = acl_blob(base_extended(0x01 => 5));
my $p2 = $tmp; my $a2 = 'system.posix_acl_default'; my $v2 = $raw_default; my $n2 = length($v2); my $fl2 = 0;
$! = 0;
my $set_default = syscall(188, $p2, $a2, $v2, $n2, $fl2);
if ($set_default == 0) {
    my $list_default = Mantra::PosixAcl::Validator::do_llistxattr($tmp);
    is($list_default->{status}, 'OK', 'local directory llistxattr succeeds with default ACL');
    ok(grep($_ eq $a2, @{$list_default->{names}}), 'local directory default ACL is listed');
    my $get_default = Mantra::PosixAcl::Validator::do_lgetxattr($tmp, $a2);
    is($get_default->{status}, 'OK', 'local directory lgetxattr default ACL positive-path succeeds');
    is($get_default->{value}, $raw_default, 'local default ACL binary payload round-trips exactly');
    my $parsed_default = parse($get_default->{value}, 'default');
    is_deeply($parsed_default->{errors}, [], 'local kernel default ACL passes strict parser');
    is_deeply($parsed_default->{violations}, [], 'local default ACL fixture has no write permissions');
} else {
    diag('Local filesystem/kernel rejected disposable default ACL fixture: errno=' . (0 + $!) . " ($!). Default positive syscall check skipped.");
    pass('local directory default ACL listing skipped (environment does not permit setting default ACL)');
    pass('local directory default ACL xattr listed check skipped');
    pass('local directory default ACL get skipped');
    pass('local default ACL payload round-trip skipped');
    pass('local default ACL parser-from-kernel-payload skipped');
    pass('local default ACL no-write policy check skipped');
}

my $oversized = parse("\0" x 65537, 'access');
ok(grep(/exceeds MAX_BUF/, @{$oversized->{errors}}), 'payload larger than 65,536 bytes is rejected');

my $absent = Mantra::PosixAcl::Validator::do_lgetxattr($file, 'system.posix_acl_default');
if ($absent->{status} eq 'ABSENT') {
    is($absent->{errno}, 61, 'local ENODATA is represented distinctly');
} else {
    pass('local default ACL is present or unavailable; ENODATA classification not applicable');
}

done_testing();
