#!/usr/bin/env perl
use strict;
use warnings;
use POSIX ();

package Mantra::PosixAcl::Validator;
use strict;
use warnings;

use constant SYS_LGETXATTR    => 192;
use constant SYS_LLISTXATTR   => 195;
use constant ENODATA          => 61;
use constant ERANGE           => 34;
use constant MAX_BUF          => 65536;
use constant MAX_RETRY        => 5;
use constant ACL_VERSION      => 2;
use constant ACL_UNDEFINED_ID => 0xFFFFFFFF;

our $SYSCALL_HOOK; # Test seam; unset in production execution.

sub _invoke_syscall {
    if (ref($SYSCALL_HOOK) eq 'CODE') {
        my $response = $SYSCALL_HOOK->($_[0], \@_);
        $! = $response->{errno} // 0;
        if (exists $response->{buffer}) {
            my $number = $_[0];
            $_[$number == SYS_LLISTXATTR ? 2 : 3] = $response->{buffer};
        }
        return $response->{return};
    }
    return $_[0] == SYS_LLISTXATTR
        ? syscall($_[0], $_[1], $_[2], $_[3])
        : syscall($_[0], $_[1], $_[2], $_[3], $_[4]);
}

my %TAG_NAME  = (0x01=>'USER_OBJ', 0x02=>'USER', 0x04=>'GROUP_OBJ', 0x08=>'GROUP', 0x10=>'MASK', 0x20=>'OTHER');
my %TAG_ORDER = (0x01=>1, 0x02=>2, 0x04=>3, 0x08=>4, 0x10=>5, 0x20=>6);

sub perm_str {
    my ($p) = @_;
    return (($p & 4) ? 'r' : '-') . (($p & 2) ? 'w' : '-') . (($p & 1) ? 'x' : '-');
}

sub _syscall_error {
    my ($operation, $errno, $errstr, $path, $attr) = @_;
    return {
        status => 'ERROR', operation => $operation, errno => $errno,
        errstr => $errstr, path => $path, (defined $attr ? (attr => $attr) : ()),
    };
}

# Return {status=>'OK', names=>[], size=>N, retries=>N} or {status=>'ERROR', ...}.
sub do_llistxattr {
    my ($path) = @_;
    return {status=>'ERROR', operation=>'llistxattr', message=>'NUL in path'} if !defined($path) || index($path, "\0") >= 0;

    for my $try (1 .. MAX_RETRY) {
        my $probe = '';
        $! = 0;
        my $need = _invoke_syscall(SYS_LLISTXATTR, $path, $probe, 0);
        my ($errno, $errstr) = (0 + $!, "$!");
        return _syscall_error('llistxattr(size)', $errno, $errstr, $path) if $need == -1;
        return {status=>'ERROR', operation=>'llistxattr(size)', message=>"invalid negative size $need", path=>$path} if $need < 0;
        return {status=>'OK', names=>[], size=>0, retries=>$try-1} if $need == 0;
        return {status=>'ERROR', operation=>'llistxattr(size)', message=>"buffer exceeds MAX_BUF ($need)", path=>$path} if $need > MAX_BUF;

        my $buf = "\0" x $need;
        $! = 0;
        my $got = _invoke_syscall(SYS_LLISTXATTR, $path, $buf, $need);
        ($errno, $errstr) = (0 + $!, "$!");
        next if $got == -1 && $errno == ERANGE;
        return _syscall_error('llistxattr(read)', $errno, $errstr, $path) if $got == -1;
        return {status=>'ERROR', operation=>'llistxattr(read)', message=>"invalid returned length $got for buffer $need", path=>$path} if $got < 0 || $got > $need;
        # The kernel's returned byte count is authoritative. It may be smaller
        # than the size probe (e.g. concurrent removal or a filesystem reporting
        # an upper bound); the allocated buffer is still large enough.

        my $raw = substr($buf, 0, $got);
        return {status=>'ERROR', operation=>'llistxattr(parse)', message=>'xattr name list is not NUL-terminated', path=>$path} if length($raw) && substr($raw, -1, 1) ne "\0";
        my @names = length($raw) ? split(/\0/, $raw, -1) : ();
        pop @names if @names && $names[-1] eq '';
        return {status=>'ERROR', operation=>'llistxattr(parse)', message=>'empty xattr name in list', path=>$path} if grep { $_ eq '' } @names;
        my %seen;
        return {status=>'ERROR', operation=>'llistxattr(parse)', message=>'duplicate xattr name in list', path=>$path} if grep { $seen{$_}++ } @names;
        return {status=>'OK', names=>\@names, size=>$got, retries=>$try-1};
    }
    return {status=>'ERROR', operation=>'llistxattr', errno=>ERANGE, errstr=>'ERANGE retry exhausted', path=>$path};
}

# Return {status=>'OK', value=>binary, size=>N, retries=>N},
# {status=>'ABSENT', errno=>ENODATA}, or {status=>'ERROR', ...}.
sub do_lgetxattr {
    my ($path, $attr) = @_;
    return {status=>'ERROR', operation=>'lgetxattr', message=>'NUL in path or attribute'}
        if !defined($path) || !defined($attr) || index($path, "\0") >= 0 || index($attr, "\0") >= 0;

    for my $try (1 .. MAX_RETRY) {
        my $probe = '';
        $! = 0;
        my $need = _invoke_syscall(SYS_LGETXATTR, $path, $attr, $probe, 0);
        my ($errno, $errstr) = (0 + $!, "$!");
        if ($need == -1) {
            return {status=>'ABSENT', errno=>$errno, errstr=>$errstr, path=>$path, attr=>$attr} if $errno == ENODATA;
            return _syscall_error('lgetxattr(size)', $errno, $errstr, $path, $attr);
        }
        return {status=>'ERROR', operation=>'lgetxattr(size)', message=>"invalid negative size $need", path=>$path, attr=>$attr} if $need < 0;
        return {status=>'ERROR', operation=>'lgetxattr(size)', message=>'buffer exceeds MAX_BUF (0 bytes is not a valid ACL payload)', path=>$path, attr=>$attr} if $need > MAX_BUF;

        my $buf = "\0" x ($need || 1);
        $! = 0;
        my $got = _invoke_syscall(SYS_LGETXATTR, $path, $attr, $buf, $need);
        ($errno, $errstr) = (0 + $!, "$!");
        next if $got == -1 && $errno == ERANGE;
        if ($got == -1) {
            return {status=>'ABSENT', errno=>$errno, errstr=>$errstr, path=>$path, attr=>$attr} if $errno == ENODATA;
            return _syscall_error('lgetxattr(read)', $errno, $errstr, $path, $attr);
        }
        return {status=>'ERROR', operation=>'lgetxattr(read)', message=>"invalid returned length $got for buffer $need", path=>$path, attr=>$attr} if $got < 0 || $got > $need;
        # Accept a shorter actual value: the second syscall reports the exact
        # byte count and the buffer had capacity for the size observed above.
        return {status=>'OK', value=>substr($buf, 0, $got), size=>$got, retries=>$try-1};
    }
    return {status=>'ERROR', operation=>'lgetxattr', errno=>ERANGE, errstr=>'ERANGE retry exhausted', path=>$path, attr=>$attr};
}

# Strictly validates Linux POSIX ACL xattr binary structure. Does not perform syscalls.
sub parse_and_validate_acl {
    my ($raw, $kind) = @_;
    my (@errors, @violations, @entries);
    return {errors=>['ACL kind must be access or default'], violations=>[], entries=>[]} if !defined($kind) || ($kind ne 'access' && $kind ne 'default');
    return {errors=>['ACL payload is undefined'], violations=>[], entries=>[]} if !defined $raw;

    my $len = length($raw);
    return {errors=>["Payload exceeds MAX_BUF: $len"], violations=>[], entries=>[]} if $len > MAX_BUF;
    return {errors=>["Payload shorter than 4-byte header: $len"], violations=>[], entries=>[]} if $len < 4;

    my $payload_len = $len - 4;
    return {errors=>["Entries payload ($payload_len) is not a multiple of 8"], violations=>[], entries=>[]} if $payload_len % 8;
    my $version = unpack('V', substr($raw, 0, 4));
    return {errors=>["Invalid ACL version: $version (expected 2)"], violations=>[], entries=>[]} if $version != ACL_VERSION;

    my $count = $payload_len / 8;
    return {errors=>["$kind ACL has $count entries; at least 3 base entries are required"], violations=>[], entries=>[]} if $count < 3;

    my %tc = map { $_ => 0 } keys %TAG_NAME;
    my ($last_ord, $last_uid, $last_gid) = (0, -1, -1);

    for my $i (0 .. $count - 1) {
        my ($tag, $perm, $id) = unpack('v v V', substr($raw, 4 + ($i * 8), 8));
        if (!exists $TAG_NAME{$tag}) {
            push @errors, sprintf('Entry %d: unknown tag 0x%04X', $i, $tag);
            next;
        }
        push @errors, sprintf('Entry %d (%s): invalid permission bits 0x%04X', $i, $TAG_NAME{$tag}, $perm) if ($perm & ~0x07) != 0;
        push @errors, sprintf('Entry %d (%s): non-canonical tag order', $i, $TAG_NAME{$tag}) if $TAG_ORDER{$tag} < $last_ord;
        $last_ord = $TAG_ORDER{$tag} if $TAG_ORDER{$tag} > $last_ord;
        $tc{$tag}++;

        if ($tag == 0x01 || $tag == 0x04 || $tag == 0x10 || $tag == 0x20) {
            push @errors, sprintf('Entry %d (%s): expected ID 0xFFFFFFFF, got 0x%08X', $i, $TAG_NAME{$tag}, $id) if $id != ACL_UNDEFINED_ID;
        } elsif ($tag == 0x02) {
            if ($id == ACL_UNDEFINED_ID || $id <= $last_uid) {
                push @errors, "Entry $i (USER): UID is undefined, duplicate, or not strictly increasing ($id)";
            } else { $last_uid = $id; }
        } elsif ($tag == 0x08) {
            if ($id == ACL_UNDEFINED_ID || $id <= $last_gid) {
                push @errors, "Entry $i (GROUP): GID is undefined, duplicate, or not strictly increasing ($id)";
            } else { $last_gid = $id; }
        }

        my $id_disp = ($id == ACL_UNDEFINED_ID) ? '0xFFFFFFFF' : "$id";
        push @entries, {tag=>$TAG_NAME{$tag}, tag_hex=>sprintf('0x%02X', $tag), perm=>$perm, perm_str=>perm_str($perm), id=>$id_disp};

        if ($kind eq 'access' && ($tag == 0x02 || $tag == 0x04 || $tag == 0x08 || $tag == 0x10 || $tag == 0x20) && ($perm & 0x02)) {
            push @violations, sprintf('ACCESS_ACL_WRITE_VIOLATION: %s(id=%s) perm=%s', $TAG_NAME{$tag}, $id_disp, perm_str($perm));
        }
        if ($kind eq 'default' && ($perm & 0x02)) {
            push @violations, sprintf('DEFAULT_ACL_WRITE_VIOLATION: %s(id=%s) perm=%s', $TAG_NAME{$tag}, $id_disp, perm_str($perm));
        }
    }

    for my $required (0x01, 0x04, 0x20) {
        push @errors, sprintf('%s count=%d (expected exactly 1)', $TAG_NAME{$required}, $tc{$required}) if $tc{$required} != 1;
    }
    my $has_named = ($tc{0x02} > 0 || $tc{0x08} > 0);
    push @errors, sprintf('MASK count=%d (expected exactly 1 with named entries)', $tc{0x10}) if $has_named && $tc{0x10} != 1;
    push @errors, sprintf('MASK count=%d (expected at most 1)', $tc{0x10}) if !$has_named && $tc{0x10} > 1;

    return {errors=>\@errors, violations=>\@violations, entries=>\@entries, count=>$count, version=>$version};
}

package main;
use strict;
use warnings;
use POSIX ();

sub stop_report {
    my ($status, $reason, $exit_code, $path) = @_;
    print "PATH_STATUS : $status\n" if defined $path;
    print "STOP_STATUS : $status\nSTOP_REASON : $reason\nOVERALL_STATUS : $status\n";
    return $exit_code;
}

sub main {
    my $user = getpwuid($>) // '';
    my ($sysname, $nodename, $release, $version, $machine) = POSIX::uname();
    print "VALIDATOR_VERSION : 2\n";
    print "EXEC_TIME_UTC : ", scalar(gmtime()), " UTC\n";
    print "ACCOUNT       : effective=$user (euid=$>, ruid=$<)\n";
    print "HOST          : $nodename\n";
    print "OS_KERNEL_ARCH: $sysname | $release | $machine\n";
    printf "PERL_VERSION  : %s (%vd)\n", $], $^V;
    printf "SYSCALLS      : lgetxattr=%d, llistxattr=%d\n", Mantra::PosixAcl::Validator::SYS_LGETXATTR(), Mantra::PosixAcl::Validator::SYS_LLISTXATTR();

    return stop_report('BLOCKED', 'identity/OS/architecture mismatch', 20)
        if $user ne 'mant1150' || $sysname ne 'Linux' || $machine ne 'x86_64' || $> != $<;

    my @targets = (
        {path=>'/home', optional=>0},
        {path=>'/home/mant1150', optional=>0},
        {path=>'/home/mant1150/public_html', optional=>0},
        {path=>'/home/mant1150/public_html/library.man3tangerang.sch.id', optional=>0},
        {path=>'/home/mant1150/backups', optional=>1},
    );

    for my $t (@targets) {
        my $path = $t->{path};
        print "\n------------------------------------------------------------\nPATH: $path\n";
        my @st = lstat($path);
        if (!@st) {
            my ($errno, $errstr) = (0 + $!, "$!");
            if ($t->{optional} && $errno == 2) {
                print "EXISTS      : NO (optional absent; ENOENT=2; NOT created)\nPATH_STATUS : NOT VERIFIED (OPTIONAL_ABSENT)\n";
                next;
            }
            return stop_report('BLOCKED', "lstat failed for $path: errno=$errno ($errstr)", 21, $path);
        }

        my ($mode, $uid, $gid) = @st[2, 4, 5];
        my $type = $mode & 0170000;
        my $is_dir = $type == 0040000;
        my $is_link = $type == 0120000;
        printf "EXISTS      : YES | is_dir=%s | is_symlink=%s\n", ($is_dir ? 'YES' : 'NO'), ($is_link ? 'YES' : 'NO');
        printf "OWNER       : %s(%d):%s(%d) | mode=%04o\n", (getpwuid($uid)//$uid), $uid, (getgrgid($gid)//$gid), $gid, ($mode & 07777);
        return stop_report('BLOCKED', "target is not a real directory (symlink or non-directory): $path", 22, $path) if !$is_dir || $is_link;

        my $list = Mantra::PosixAcl::Validator::do_llistxattr($path);
        return stop_report('BLOCKED', "llistxattr failed for $path: " . ($list->{message} // "$list->{operation} errno=$list->{errno} ($list->{errstr})"), 23, $path)
            if $list->{status} ne 'OK';
        my %listed = map { $_ => 1 } @{$list->{names}};
        print "LLISTXATTR  : ret=$list->{size} errno=0 retries=$list->{retries}\n";
        print "XATTR_LIST  : ", (@{$list->{names}} ? join(', ', @{$list->{names}}) : '(empty)'), "\n";

        for my $spec (['system.posix_acl_access', 'access'], ['system.posix_acl_default', 'default']) {
            my ($attr, $kind) = @$spec;
            my $in_list = $listed{$attr} ? 1 : 0;
            my $get = Mantra::PosixAcl::Validator::do_lgetxattr($path, $attr);
            my $gr = $get->{status} eq 'OK' ? $get->{size} : -1;
            my $ge = $get->{status} eq 'OK' ? 0 : ($get->{errno} // -1);
            printf "  [%s] listed=%s | lgetxattr ret=%d errno=%d%s\n", $attr, ($in_list ? 'YES' : 'NO'), $gr, $ge,
                ($ge ? ' (' . ($get->{errstr} // $get->{message} // 'error') . ')' : '');

            if ($get->{status} eq 'ERROR') {
                return stop_report('BLOCKED', "lgetxattr error for $path $attr: " . ($get->{message} // "errno=$get->{errno} ($get->{errstr})"), 24, $path);
            }
            if ($get->{status} eq 'ABSENT') {
                return stop_report('BLOCKED', "xattr list/get inconsistency: $attr listed but lgetxattr returned ENODATA", 25, $path) if $in_list;
                if ($kind eq 'access') {
                    my ($u, $g, $o) = (($mode >> 6) & 7, ($mode >> 3) & 7, $mode & 7);
                    printf "    LSTAT_MODE_RECONSTRUCTION (NOT_EXTENDED_ACL): USER_OBJ=%s GROUP_OBJ=%s OTHER=%s\n",
                        Mantra::PosixAcl::Validator::perm_str($u), Mantra::PosixAcl::Validator::perm_str($g), Mantra::PosixAcl::Validator::perm_str($o);
                    return stop_report('FAIL', "mode-derived group/other write bit on $path", 26, $path) if (($g & 2) || ($o & 2));
                }
                print "    ACL_STATUS : ABSENT (ENODATA=61)\n";
                next;
            }
            return stop_report('BLOCKED', "xattr list/get inconsistency: $attr absent from llistxattr but lgetxattr succeeded", 27, $path) if !$in_list;

            my $parsed = Mantra::PosixAcl::Validator::parse_and_validate_acl($get->{value}, $kind);
            printf "    BINARY_LEN=%d | ENTRIES=%d | RETRIES=%d\n", $get->{size}, scalar(@{$parsed->{entries}}), $get->{retries};
            for my $entry (@{$parsed->{entries}}) {
                printf "      ENTRY: %s(%s) %s id=%s\n", $entry->{tag}, $entry->{tag_hex}, $entry->{perm_str}, $entry->{id};
            }
            return stop_report('FAIL', join('; ', @{$parsed->{errors}}), 28, $path) if @{$parsed->{errors}};
            if (@{$parsed->{violations}}) {
                print "    ", $_, "\n" for @{$parsed->{violations}};
                return stop_report('FAIL', 'write permission violation in ' . $kind . ' ACL on ' . $path, 29, $path);
            }
            print "    ACL_STATUS : VALID\n";
        }
        print "PATH_STATUS : PASS\n";
    }
    print "\nOVERALL_STATUS : PASS (all present required paths passed; optional backups may be absent)\n";
    return 0;
}

exit(main()) unless caller;

1;
