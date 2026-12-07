use strict;
use Test::More;
use File::Temp ();

use Net::Dropbear::SSHd;
use Net::Dropbear::XS;
use IPC::Open3;
use IO::Pty;
use Try::Tiny;

use FindBin;
require "$FindBin::Bin/Helper.pm";

our $port;
our $key_fh;
our $key_filename;
our $sshd;
our $planned;

my $start_str      = "ON_START";
my $ok_str         = "IN on_crypt_passwd";
my $passwd         = 'asdf';
my $crypted_pass   = crypt( $passwd, 'aa' );

my $on_shadow_fill_fn = sub
{
  $_[0] = $crypted_pass;
  return 1;
};

$sshd = Net::Dropbear::SSHd->new(
  addrs          => $port,
  allowblankpass => 1,
  noauthpass     => 0,
  keys           => $key_filename,
  hooks          => {
    on_log => sub
    {
      shift;
      $sshd->comm->printflush( shift . "\n" );
      return 1;
    },
    on_start => sub
    {
      $sshd->comm->printflush("$start_str\n");
      return 1;
    },
    on_passwd_fill => sub
    {
      my $auth_state = shift;
      $auth_state->pw_passwd( $crypted_pass );
      return 1;
    },
    on_shadow_fill => sub
    {
      goto &$on_shadow_fill_fn;
    },
    on_crypt_passwd => sub
    {
      $sshd->comm->printflush("$ok_str\n");
      $_[0] = crypt( $_[0], $_[1] );
      return 1;
    },
  },
);

$sshd->run;

needed_output(
  undef, {
    $start_str => 'Dropbear started',
  }
);

{
  my %ssh = ssh(password => $passwd);
  my $pty = $ssh{pty};

  needed_output(
    undef, {
      $ok_str         => 'Got into the crypt passwd hook',
      "Password auth succeeded for '$port' from" =>
          'Can login with password auth',
    }
  );

  kill($ssh{pid});
}

{
  my %ssh = ssh(password => 'invalid' . $passwd);
  my $pty = $ssh{pty};

  needed_output(
    undef, {
      $ok_str         => 'Got into the crypt passwd hook',
      "Bad password attempt for '$port' from" =>
          'Bad passwords still do not work',
    }
  );

  kill($ssh{pid});
}

$sshd->stop;
$sshd->wait;

# Check various results of on_passwd_fill hooks

# test that leaves what was populated in on_passwd_fill
{
  $on_shadow_fill_fn = sub
  {
    return 0;
  };

  $sshd->run;

  my %ssh = ssh();
  needed_output(
    undef,
    {
      "/(user '$port', 0 fails)"                        => 'Untouched crypt_password: no login without a password',
      "!Auth succeeded with blank password for '$port'" => 'Untouched crypt_password is not blanked',
    }
  );

  kill( $ssh{pid} );

  my %ssh = ssh( password => $passwd );

  needed_output(
    undef,
    {
      $ok_str                                    => 'Got into the crypt passwd hook',
      "Password auth succeeded for '$port' from" => 'Untouched crypt_password: on_passwd_fill password works',
    }
  );

  kill( $ssh{pid} );
  $sshd->stop;
  $sshd->wait;
}

# Setting crypt_password to "" from on_shadow_fill uses the blank password
{
  $on_shadow_fill_fn = sub
  {
    $_[0] = '';
    return 1;
  };

  $sshd->run;

  my %ssh = ssh();
  needed_output(
    undef,
    {
      "Auth succeeded with blank password for '$port'" => 'Blank crypt_password is honored',
    }
  );

  kill( $ssh{pid} );
  $sshd->stop;
  $sshd->wait;
}

# setting crypt_password to undef from on_shadow_fill closes the connection
{
  $on_shadow_fill_fn = sub
  {
    $_[0] = undef;
    return 1;
  };

  $sshd->run;

  my %ssh = ssh( password => $passwd );
  needed_output(
    undef,
    {
      '/invalid data'                                   => 'undef crypt_password makes dropbear exit',
      "!Auth succeeded with blank password for '$port'" => 'undef crypt_password is not treated as blank',
    }
  );

  kill( $ssh{pid} );
  $sshd->stop;
  $sshd->wait;
}

# die'ing in on_shadow_fill ignores what crypt_password was set to (as though the hook was not called)
{
  $on_shadow_fill_fn = sub
  {
    $_[0] = crypt( 'invalid' . $passwd, 'aa' );
    die "on_shadow_fill died\n";
  };

  $sshd->run;

  my %ssh = ssh( password => $passwd );
  needed_output(
    undef,
    {
      'Error calling on_shadow_fill'                    => 'die in on_shadow_fill is reported',
      "Password auth succeeded for '$port' from"        => 'die in on_shadow_fill leaves crypt_password unchanged',
      "!Auth succeeded with blank password for '$port'" => 'die in on_shadow_fill does not blank crypt_password',
    }
  );

  kill( $ssh{pid} );
  $sshd->stop;
  $sshd->wait;
}

# returning HOOK_FAILURE means whatever is in crypt_password is ignored
{
  $on_shadow_fill_fn = sub
  {
    $_[0] = crypt( 'invalid' . $passwd, 'aa' );
    return -1;
  };

  $sshd->run;

  my %ssh = ssh( password => $passwd );
  needed_output(
    undef,
    {
      "Password auth succeeded for '$port' from"        => 'HOOK_FAILURE leaves crypt_password unchanged',
      "!Auth succeeded with blank password for '$port'" => 'HOOK_FAILURE does not blank crypt_password',
    }
  );

  kill( $ssh{pid} );
  $sshd->stop;
  $sshd->wait;
}

done_testing($planned);
