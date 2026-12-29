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

# AuthState and SessionAccept wrap pointers to structs on dropbear's stack.
# Once their hook returns, any copy Perl kept must refuse to be used instead
# of reading or writing whatever memory is now there.

my $start_str = "ON_START";
my $passwd    = 'asdf';
my $stale_err = 'object used after its hook returned';

my $saved_auth;
my $saved_csa;

$sshd = Net::Dropbear::SSHd->new(
  addrs      => $port,
  noauthpass => 0,
  keys       => $key_filename,
  hooks      => {
    on_log => sub
    {
      shift;
      $sshd->comm->printflush( shift . "\n" );

      # The first log line after on_chansess_command is the first chance
      # to touch the SessionAccept after its hook has returned
      if ( defined $saved_csa )
      {
        my $csa = $saved_csa;
        undef $saved_csa;

        my $pid = eval { $csa->pid };
        diag($@)
          if $@;
        if ( defined $pid )
        {
          $sshd->comm->printflush("STALE_CSA pid=$pid\n");
        }
        else
        {
          chomp( my $err = $@ );
          $sshd->comm->printflush("STALE_CSA: $err\n");
        }
      }

      return 1;
    },
    on_start => sub
    {
      $sshd->comm->printflush("$start_str\n");
      return 1;
    },
    on_passwd_fill => sub
    {
      $saved_auth = $_[0];
      $sshd->comm->printflush( "LIVE_AUTH name=" . $saved_auth->pw_name . "\n" );
      return 1;
    },
    on_shadow_fill => sub
    {
      $_[0] = crypt( $passwd, 'aa' );
      return 1;
    },
    on_new_channel => sub
    {
      my $uid = eval { $saved_auth->pw_uid };
      diag($@)
        if $@;

      if ( defined $uid )
      {
        $sshd->comm->printflush("STALE_AUTH uid=$uid\n");
      }
      else
      {
        chomp( my $err = $@ );
        $sshd->comm->printflush("STALE_AUTH: $err\n");
      }

      my $saved_uid = eval { $saved_auth->pw_uid(12345); 1 };
      diag($@)
        if $@;

      if ( $saved_uid )
      {
        $sshd->comm->printflush("STALE_AUTH write succeeded\n");
      }

      return 1;
    },
    on_chansess_command => sub
    {
      $saved_csa = $_[0];
      $sshd->comm->printflush( "LIVE_CSA cmd=" . $saved_csa->cmd . "\n" );

      # Refuse the command so the rest of the session doesn't depend on
      # how HOOK_CONTINUE/HOOK_COMPLETE are handled
      return -1;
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
  my %ssh = ssh( password => $passwd, cmd => 'true' );
  my $pty = $ssh{pty};

  needed_output(
    undef, {
      "LIVE_AUTH name=$port" => 'AuthState works inside its hook',
      "STALE_AUTH: Net::Dropbear::XS::AuthState $stale_err" =>
          'Saved AuthState croaks after its hook returned',
      '!STALE_AUTH uid=' => 'Saved AuthState cannot be read after its hook',
      '!STALE_AUTH write succeeded' =>
          'Saved AuthState cannot be written after its hook',
      'LIVE_CSA cmd=true' => 'SessionAccept works inside its hook',
      "STALE_CSA: Net::Dropbear::XS::SessionAccept $stale_err" =>
          'Saved SessionAccept croaks after its hook returned',
      '!STALE_CSA pid=' =>
          'Saved SessionAccept cannot be read after its hook',
    }
  );

  kill( $ssh{pid} );
}

$sshd->stop;
$sshd->wait;

done_testing($planned);
