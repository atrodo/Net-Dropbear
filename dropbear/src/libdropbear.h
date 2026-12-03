#ifndef _LIBDROPBEAR_H_
#define _LIBDROPBEAR_H_

#include "gensignkey.h"

#define LIBDROPBEAR_HOOK_COMPLETE 1 /* Hook completed, don't continue */
#define LIBDROPBEAR_HOOK_CONTINUE 0 /* Continue on as if the hook was NULL */
#define LIBDROPBEAR_HOOK_FAILURE -1 /* There was an error with the hook */

struct dropbear_chansess_accept {
  int channel_index;
  unsigned char * cmd;
  pid_t pid;

  int iscmd;
  int issubsys;

  int writefd;
  int readfd;
  int errfd;
};

struct dropbear_hooks {
  int _will_run_as_root;
  int (*on_log)(int priority, const char *message);
  int (*on_start)();
  int (*on_connect)();
  int (*on_username)(const char *username);
  int (*on_passwd_fill)(struct AuthState *auth, const char *username);
  int (*on_shadow_fill)(char **crypt_password, const char *pw_name);
  int (*on_crypt_passwd)(char **input_passwd, const char *salt, const char *pw_name);
  int (*on_check_pubkey)(char **authkeys, const char *pw_name);
  int (*on_new_channel)(const char *type);
  int (*on_chansess_command)(struct dropbear_chansess_accept *chansess);
  int (*on_close_channel)(struct dropbear_chansess_accept *chansess);
};

extern struct dropbear_hooks hooks; /* GLOBAL */

void dropbear_init();
void dropbear_init_argv(int argc, char ** argv);

void dropbear_add_svr_addr(char* spec);
void dropbear_add_svr_key(const char *keyfile);
void dropbear_gen_key(enum signkey_type keytype, int bits, const char* filename, int skip_exist);

void dropbear_run();

#define ENABLE_LIBDROPBEAR

#endif /* _LIBDROPBEAR_H_ */
