/***************************************************************************
 *  _____
 * |\    | >                   VESmail
 * | \   | >  ___       ___    Email Encryption made Convenient and Reliable
 * |  \  | > /   \     /   \                               https://vesmail.email
 * |  /  | > \__ /     \ __/
 * | /   | >    \\     //        - RFC5322 MIME Stream Encryption & Decryption
 * |/____| >     \\   //         - IMAP4rev1 Transparent Proxy Server
 *       ___      \\_//          - ESMTP Transparent Proxy Server
 *      /   \     /   \          - VES Encryption Key Exchange & Recovery
 *      \__ /     \ __/
 *         \\     //    _____                     ______________by______________
 *          \\   //  > |\    |
 *           \\_//   > | \   |                    VESvault
 *           /   \   > |  \  |                    Encrypt Everything
 *           \___/   > |  /  |                    without fear of losing the Key
 *                   > | /   |                              https://vesvault.com
 *                   > |/____|                                  https://ves.host
 *
 * (c) 2020-2026 VESvault Corp
 * Jim Zubov <jz@vesvault.com>
 *
 * Apache License, Version 2.0
 * You may use, copy, modify, merge, publish, distribute and/or sell copies
 * of the Software under the terms of the Apache License, Version 2.0, a copy
 * of which is provided in the COPYING file, or http://www.apache.org/licenses/LICENSE-2.0
 *
 * This software is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied.
 *
 ***************************************************************************/

struct VESmail_server;
struct VESmail_optns;
struct VESmail_conf_daemon;

typedef struct VESmail_daemon {
    const char *type;
    struct VESmail_conf *conf;
    struct VESmail_server *(* srvfn)(struct VESmail_optns *);
    struct VESmail_daemon_sock {
	struct VESmail_daemon *daemon;
	struct VESmail_daemon_sock *chain;
	void *thread;
	struct VESmail_proc *procs;
	struct addrinfo *ainfo;
	int sock;
    } *sock;
    struct {
	void *mutex;
	struct jTree *jtree;
    } sni;
    void *ref;
    short int flags;
    char debug;
    char tag;
} VESmail_daemon;


#define	VESMAIL_DMF_KEEPSOCK		0x01
#define	VESMAIL_DMF_RECONNECT		0x02
#define	VESMAIL_DMF_NB			0x04

#define	VESMAIL_DMSK_NONE		-1
#define	VESMAIL_DMSK_DOWN		-2


#ifndef VESMAIL_DAEMON_AF
#define	VESMAIL_DAEMON_AF	AF_UNSPEC
#endif


// SIGHUP: the daemon also sends it to its own threads to break a blocking
// call (VESmail_arch_thread_kill), so it never stops anything. It sets
// VESmail_daemon_HUP, which only the guard reads, as a reload.
#ifndef VESMAIL_DAEMON_SIG_BRK
#define VESMAIL_DAEMON_SIG_BRK		1
#endif

// SIGINT: graceful, the sessions finish
#ifndef VESMAIL_DAEMON_SIG_DOWN
#define VESMAIL_DAEMON_SIG_DOWN		2
#endif

// SIGTERM: forced, the sessions are killed
#ifndef VESMAIL_DAEMON_SIG_TERM
#define VESMAIL_DAEMON_SIG_TERM		15
#endif


#define VESMAIL_DAEMON_DEBUG(daemon, level, code)	if ((daemon)->debug >= (level)) { code; }

extern char VESmail_daemon_SIG;
extern volatile char VESmail_daemon_HUP;

struct VESmail_daemon *VESmail_daemon_new(struct VESmail_conf_daemon *cd);
int VESmail_daemon_listen(struct VESmail_daemon *daemon);
int VESmail_daemon_watch(struct VESmail_daemon *daemon, void (* watchfn)(struct VESmail_proc *proc, void *arg), void *arg);
int VESmail_daemon_shutdown(struct VESmail_daemon *daemon);

struct VESmail_daemon **VESmail_daemon_execute(struct VESmail_conf_daemon *cds);
int VESmail_daemon_prepall(struct VESmail_daemon **daemons, int **pfd);
int VESmail_daemon_pollall(struct VESmail_daemon **daemons);
int VESmail_daemon_launchall(struct VESmail_daemon **daemons);
int VESmail_daemon_watchall(struct VESmail_daemon **daemons, void (* watchfn)(struct VESmail_proc *proc, void *arg), void *arg);
void VESmail_daemon_killall(struct VESmail_daemon **daemons);
void VESmail_daemon_freeall(struct VESmail_daemon **daemons);
#define	VESmail_daemon_cleanup()	VESmail_proc_cleanup()
