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

struct jVar;
struct VESmail_optns;
struct VESmail_tls_server;
struct VESmail_tls_client;
struct VESmail_server;

typedef struct VESmail_conf {
    struct VESmail_optns *optns;
    struct VESmail_tls_server *tls;
    const char *hostname;
    const char *progpath;
    const char *progname;
    const char **banner;
    char **bannerPath;
    char *manifest;
    struct jVar *app;
    void *mutex;
    struct {
	char *prefix;
	char *suffix;
	int require;
    } sni;
    struct {
	char *filename;
	void *fh;
	void (* wakefn)(struct VESmail_conf *);
    } log;
    struct {
	char *manifest;
	char **headers;
	void *reqStack;
	void *postStack;
	int (* feedbackFn)(const char *fbk);
	struct jVar *websock;
	long long int maxSize;
	unsigned char deny;
    } now;
    struct VESmail_now_oauth *oauth;
#ifdef VESMAIL_SMTP_SPOOL
    struct jVar *spoolRcpt;
    struct jVar *spoolStrip;
#endif
    int abuseSense;
    int dumpfd;
    char overrides;
    char guard;
    char allocd;
} VESmail_conf;

/* now.deny: requests the Now server refuses, "now": {"put": false, ...} */
#define	VESMAIL_NOW_DENY_PUT		0x01
#define	VESMAIL_NOW_DENY_DECRYPT	0x02
#define	VESMAIL_NOW_DENY_PROBE		0x04

struct VESmail_conf_daemon {
    const char *type;
    char *host;
    char *port;
    struct VESmail_conf *conf;
    char debug;
    char tag;
};

struct jVar *VESmail_conf_read(const char *path, void (* errfn)(const char *, ...));
char *VESmail_conf_get_content(const char *path);
void VESmail_conf_apply(struct VESmail_conf *conf, struct jVar *jconf);
void VESmail_conf_applyroot(struct VESmail_conf *conf, struct jVar *jconf, int (* snifn)(struct VESmail_server *, const char *));
struct jVar *VESmail_conf_sni_read(struct VESmail_conf *conf, const char *sni, void (* errfn)(const char *, ...), unsigned long *mtime);
void VESmail_conf_setstr(char **val, struct jVar *conf);
struct VESmail_conf *VESmail_conf_clone(struct VESmail_conf *conf);
#ifdef va_arg
void VESmail_conf_vlog(struct VESmail_conf *conf, const char *fmt, va_list va);
#endif
void VESmail_conf_log(struct VESmail_conf *conf, const char *fmt, ...);
void VESmail_conf_closelog(struct VESmail_conf *conf);
void VESmail_conf_free(struct VESmail_conf *conf);

void VESmail_conf_setstr(char **val, struct jVar *conf);
int VESmail_conf_setpstr(char ***d, struct jVar *b, int f);

struct VESmail_conf_daemon *VESmail_conf_daemon_build(struct VESmail_conf *conf, struct jVar *jconf);
void VESmail_conf_daemon_free(struct VESmail_conf_daemon *cfd);

void VESmail_conf_addwebsock(struct VESmail_conf *conf, struct VESmail_conf_daemon *cd);
