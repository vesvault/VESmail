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

struct VESmail_imap_token;
struct VESmail_imap_xform;
struct VESmail_server;
struct VESmail_optns;

#ifndef VESMAIL_ENUM
#define	VESMAIL_ENUM(_type)	unsigned char
#endif

enum VESmail_imap_state {
    VESMAIL_IMAP_S_HELLO,
    VESMAIL_IMAP_S_START,
    VESMAIL_IMAP_S_CONN,
    VESMAIL_IMAP_S_LOGIN,
    VESMAIL_IMAP_S_PROXY,
    VESMAIL_IMAP_S_FAIL
};

typedef struct VESmail_imap {
    VESMAIL_ENUM(VESmail_imap_state) state;
    short int flags;
    struct jVar *uconf;
    struct VESmail_imap_track *track;
    struct VESmail_imap_track *reqq;
    struct VESmail_imap_token *cont;
    int (* untaggedfn)(int, struct VESmail_imap_token *, struct VESmail_server *);
    struct {
	union VESmail_imap_msg_page {
	    union VESmail_imap_msg_page *page;
	    struct VESmail_imap_msg *msg;
	    void *ptr;
	} page;
	unsigned short int depth;
	unsigned short int pagesize;
    } msgs;
    struct {
	struct VESmail_imap_result *queue;
	struct VESmail_imap_result **tail;
	struct VESmail_imap_result *curr;
	struct VESmail_imap_track *track;
	struct VESmail_imap_fetch *filter;
	struct VESmail_imap_msg *pass;
	struct VESmail_imap_token *query;
    } results;
    int ctBad;
    int ctOOR;
    unsigned long int maxBufd;
    long long int maxQueue;
} VESmail_imap;

#define VESMAIL_IMAP(server)	((VESmail_imap *) &server->ctl)

#define	VESMAIL_IMAP_F_BYE	0x0001
#define	VESMAIL_IMAP_F_CDATA	0x0002
#define	VESMAIL_IMAP_F_RSP	0x0004
#define	VESMAIL_IMAP_F_DETACHD	0x0008

#define	VESMAIL_IMAP_F_MIMEBUG	0x0010
#define	VESMAIL_IMAP_F_MIMEOK	0x0020

#define VESMAIL_IMAP_F_CALC	0x0100
#define VESMAIL_IMAP_F_ORDER	0x0200

#define	VESMAIL_IMAP_F_INIT	0

#define	VESMAIL_IMAP_OOR_SENSE		16
#define	VESMAIL_IMAP_OOR_MAXBYTES	65536

struct VESmail_parse;

#define VESMAIL_IMAP_VERBS() \
VESMAIL_VERB(OK) \
VESMAIL_VERB(NO) \
VESMAIL_VERB(BAD) \
VESMAIL_VERB(NOOP) \
VESMAIL_VERB(CAPABILITY) \
VESMAIL_VERB(ID) \
VESMAIL_VERB(STARTTLS) \
VESMAIL_VERB(LOGIN) \
VESMAIL_VERB(AUTHENTICATE) \
VESMAIL_VERB(UID) \
VESMAIL_VERB(FLAGS) \
VESMAIL_VERB(FETCH) \
VESMAIL_VERB(APPEND) \
VESMAIL_VERB(EXPUNGE) \
VESMAIL_VERB(LOGOUT) \
VESMAIL_VERB(PREAUTH) \
VESMAIL_VERB(BYE) \
VESMAIL_VERB(COMPRESS) \
VESMAIL_VERB(XVES)

#define VESMAIL_VERB(verb)	VESMAIL_IMAP_V_ ## verb,
enum VESmail_imap_verb { VESMAIL_IMAP_VERBS() VESMAIL_IMAP_V__END };
#undef VESMAIL_VERB

extern const char *VESmail_imap_verbs[];

struct VESmail_server *VESmail_server_new_imap(struct VESmail_optns *optns);
int VESmail_imap_get_verb_arg(struct VESmail_imap_token *token, const char **verbs, int *aoffs);
#define VESmail_imap_get_verb(token, verbs)	VESmail_imap_get_verb_arg(token, verbs, NULL)
struct VESmail_imap_token *VESmail_imap_cp_tag(struct VESmail_imap_token *cmd);
int VESmail_imap_rsp_send(struct VESmail_server *srv, struct VESmail_imap_token *rsp);
int VESmail_imap_rsp_sync(struct VESmail_server *srv, struct VESmail_imap_token *rsp);
int VESmail_imap_req_fwd(struct VESmail_server *srv, struct VESmail_imap_token *req, int flags);
int VESmail_imap_req_abort(struct VESmail_server *srv);
#define VESmail_imap_req_ready(srv)	(!VESMAIL_IMAP(srv)->cont)
int VESmail_imap_rsp_send_bad(struct VESmail_server *srv, struct VESmail_imap_token *tag, const char *msg);
int VESmail_imap_rsp_send_error(struct VESmail_server *srv, struct VESmail_imap_token *tag, int err);
struct VESmail_imap_token *VESmail_imap_req_detach(struct VESmail_server *srv, struct VESmail_imap_token *token);
struct VESmail_imap_token *VESmail_imap_rsp_detach(struct VESmail_server *srv, struct VESmail_imap_token *token);
void VESmail_imap_debug_token(struct VESmail_server *srv, int lvl, const char *label, struct VESmail_imap_token *token);
int VESmail_imap_cont(struct VESmail_server *srv, const char *msg);

struct VESmail_imap_token *VESmail_imap_req_new(struct VESmail_imap_token *tag, const char *verb);
struct VESmail_imap_token *VESmail_imap_rsp_new(struct VESmail_imap_token *tag, const char *verb);

struct VESmail_imap_token *VESmail_imap_caps(struct VESmail_server *srv, struct VESmail_imap_token *token, int start);

/* token->list[idx] must be present and pass VESmail_imap_token_is<type>().
 * A pending literal as the last argument is continued, and the request is
 * processed again when it is complete. */
#define VESmail_imap_ARG_CHK(err, srv, token, idx, type)	if (err >= 0) {\
    if (token->len > idx) {\
	if (!VESmail_imap_token_is ## type(token->list[idx])) {\
	    err = VESMAIL_E_PARAM;\
	} else if (token->len == idx + 1 && token->state == VESMAIL_IMAP_P_CONT) {\
	    err = VESmail_imap_cont(srv, "OK");\
	    if (err >= 0) return err;\
	}\
    } else if (token->state == VESMAIL_IMAP_P_DONE) {\
	err = VESMAIL_E_PARAM;\
    } else {\
	err = VESmail_imap_cont(srv, "OK");\
	if (err >= 0) return err;\
    }\
}

#ifndef VESMAIL_IMAP_TMOUT_LOGIN
#define	VESMAIL_IMAP_TMOUT_LOGIN	30
#endif
#ifndef VESMAIL_IMAP_TMOUT_CMD
#define	VESMAIL_IMAP_TMOUT_CMD		900
#endif
#ifndef VESMAIL_IMAP_TMOUT_IDLE
#define	VESMAIL_IMAP_TMOUT_IDLE		1800
#endif
#ifndef VESMAIL_IMAP_TMOUT_DATA
#define	VESMAIL_IMAP_TMOUT_DATA		1800
#endif

void VESmail_imap_reset(struct VESmail_server *srv);
