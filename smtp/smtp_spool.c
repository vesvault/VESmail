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

#include <sys/types.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <libVES.h>
#include <jVar.h>
#include "../VESmail.h"
#include "../lib/mail.h"
#include "../lib/optns.h"
#include "../lib/xform.h"
#include "../lib/parse.h"
#include "../lib/header.h"
#include "../srv/server.h"
#include "../srv/conf.h"
#include "../srv/arch.h"
#include "../srv/tls.h"
#include "../now/now.h"
#include "../now/now_store.h"
#include "smtp.h"
#include "smtp_cmd.h"
#include "smtp_reply.h"
#include "smtp_start.h"
#include "smtp_spool.h"


typedef struct VESmail_smtp_spool {
    char *fname;
    const char *msg;
    int fd;
    int rcpts;
    short int code;
    short int dsn;
    char from;
} VESmail_smtp_spool;

#define VESMAIL_SPOOL(srv)	((VESmail_smtp_spool *) (VESMAIL_SMTP(srv) + 1))

#define VESMAIL_SMTP_SENDLN(srv, code, dsn, flags, msg, rs)	{\
    int r = VESmail_smtp_reply_sendln(srv, code, dsn, flags, msg);\
    if (r < 0) return r;\
    rs += r;\
}

#define VESmail_smtp_spool_reply(srv, code, dsn, msg)	VESmail_smtp_reply_sendln(srv, code, dsn, VESMAIL_SMTP_RF_FINAL, msg)


void VESmail_smtp_spool_reset(VESmail_server *srv) {
    VESmail_smtp *smtp = VESMAIL_SMTP(srv);
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    if (spool->fname) {
	/* The transaction did not reach the end of data: the store path
	 * has not closed the spool file, and what it holds is partial. */
	if (spool->fd >= 0 && !(smtp->mail && (smtp->mail->root->error & VESMAIL_MERR_NOW))) VESmail_arch_close(spool->fd);
	remove(spool->fname);
	free(spool->fname);
	spool->fname = NULL;
    }
    VESmail_free(smtp->mail);
    smtp->mail = NULL;
    libVES_free(srv->ves);
    srv->ves = NULL;
    spool->fd = -1;
    spool->msg = NULL;
    spool->code = spool->dsn = 0;
    spool->from = 0;
    spool->rcpts = 0;
}

int VESmail_smtp_spool_fail(VESmail_server *srv, int code, int dsn, const char *msg) {
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    if (!spool->code) {
	spool->code = code;
	spool->dsn = dsn;
	spool->msg = msg;
    }
    return 0;
}

int VESmail_smtp_spool_vesfail(VESmail_server *srv) {
    switch (srv->ves ? srv->ves->error : 0) {
	case LIBVES_E_PARAM:
	case LIBVES_E_UNLOCK:
	case LIBVES_E_DENIED:
	case LIBVES_E_NOTFOUND:
	case LIBVES_E_INCORRECT:
	    VESmail_server_abuse_peer(srv, 2);
	    return VESmail_smtp_spool_fail(srv, 550, 0x5701, "The X-VESmail-Verify token is not valid for this message");
	default:
	    return VESmail_smtp_spool_fail(srv, 451, 0x4400, "VES is not available, try again later");
    }
}

int VESmail_smtp_spool_hdrpush(VESmail_parse *parse, VESmail_header *hdr, int bufd) {
    VESmail *mail = parse->mail;
    VESmail_server *srv = parse->ref;
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    if (spool->code) return 0;
    if (!(mail->flags & VESMAIL_F_ENCD) || !srv->ves) return VESMAIL_E_HOLD;
    if (!mail->ves) {
	mail->ves = srv->ves;
	int err;
	char *fname = VESmail_now_store_filename(mail, &err);
	if (!fname) {
	    if (err == VESMAIL_E_VES) return VESmail_smtp_spool_vesfail(srv);
	    return VESmail_smtp_spool_fail(srv, 550, 0x5701, "The creator of this message is not known");
	}
	int fd = VESmail_arch_creat(fname);
	if (fd < 0) {
	    int dup = errno == EEXIST;
	    free(fname);
	    if (dup) return VESmail_smtp_spool_fail(srv, 250, 0x2000, "Already spooled");
	    return VESmail_smtp_spool_fail(srv, 451, 0x4300, "Error opening the spool file, try again later");
	}
	spool->fname = fname;
	spool->fd = fd;
	VESmail_now_store_inject(mail->root, fd);
    }
    return VESmail_header_output(parse, hdr);
}

/* A "spool-strip" rule: a header name, a name prefix ending with "*",
 * or "*" alone for a header of a type VESmail does not know. The sender's
 * proxy encrypts every header it does not know into X-VESmail-Header, so
 * such a header at the top of the message was added in transit
 * (X-Originating-IP:, Authentication-Results: and the like). */
int VESmail_smtp_spool_strip_match(const char *rule, VESmail_header *hdr) {
    if (!rule) return 0;
    if (!strcmp(rule, "*")) return hdr->type == VESMAIL_H_OTHER;
    const char *colon = memchr(hdr->key, ':', hdr->len);
    if (!colon) return 0;
    int nlen = colon - hdr->key;
    while (nlen > 0 && (hdr->key[nlen - 1] == ' ' || hdr->key[nlen - 1] == '\t')) nlen--;
    int rlen = strlen(rule);
    int prefix = rlen > 0 && rule[rlen - 1] == '*';
    if (prefix) rlen--;
    if (prefix ? nlen < rlen : nlen != rlen) return 0;
    int i;
    for (i = 0; i < rlen; i++) {
	char c = hdr->key[i];
	char r = rule[i];
	if (((c >= 'A' && c <= 'Z') ? (c | 0x20) : c) != ((r >= 'A' && r <= 'Z') ? (r | 0x20) : r)) return 0;
    }
    return 1;
}

int VESmail_smtp_spool_strip(VESmail_server *srv, VESmail_header *hdr) {
    VESmail_conf *conf = srv->optns->ref;
    jVar *strip = conf ? conf->spoolStrip : NULL;
    if (!strip) return hdr->type == VESMAIL_H_OTHER || hdr->type == VESMAIL_H_RCVD;
    if (jVar_isArray(strip)) {
	int i;
	for (i = 0; i < jVar_count(strip); i++) {
	    if (VESmail_smtp_spool_strip_match(jVar_getStringP(jVar_index(strip, i)), hdr)) return 1;
	}
	return 0;
    }
    return VESmail_smtp_spool_strip_match(jVar_getStringP(strip), hdr);
}

int VESmail_smtp_spool_hdrproc(VESmail_parse *parse, VESmail_header *hdr) {
    VESmail_server *srv = parse->ref;
    int rs = VESmail_header_collect(parse, hdr);
    if (rs < 0) return rs;
    switch (hdr->type) {
	case VESMAIL_H_VRFY:
	    if (!srv->ves && hdr->val) srv->ves = VESmail_now_store_vrfy(srv, hdr);
	    return rs;
	case VESMAIL_H_BLANK:
	    if (!(parse->mail->flags & VESMAIL_F_ENCD) || !srv->ves) {
		VESmail_smtp_spool_fail(srv, 550, 0x5701, "Not a VESmail message, or X-VESmail-Verify: is missing");
	    }
	    break;
	/* Needed to decrypt, never stripped */
	case VESMAIL_H_MSGID:
	case VESMAIL_H_VESID:
	case VESMAIL_H_VES:
	case VESMAIL_H_PART:
	case VESMAIL_H_XCHG:
	case VESMAIL_H_VESMSG:
	case VESMAIL_H_CTYPE:
	case VESMAIL_H_CTENC:
	case VESMAIL_H_CDISP:
	    break;
	default:
	    if (VESmail_smtp_spool_strip(srv, hdr)) return rs;
	    break;
    }
    int r = VESmail_header_push(parse, hdr, &VESmail_smtp_spool_hdrpush);
    if (r < 0) return r;
    return rs + r;
}

int VESmail_smtp_spool_over(VESmail_server *srv) {
    VESmail_smtp *smtp = VESMAIL_SMTP(srv);
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    smtp->state = VESMAIL_SMTP_S_START;
    if (spool->fname) {
	if (smtp->mail->root->error & VESMAIL_MERR_NOW) {
	    remove(spool->fname);
	    VESmail_smtp_spool_fail(srv, 451, 0x4300, "Error writing the spool file, try again later");
	} else {
	    VESmail_smtp_spool_fail(srv, 250, 0x2000, "Spooled");
	}
	free(spool->fname);
	spool->fname = NULL;
    } else {
	VESmail_smtp_spool_fail(srv, 550, 0x5701, "Not a VESmail message");
    }
    char *peer = VESmail_server_sockname(srv, 1);
    VESmail_server_log(srv, "spool code=%d peer=%s msg=%s", spool->code, (peer ? peer : ""), spool->msg);
    free(peer);
    int rs = VESmail_smtp_spool_reply(srv, spool->code, spool->dsn, spool->msg);
    VESmail_smtp_spool_reset(srv);
    return rs;
}

int VESmail_smtp_spool_addr(VESmail_smtp_cmd *cmd, char *buf, int len) {
    const char *s = cmd->arg;
    const char *tail = VESmail_smtp_cmd_get_eol(cmd);
    if (!s || s >= tail || *s != '<') return VESMAIL_E_PARAM;
    s++;
    const char *gt = memchr(s, '>', tail - s);
    if (!gt) return VESMAIL_E_PARAM;
    if (*s == '@') {
	const char *rt = memchr(s, ':', gt - s);
	if (rt) s = rt + 1;
    }
    if (gt - s >= len) return VESMAIL_E_PARAM;
    char *d = buf;
    while (s < gt) {
	char c = *s++;
	*d++ = (c >= 'A' && c <= 'Z') ? (c | 0x20) : c;
    }
    *d = 0;
    return d - buf;
}

int VESmail_smtp_spool_match(const char *pat, const char *addr) {
    if (!pat) return 0;
    if (*pat == '@') {
	addr = strrchr(addr, '@');
	if (!addr) return 0;
    }
    while (*pat) {
	char c = *pat++;
	if (((c >= 'A' && c <= 'Z') ? (c | 0x20) : c) != *addr++) return 0;
    }
    return !*addr;
}

int VESmail_smtp_spool_rcpt_ok(VESmail_server *srv, const char *addr) {
    VESmail_conf *conf = srv->optns->ref;
    jVar *rcpt = conf ? conf->spoolRcpt : NULL;
    if (jVar_isArray(rcpt)) {
	int i;
	for (i = 0; i < jVar_count(rcpt); i++) {
	    if (VESmail_smtp_spool_match(jVar_getStringP(jVar_index(rcpt, i)), addr)) return 1;
	}
	return 0;
    }
    return VESmail_smtp_spool_match(jVar_getStringP(rcpt), addr);
}

int VESmail_smtp_spool_ehlo(VESmail_server *srv, VESmail_smtp_cmd *cmd) {
    if (!cmd->arg) return VESmail_smtp_spool_reply(srv, 501, 0x5504, "Hostname missing");
    const char *eol = VESmail_smtp_cmd_get_eol(cmd);
    int l = eol - cmd->arg;
    VESmail_smtp *smtp = VESMAIL_SMTP(srv);
    free(smtp->helo);
    smtp->helo = malloc(l + 1);
    memcpy(smtp->helo, cmd->arg, l);
    smtp->helo[l] = 0;
    VESmail_smtp_spool_reset(srv);
    smtp->state = VESMAIL_SMTP_S_START;
    int ehlo = cmd->verb == VESMAIL_SMTP_V_EHLO;
    int rs = 0;
    VESMAIL_SMTP_SENDLN(srv, 250, 0, ((ehlo ? 0 : VESMAIL_SMTP_RF_FINAL) | VESMAIL_SMTP_RF_NOEOL), srv->host, rs)
    VESMAIL_SMTP_SENDLN(srv, 0, 0, VESMAIL_SMTP_RF_NOEOL, " VESmail spool hello ", rs)
    VESMAIL_SMTP_SENDLN(srv, 0, 0, 0, smtp->helo, rs)
    if (ehlo) {
	VESMAIL_SMTP_SENDLN(srv, 250, 0, 0, "8BITMIME", rs)
	VESMAIL_SMTP_SENDLN(srv, 250, 0, 0, "PIPELINING", rs)
	if (VESmail_tls_server_allow_starttls(srv)) VESMAIL_SMTP_SENDLN(srv, 250, 0, 0, "STARTTLS", rs)
	VESMAIL_SMTP_SENDLN(srv, 250, 0, VESMAIL_SMTP_RF_FINAL, "HELP", rs)
    }
    return rs;
}

int VESmail_smtp_spool_cmd(VESmail_server *srv, VESmail_smtp_cmd *cmd) {
    VESmail_smtp *smtp = VESMAIL_SMTP(srv);
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    char buf[256];
    switch (cmd->verb) {
	case VESMAIL_SMTP_V_EHLO:
	case VESMAIL_SMTP_V_HELO:
	    return VESmail_smtp_spool_ehlo(srv, cmd);
	case VESMAIL_SMTP_V_MAIL:
	    if (!smtp->helo) return VESmail_smtp_spool_reply(srv, 503, 0x5501, "Use EHLO first");
	    if (spool->from) return VESmail_smtp_spool_reply(srv, 503, 0x5501, "Nested MAIL command");
	    if (VESmail_smtp_spool_addr(cmd, buf, sizeof(buf)) < 0) return VESmail_smtp_spool_reply(srv, 501, 0x5107, "Bad sender address syntax");
	    VESmail_smtp_spool_reset(srv);
	    spool->from = 1;
	    return VESmail_smtp_spool_reply(srv, 250, 0x2100, "Ok");
	case VESMAIL_SMTP_V_RCPT:
	    if (!spool->from) return VESmail_smtp_spool_reply(srv, 503, 0x5501, "Use MAIL first");
	    if (VESmail_smtp_spool_addr(cmd, buf, sizeof(buf)) <= 0) return VESmail_smtp_spool_reply(srv, 501, 0x5103, "Bad recipient address syntax");
	    if (!VESmail_smtp_spool_rcpt_ok(srv, buf)) return VESmail_smtp_spool_reply(srv, 550, 0x5701, "Relaying denied");
	    spool->rcpts++;
	    return VESmail_smtp_spool_reply(srv, 250, 0x2105, "Ok");
	case VESMAIL_SMTP_V_DATA: {
	    if (!spool->rcpts) return VESmail_smtp_spool_reply(srv, 503, 0x5501, "No valid recipients");
	    if (!srv->optns->now.dir) return VESmail_smtp_spool_reply(srv, 451, 0x4300, "The spool is not configured");
	    VESmail *mail = VESmail_new(NULL, srv->optns, &VESmail_smtp_spool_hdrproc);
	    mail->root->ref = srv;
	    VESmail_set_out(mail, VESmail_xform_new_null(mail->root));
	    smtp->mail = mail;
	    smtp->state = VESMAIL_SMTP_S_DATA;
	    return VESmail_smtp_spool_reply(srv, 354, 0, "End data with <CR><LF>.<CR><LF>");
	}
	case VESMAIL_SMTP_V_RSET:
	    VESmail_smtp_spool_reset(srv);
	    return VESmail_smtp_spool_reply(srv, 250, 0x2000, "Ok");
	case VESMAIL_SMTP_V_VRFY:
	    return VESmail_smtp_spool_reply(srv, 252, 0x2510, "Cannot VRFY");
	case VESMAIL_SMTP_V_STARTTLS:
	    if (VESmail_tls_server_allow_starttls(srv)) {
		VESmail_smtp_spool_reset(srv);
		free(smtp->helo);
		smtp->helo = NULL;
	    }
	    break;
	case VESMAIL_SMTP_V_AUTH:
	case VESMAIL_SMTP_V_XVES:
	    return VESmail_smtp_spool_reply(srv, 502, 0x5501, "Not available on this service");
	default:
	    break;
    }
    return VESmail_smtp_start_cmd(srv, cmd);
}

int VESmail_smtp_spool_idle(VESmail_server *srv, int tmout) {
    int t = VESMAIL_SMTP(srv)->state >= VESMAIL_SMTP_S_DATA ? VESMAIL_SMTP_TMOUT_DATA : VESMAIL_SMTP_TMOUT_CMD;
    if ((srv->tmout = t - tmout) <= 0) srv->flags |= VESMAIL_SRVF_TMOUT;
    return 0;
}

void VESmail_smtp_spool_fn_free(VESmail_server *srv, int final) {
    VESmail_smtp_spool_reset(srv);
    VESmail_smtp_fn_free(srv, final);
}

VESmail_server *VESmail_server_new_smtp_spool(VESmail_optns *optns) {
    VESmail_server *srv = VESmail_server_init_smtp(malloc(sizeof(VESmail_server) + sizeof(VESmail_smtp) + sizeof(VESmail_smtp_spool)), optns);
    srv->type = "spool";
    srv->freefn = &VESmail_smtp_spool_fn_free;
    srv->idlefn = &VESmail_smtp_spool_idle;
    VESmail_smtp *smtp = VESMAIL_SMTP(srv);
    smtp->cmdfn = &VESmail_smtp_spool_cmd;
    smtp->overfn = &VESmail_smtp_spool_over;
    VESmail_smtp_spool *spool = VESMAIL_SPOOL(srv);
    spool->fname = NULL;
    spool->fd = -1;
    spool->msg = NULL;
    spool->code = spool->dsn = 0;
    spool->from = 0;
    spool->rcpts = 0;
    return srv;
}
