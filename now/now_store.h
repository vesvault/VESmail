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

struct VESmail;
struct VESmail_optns;
struct VESmail_server;
struct VESmail_now_req;
struct VESmail_parse;
struct VESmail_header;
struct libVES;
struct jVar;

char *VESmail_now_filename(const char *msgid, const char *email, struct VESmail_optns *optns);
void VESmail_now_store_inject(struct VESmail_parse *root, int fd);
struct libVES *VESmail_now_store_vrfy(struct VESmail_server *srv, struct VESmail_header *hdr);
char *VESmail_now_store_filename(struct VESmail *mail, int *err);
struct VESmail *VESmail_now_store_apply(struct VESmail *mail);
struct VESmail_xform *VESmail_now_store_put(struct VESmail_server *srv);
int VESmail_now_store_reqStack(struct VESmail_now_req *req);
int VESmail_now_store_postStack(struct VESmail_server *srv, struct jVar *req);
