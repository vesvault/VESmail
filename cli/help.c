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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <sys/types.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "../VESmail.h"
#include "tty.h"
#include "../srv/arch.h"
#include "help.h"


const char *VESmail_cli_banner =
 "  \x1b[1;33m_____\x1b[0m\n"
 " \x1b[1;33m|\\    |\x1b[0m \x1b[2;31m>\x1b[0m                   \x1b[1;36mVESmail\x1b[0m " VESMAIL_VERSION "\n"
 " \x1b[1;33m| \\   |\x1b[0m \x1b[2;31m>\x1b[0m  \x1b[1;31m___\x1b[0m       ___    Email Encryption made Convenient and Reliable\n"
 " \x1b[1;33m|  \\  |\x1b[0m \x1b[2;31m>\x1b[0m \x1b[1;31m/   \\\x1b[0m     /   \\                               \x1b[1;34mhttps://vesmail.email\x1b[0m\n"
 " \x1b[1;33m|  /  |\x1b[0m \x1b[2;31m>\x1b[0m \x1b[1;31m\\__ /\x1b[0m     \\ __/\n"
 " \x1b[1;33m| /   |\x1b[0m \x1b[2;31m>\x1b[0m    \x1b[1;31m\\\\\x1b[0m     //        \x1b[1;33m-\x1b[0m RFC5322 MIME Stream Encryption & Decryption\n"
 " \x1b[1;33m|/____|\x1b[0m \x1b[2;31m>\x1b[0m     \x1b[1;31m\\\\\x1b[0m   //         \x1b[1;33m-\x1b[0m IMAP4rev1 Transparent Proxy Server\n"
 "       ___      \x1b[1;31m\\\\\x1b[0m_//          \x1b[1;33m-\x1b[0m ESMTP Transparent Proxy Server\n"
 "      /   \\     /   \\          \x1b[1;33m-\x1b[0m VES Encryption Key Exchange & Recovery\n"
 "      \\__ /     \\ __/\n"
 "         \\\\     //    \x1b[1;33m_____\x1b[0m                     ______________by______________\n"
 "          \\\\   //  \x1b[2;31m>\x1b[0m \x1b[1;33m|\\    |\x1b[0m\n"
 "           \\\\_//   \x1b[2;31m>\x1b[0m \x1b[1;33m| \\   |\x1b[0m                    \x1b[1mVESvault\x1b[0m\n"
 "           /   \\   \x1b[2;31m>\x1b[0m \x1b[1;33m|  \\  |\x1b[0m                    Encrypt Everything\n"
 "           \\___/   \x1b[2;31m>\x1b[0m \x1b[1;33m|  /  |\x1b[0m                    without fear of losing the Key\n"
 "                   \x1b[2;31m>\x1b[0m \x1b[1;33m| /   |\x1b[0m                              \x1b[1;34mhttps://vesvault.com\x1b[0m\n"
 "                   \x1b[2;31m>\x1b[0m \x1b[1;33m|/____|\x1b[0m                                  \x1b[1;34mhttps://ves.host\x1b[0m\n"
 "\n";

const char *VESmail_cli_help =
 "Default Conf File: \x1b[2;32m" VESMAIL_CONF_PATH "vesmail.conf\x1b[0m (\x1b[1m--conf\x1b[0m to override)\n"
 "\n"
 "Usage:\n"
 " \x1b[1mvesmail imap\x1b[0m [--tls]\n"
 " \x1b[1mvesmail smtp\x1b[0m [--tls]\n"
 " \x1b[1mvesmail encrypt\x1b[0m -a <VESmail_account>\n"
 " \x1b[1mvesmail decrypt\x1b[0m -a <VESmail_account>\n"
 " \x1b[1mvesmail now\x1b[0m [--tls]\n"
#ifdef VESMAIL_SMTP_SPOOL
 " \x1b[1mvesmail spool\x1b[0m [--tls]\n"
#endif
 " \x1b[1mvesmail daemon\x1b[0m [--guard]\n"
 "\n";

void out_ansi_str(int fdi, const char *str) {
    if (tty_is_ansi(fdi)) {
	VESmail_arch_write(fdi, str, strlen(str));
	return;
    }
    const char *s = str;
    const char *s0 = s;
    char c;
    char esc = 0;
    do {
	c = *s++;
	if (esc) {
	    if (c == 'm') {
		esc = 0;
		s0 = s;
	    }
	} else {
	    if (c == 0x1b || c == 0) {
		esc = 1;
		int l = s - s0 - 1;
		if (l > 0) VESmail_arch_write(fdi, s0, l);
	    }
	}
    } while (c);
}

void VESmail_help(int banner_only) {
    out_ansi_str(1, VESmail_cli_banner);
    if (!banner_only) out_ansi_str(1, VESmail_cli_help);
}
