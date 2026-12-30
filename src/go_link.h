/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBSLIRP_GO_LINK_H
#define LIBSLIRP_GO_LINK_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct go_slirp go_slirp;

typedef struct {
    uint32_t network, mask, host, dhcp_start, dns;
    uint8_t prefix6[16], prefix_len, host6[16], dns6[16];
    int ipv4, ipv6, restricted;
    const char *hostname, *domain, *tftp, *tftp_name, *bootfile;
    const char **dnssearch;
} go_slirp_config;

int go_slirp_open(go_slirp **out, int wake_fd, uintptr_t handle, const go_slirp_config *opts);
int go_slirp_forward(go_slirp *link, int udp, uint32_t host, int host_port,
                     uint32_t guest, int guest_port);
void go_slirp_input(go_slirp *link, const void *frame, int length);
int go_slirp_poll(go_slirp *link, int pending_input);
void go_slirp_close(go_slirp *link);

#endif
