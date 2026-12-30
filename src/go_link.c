// SPDX-License-Identifier: GPL-3.0-or-later
//go:build cgo && (linux || darwin) && !android && !ios

#include "go_link.h"
#include "libslirp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct go_slirp {
    Slirp *slirp;
    struct pollfd *fds;
    int count, capacity;
    bool allocation_failed;
    uintptr_t handle;
    SlirpTimerCb timer;
    void *timer_arg;
    int64_t timer_deadline;
};

extern ssize_t goSlirpReceive(uintptr_t, void *, size_t);

// libslirp shares its clock snapshot and DNS cache across instances.
// Serialize library calls while letting each link wait on its own sockets.
static pthread_mutex_t slirp_lock = PTHREAD_MUTEX_INITIALIZER;

static ssize_t send_packet(const void *frame, size_t size, void *opaque)
{
    go_slirp *link = opaque;
    return goSlirpReceive(link->handle, (void *)frame, size);
}

static int64_t clock_get_ns(void *opaque)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000000000 + now.tv_nsec;
}

static void guest_error(const char *message, void *opaque) {}
static void poll_fd_changed(slirp_os_socket fd, void *opaque) {}
static void notify(void *opaque) {}

// The library currently allocates one timer per link, for router advertisements.
static void *timer_new(SlirpTimerCb cb, void *arg, void *opaque)
{
    go_slirp *link = opaque;
    link->timer = cb;
    link->timer_arg = arg;
    link->timer_deadline = INT64_MAX;
    return link;
}

static void timer_free(void *timer, void *opaque)
{
    ((go_slirp *)timer)->timer = NULL;
}

static void timer_mod(void *timer, int64_t expires, void *opaque)
{
    ((go_slirp *)timer)->timer_deadline = expires;
}

static const SlirpCb callbacks = {
    .send_packet = send_packet,
    .guest_error = guest_error,
    .clock_get_ns = clock_get_ns,
    .register_poll_socket = poll_fd_changed,
    .unregister_poll_socket = poll_fd_changed,
    .notify = notify,
    .timer_new = timer_new,
    .timer_mod = timer_mod,
    .timer_free = timer_free,
};

int go_slirp_open(go_slirp **out, int wake_fd, uintptr_t handle, const go_slirp_config *opts)
{
    go_slirp *link = calloc(1, sizeof(*link));
    if (!link)
        return ENOMEM;
    link->capacity = 16;
    link->fds = calloc(link->capacity, sizeof(*link->fds));
    if (!link->fds) {
        go_slirp_close(link);
        return ENOMEM;
    }
    link->fds[0] = (struct pollfd){.fd = wake_fd, .events = POLLIN};
    link->handle = handle;

    SlirpConfig config = {
        .version = 6,
        .restricted = opts->restricted,
        .in_enabled = opts->ipv4,
        .vnetwork.s_addr = htonl(opts->network),
        .vnetmask.s_addr = htonl(opts->mask),
        .vhost.s_addr = htonl(opts->host),
        .vdhcp_start.s_addr = htonl(opts->dhcp_start),
        .vnameserver.s_addr = htonl(opts->dns),
        .in6_enabled = opts->ipv6,
        .vprefix_len = opts->prefix_len,
        .vhostname = opts->hostname,
        .vdomainname = opts->domain,
        .vdnssearch = opts->dnssearch,
        .tftp_path = opts->tftp,
        .tftp_server_name = opts->tftp_name,
        .bootfile = opts->bootfile,
    };
    memcpy(&config.vprefix_addr6, opts->prefix6, 16);
    memcpy(&config.vhost6, opts->host6, 16);
    memcpy(&config.vnameserver6, opts->dns6, 16);
    pthread_mutex_lock(&slirp_lock);
    link->slirp = slirp_new(&config, &callbacks, link);
    pthread_mutex_unlock(&slirp_lock);
    if (!link->slirp) {
        go_slirp_close(link);
        return EIO;
    }
    *out = link;
    return 0;
}

int go_slirp_forward(go_slirp *link, int udp, uint32_t host, int host_port,
                     uint32_t guest, int guest_port)
{
    struct in_addr from = { .s_addr = htonl(host) };
    struct in_addr to = { .s_addr = htonl(guest) };
    pthread_mutex_lock(&slirp_lock);
    int result = slirp_add_hostfwd(link->slirp, udp, from, host_port, to, guest_port);
    pthread_mutex_unlock(&slirp_lock);
    return result;
}

void go_slirp_input(go_slirp *link, const void *frame, int length)
{
    pthread_mutex_lock(&slirp_lock);
    slirp_input(link->slirp, frame, length);
    pthread_mutex_unlock(&slirp_lock);
}

static const struct {
    int slirp;
    short host;
} poll_events[] = {
    {SLIRP_POLL_IN, POLLIN},
    {SLIRP_POLL_OUT, POLLOUT},
    {SLIRP_POLL_PRI, POLLPRI},
    {SLIRP_POLL_ERR, POLLERR},
    {SLIRP_POLL_HUP, POLLHUP},
};

static int add_poll(slirp_os_socket fd, int events, void *opaque)
{
    go_slirp *link = opaque;
    if (link->allocation_failed)
        return -1;
    if (link->count == link->capacity) {
        size_t capacity = (size_t)link->capacity * 2;
        struct pollfd *fds = NULL;
        if (capacity <= INT_MAX && capacity <= SIZE_MAX/sizeof(*fds))
            fds = realloc(link->fds, capacity * sizeof(*fds));
        if (!fds) {
            link->allocation_failed = true;
            return -1;
        }
        link->fds = fds;
        link->capacity = (int)capacity;
    }
    short flags = 0;
    for (size_t i = 0; i < sizeof(poll_events)/sizeof(*poll_events); i++)
        if (events & poll_events[i].slirp)
            flags |= poll_events[i].host;
    int index = link->count++;
    link->fds[index] = (struct pollfd){.fd = fd, .events = flags};
    return index;
}

static int get_revents(int index, void *opaque)
{
    go_slirp *link = opaque;
    if (index < 1 || index >= link->count)
        return 0;
    short revents = link->fds[index].revents;
    if (revents & POLLNVAL)
        revents |= POLLERR;
    int events = 0;
    for (size_t i = 0; i < sizeof(poll_events)/sizeof(*poll_events); i++)
        if (revents & poll_events[i].host)
            events |= poll_events[i].slirp;
    return events;
}

int go_slirp_poll(go_slirp *link, int pending_input)
{
    uint32_t timeout = pending_input ? 0 : UINT32_MAX;
    link->count = 1;
    pthread_mutex_lock(&slirp_lock);
    if (link->timer) {
        int64_t remaining = link->timer_deadline - clock_get_ns(link) / 1000000;
        if (remaining <= 0) {
            link->timer_deadline = INT64_MAX;
            link->timer(link->timer_arg);
            timeout = 0;
        } else if (remaining < timeout) {
            timeout = remaining;
        }
    }
    slirp_pollfds_fill_socket(link->slirp, &timeout, add_poll, link);
    pthread_mutex_unlock(&slirp_lock);
    if (link->allocation_failed)
        return ENOMEM;
    int millis = timeout == UINT32_MAX ? -1 : (timeout > INT_MAX ? INT_MAX : (int)timeout);
    if (poll(link->fds, link->count, millis) < 0)
        return errno == EINTR ? 0 : errno;
    pthread_mutex_lock(&slirp_lock);
    slirp_pollfds_poll(link->slirp, 0, get_revents, link);
    pthread_mutex_unlock(&slirp_lock);
    return 0;
}

void go_slirp_close(go_slirp *link)
{
    if (link->slirp) {
        pthread_mutex_lock(&slirp_lock);
        slirp_cleanup(link->slirp);
        pthread_mutex_unlock(&slirp_lock);
    }
    free(link->fds);
    free(link);
}
