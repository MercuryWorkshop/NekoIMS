// IpSecManager implementation of IpsecSet, included by ipsec.cpp on Android,
// after ipsec_linux.cpp (the root-mode `ip xfrm` backend, IpsecSet::xfrm_*,
// which the public methods here switch to; see ipsec_set_backend). Not built
// on its own.
//
// Android has no global IPsec policies for apps: a transport-mode transform
// is applied to a socket, one per direction. So the SIP sockets of each of
// our ports (libre's UDP socket and TCP listener; accepted connections
// inherit the listener's transforms) get the SA pair for that port, as do
// outgoing TCP connections before they connect (prepare_tcp, through a
// libre patch), and the app does the rest (src/android/bridge.h). The SAs themselves exist as soon
// as the app builds the transforms, so inbound ESP decrypts on any socket;
// the socket's inbound transform only checks it.

#include <dirent.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>

#include "android/bridge.h"

namespace nekoims {

namespace {

// Our sockets bound to addr:port: UDP, and TCP listeners. Outgoing TCP
// connections get theirs in prepare_tcp(), before their SYN.
std::vector<int> sockets_on(const std::string& addr, uint16_t port) {
    std::vector<int> fds;
    struct sa want;
    if (sa_set_str(&want, addr.c_str(), port)) return fds;

    DIR* d = opendir("/proc/self/fd");
    if (!d) return fds;
    while (struct dirent* e = readdir(d)) {
        char* end = nullptr;
        const long fd = std::strtol(e->d_name, &end, 10);
        if (!end || *end || fd < 0 || fd == dirfd(d)) continue;

        struct stat st;
        if (fstat(int(fd), &st) || !S_ISSOCK(st.st_mode)) continue;

        struct sa local;
        sa_init(&local, AF_UNSPEC);
        local.len = sizeof(local.u);
        if (getsockname(int(fd), &local.u.sa, &local.len)) continue;
        if (!sa_cmp(&local, &want, SA_ALL)) continue;

        int type = 0, listening = 0;
        socklen_t len = sizeof(type);
        getsockopt(int(fd), SOL_SOCKET, SO_TYPE, &type, &len);
        len = sizeof(listening);
        getsockopt(int(fd), SOL_SOCKET, SO_ACCEPTCONN, &listening, &len);
        if (type == SOCK_DGRAM || (type == SOCK_STREAM && listening))
            fds.push_back(int(fd));
    }
    closedir(d);
    return fds;
}

// The installed set, for outgoing TCP connections made while it is up.
struct Active {
    int handle = 0;
    uint16_t port_c = 0, port_s = 0;
    struct sa remote;
};
Active g_active;

// libre's hook (patches/re): a TCP socket after bind(), before connect().
// IpSecManager transforms are per socket, so the SYN of a connection from a
// protected port to the P-CSCF is only covered if they're applied now.
int prepare_tcp(re_sock_t fd, const struct sa* peer, void*) {
    if (!g_active.handle || !sa_cmp(peer, &g_active.remote, SA_ADDR)) return 0;
    struct sa local;
    sa_init(&local, AF_UNSPEC);
    local.len = sizeof(local.u);
    if (getsockname(int(fd), &local.u.sa, &local.len)) return 0;
    const uint16_t port = sa_port(&local);
    if (port != g_active.port_c && port != g_active.port_s) return 0;
    if (!android::ipsec_apply(g_active.handle, int(fd), port == g_active.port_c)) {
        warning("ipsec: cannot protect the TCP connection %J -> %J\n", &local,
                peer);
        return EACCES;
    }
    return 0;
}

enum class Backend { Auto, IpSecManager, Xfrm };
Backend g_backend = Backend::Auto;
bool g_xfrm = false;  // ip xfrm in use (chosen, or auto fell back to it)

// Whether the app has a root helper to run ip for us (cached).
bool have_root() {
    static int root = -1;
    if (root < 0) {
        int st = -1;
        std::string out;
        root = android::root_shell("ip xfrm state count 2>&1 || ip xfrm state 2>&1 | head -1",
                                   st, out) && st == 0;
        if (root) info("ipsec: root, ip xfrm available\n");
    }
    return root > 0;
}

}  // namespace

void ipsec_set_backend(const std::string& name) {
    if (name == "xfrm") g_backend = Backend::Xfrm;
    else if (name == "ipsecmanager") g_backend = Backend::IpSecManager;
    else g_backend = Backend::Auto;
    g_xfrm = g_backend == Backend::Xfrm;
}

bool ipsec_uses_xfrm() { return g_xfrm; }

bool IpsecSet::install(const std::string& local, const std::string& remote,
                       uint16_t port_c, uint16_t port_s, uint32_t spi_c,
                       uint32_t spi_s, const SecMech& server,
                       const std::vector<uint8_t>& ck,
                       const std::vector<uint8_t>& ik, std::string& why) {
    remove();
    if (!g_xfrm) {
        if (ipsecmanager_install(local, remote, port_c, port_s, spi_c, spi_s,
                                 server, ck, ik, why))
            return true;
        if (g_backend != Backend::Auto || !have_root()) return false;
        warning("ipsec: IpSecManager failed (%s); using ip xfrm as root from "
                "now on\n",
                why.c_str());
        g_xfrm = true;
        xfrm_flush_stale();
    }
    if (!xfrm_install(local, remote, port_c, port_s, spi_c, spi_s, server, ck,
                      ik, why)) {
        if (g_backend == Backend::Xfrm && !have_root())
            why += " (no root helper: ip xfrm needs root mode)";
        return false;
    }
    return true;
}

bool IpsecSet::ipsecmanager_install(const std::string& local,
                                    const std::string& remote, uint16_t port_c,
                                    uint16_t port_s, uint32_t spi_c,
                                    uint32_t spi_s, const SecMech& server,
                                    const std::vector<uint8_t>& ck,
                                    const std::vector<uint8_t>& ik,
                                    std::string& why) {
    if (ik.size() != 16 || (server.ealg == "aes-cbc" && ck.size() != 16)) {
        why = "AKA gave no 128-bit CK/IK";
        return false;
    }
    if (port_c == port_s) {
        // One socket can't carry both outbound SAs (main.cpp sets two).
        why = "IpSecManager needs separate protected client and server ports";
        return false;
    }

    android::IpsecRequest r;
    r.local = local;
    r.remote = remote;
    r.port_c = port_c;
    r.port_s = port_s;
    r.server_port_c = server.port_c;
    r.server_port_s = server.port_s;
    r.spi_c = spi_c;
    r.spi_s = spi_s;
    r.server_spi_c = server.spi_c;
    r.server_spi_s = server.spi_s;
    r.alg = server.alg;
    r.ealg = server.ealg;
    r.ck = ck;
    r.ik = ik;
    r.fds_c = sockets_on(local, port_c);
    r.fds_s = sockets_on(local, port_s);
    if (r.fds_c.empty() || r.fds_s.empty()) {
        char b[160];
        re_snprintf(b, sizeof(b), "no SIP socket on %s port %u", local.c_str(),
                    r.fds_c.empty() ? port_c : port_s);
        why = b;
        return false;
    }

    handle_ = android::ipsec_install(r, why);
    if (!handle_) return false;

    g_active.handle = handle_;
    g_active.port_c = port_c;
    g_active.port_s = port_s;
    sa_set_str(&g_active.remote, remote.c_str(), 0);
    tcp_set_conn_prepare_handler(prepare_tcp, nullptr);

    info("ipsec: SAs up (IpSecManager), %s/%s, %s:%u/%u <-> %s:%u/%u, SPIs "
         "out 0x%08x/0x%08x in 0x%08x/0x%08x, %zu+%zu sockets\n",
         server.alg.c_str(), server.ealg.c_str(), local.c_str(), port_c,
         port_s, remote.c_str(), server.port_s, server.port_c, server.spi_s,
         server.spi_c, spi_c, spi_s, r.fds_c.size(), r.fds_s.size());
    return true;
}

void IpsecSet::remove() {
    if (handle_ && g_active.handle == handle_) g_active = Active();
    if (handle_) android::ipsec_remove(handle_);
    handle_ = 0;
    if (!policies_.empty() || !reqids_.empty()) xfrm_remove();
}

// Each IpSecManager set has its own sockets' transforms; ip xfrm's global
// policies are shared by selector.
void IpsecSet::forget_shared(const IpsecSet& other) {
    xfrm_forget_shared(other);
}

std::string IpsecSet::stats() const {
    if (!reqids_.empty()) return xfrm_stats();
    std::string res;
    FILE* f = std::fopen("/proc/net/xfrm_stat", "r");
    if (!f) return "  xfrm_stat: unreadable\n";
    char buf[128];
    std::string nz;
    while (std::fgets(buf, sizeof(buf), f)) {
        char name[64];
        unsigned long v = 0;
        if (std::sscanf(buf, "%63s %lu", name, &v) == 2 && v)
            nz += std::string(" ") + name + "=" + std::to_string(v);
    }
    std::fclose(f);
    return "  xfrm_stat:" + (nz.empty() ? std::string(" all zero") : nz) +
           "\n";
}

// The app's transforms go with its process; ip xfrm's would stay.
void IpsecSet::flush_stale() {
    if (g_xfrm || (g_backend == Backend::Auto && have_root()))
        xfrm_flush_stale();
}

}  // namespace nekoims
