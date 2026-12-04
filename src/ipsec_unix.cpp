// PF_KEYv2 (RFC 2367, with the KAME SPD extensions) implementation of
// IpsecSet, included by ipsec.cpp on macOS/iOS and the BSDs, and on Linux
// when built with NEKOIMS_IPSEC_PFKEY. Not built on its own.
//
// The SAs and policies are the same as ipsec_linux.cpp's, sent as messages
// on a PF_KEY socket instead of `ip xfrm` commands. That needs root.
//
// Platforms:
// - xnu (macOS, iOS), FreeBSD, NetBSD, DragonFly: KAME's PF_KEY, the native
//   interface to their IPsec stack.
// - Linux: af_key (CONFIG_NET_KEY, `modprobe af_key`). PF_KEY can't set an
//   XFRM interface's if_id or reach another netns, so it doesn't cover a
//   tunnel behind one (strongswan-dialer.py's ims0); that needs ip xfrm.
// - OpenBSD: not supported. Its PF_KEY has flows (SADB_X_ADDFLOW) rather
//   than the KAME SPD.
//
// The headers give each kernel's algorithm numbers and struct layouts, which
// differ: xnu still has KAME's old numbers (HMAC-SHA1 is 2, NULL is 3, not
// 3 and 11), and Linux's ipsecrequest carries a 32-bit reqid where KAME's is
// 16 bits.

#if defined(__OpenBSD__)
#error "OpenBSD's PF_KEY has no SPD messages (SADB_X_SPDADD); not supported"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/ipsec.h>
#include <linux/pfkeyv2.h>
#elif defined(__APPLE__)
#include <net/pfkeyv2.h>
#include <netinet6/ipsec.h>
#else
#include <net/pfkeyv2.h>
#include <netipsec/ipsec.h>
#endif

#include <cerrno>
#include <algorithm>
#include <cstring>
#include <set>

namespace nekoims {

namespace {

// Our reqids live in [kReqidBase, kReqidBase + kReqidSpan), four per set,
// reused round-robin (at most two sets are up at once: old and new). PF_KEY
// caps manual reqids at IPSEC_MANUAL_REQID_MAX (0x3fff): KAME's ipsecrequest
// field is 16 bits and Linux zeroes larger ones.
const uint32_t kReqidBase = 0x3f00;
const uint32_t kReqidSpan = 64;
uint32_t g_next_reqid = 0;
uint32_t g_seq = 0;  // of our PF_KEY messages

// Only Linux has a priority (FreeBSD's orders differently); its policies
// match ipsec_linux.cpp's.
#if defined(__linux__)
const uint32_t kPriority = 0x4e4b;
#endif

// 32 packets: Linux counts the replay window in packets, KAME in bytes of
// its bitmap.
#if defined(__linux__)
const uint8_t kReplay = 32;
#else
const uint8_t kReplay = 32 / 8;
#endif

// 64-bit units, as PF_KEY lengths are.
size_t units(size_t bytes) { return (bytes + 7) / 8; }

// A PF_KEY message being built: the base header, then extensions, each
// padded to 8 bytes.
class Msg {
   public:
    Msg(uint8_t type, uint8_t satype) : b_(sizeof(sadb_msg), 0) {
        sadb_msg h;
        std::memset(&h, 0, sizeof(h));
        h.sadb_msg_version = PF_KEY_V2;
        h.sadb_msg_type = type;
        h.sadb_msg_satype = satype;
        std::memcpy(&b_[0], &h, sizeof(h));
    }

    // hdr is an extension header (length and type first); tail follows it.
    // Its length is filled in here.
    void put(const void* hdr, size_t n, const void* tail = 0, size_t tn = 0) {
        const size_t at = b_.size();
        b_.resize(at + units(n + tn) * 8, 0);
        std::memcpy(&b_[at], hdr, n);
        if (tn) std::memcpy(&b_[at + n], tail, tn);
        const uint16_t len = uint16_t(units(n + tn));
        std::memcpy(&b_[at], &len, sizeof(len));
    }

    // Host address ext: a full-length prefix with port and upper protocol.
    bool address(uint16_t exttype, const std::string& addr, uint16_t port,
                 uint8_t proto) {
        sadb_address a;
        std::memset(&a, 0, sizeof(a));
        a.sadb_address_exttype = exttype;
        a.sadb_address_proto = proto;

        sockaddr_in6 s6;
        sockaddr_in s4;
        std::memset(&s6, 0, sizeof(s6));
        std::memset(&s4, 0, sizeof(s4));
        if (inet_pton(AF_INET6, addr.c_str(), &s6.sin6_addr) == 1) {
            s6.sin6_family = AF_INET6;
            s6.sin6_port = htons(port);
#ifdef SIN6_LEN
            s6.sin6_len = sizeof(s6);
#endif
            a.sadb_address_prefixlen = 128;
            put(&a, sizeof(a), &s6, sizeof(s6));
            return true;
        }
        if (inet_pton(AF_INET, addr.c_str(), &s4.sin_addr) == 1) {
            s4.sin_family = AF_INET;
            s4.sin_port = htons(port);
#ifdef SIN6_LEN
            s4.sin_len = sizeof(s4);
#endif
            a.sadb_address_prefixlen = 32;
            put(&a, sizeof(a), &s4, sizeof(s4));
            return true;
        }
        return false;
    }

    void key(uint16_t exttype, const std::vector<uint8_t>& k) {
        sadb_key h;
        std::memset(&h, 0, sizeof(h));
        h.sadb_key_exttype = exttype;
        h.sadb_key_bits = uint16_t(k.size() * 8);
        put(&h, sizeof(h), k.empty() ? 0 : &k[0], k.size());
    }

    void sa(uint32_t spi, uint8_t auth, uint8_t encrypt) {
        sadb_sa s;
        std::memset(&s, 0, sizeof(s));
        s.sadb_sa_exttype = SADB_EXT_SA;
        s.sadb_sa_spi = htonl(spi);
        s.sadb_sa_replay = kReplay;
        s.sadb_sa_state = SADB_SASTATE_MATURE;
        s.sadb_sa_auth = auth;
        s.sadb_sa_encrypt = encrypt;
        put(&s, sizeof(s));
    }

    void sa2(uint32_t reqid) {
        sadb_x_sa2 s;
        std::memset(&s, 0, sizeof(s));
        s.sadb_x_sa2_exttype = SADB_X_EXT_SA2;
        s.sadb_x_sa2_mode = IPSEC_MODE_TRANSPORT;
        s.sadb_x_sa2_reqid = reqid;
        put(&s, sizeof(s));
    }

    // An IPsec policy for dir with one transport-mode ESP request: the SA
    // with reqid (outbound), or any ESP SA (reqid 0, inbound). id names an
    // existing policy (SADB_X_SPDDELETE2).
    void policy(uint8_t dir, uint32_t reqid, uint32_t id = 0) {
        sadb_x_policy p;
        std::memset(&p, 0, sizeof(p));
        p.sadb_x_policy_exttype = SADB_X_EXT_POLICY;
        p.sadb_x_policy_type = IPSEC_POLICY_IPSEC;
        p.sadb_x_policy_dir = dir;
        p.sadb_x_policy_id = id;
#if defined(__linux__)
        p.sadb_x_policy_priority = kPriority;
#elif defined(IPSEC_POLICYSCOPE_GLOBAL)  // FreeBSD
        p.sadb_x_policy_scope = IPSEC_POLICYSCOPE_GLOBAL;
#endif
        if (id) {
            put(&p, sizeof(p));
            return;
        }
        // Transport mode needs no addresses in the request.
        sadb_x_ipsecrequest r;
        std::memset(&r, 0, sizeof(r));
        r.sadb_x_ipsecrequest_len = sizeof(r);
        r.sadb_x_ipsecrequest_proto = IPPROTO_ESP;
        r.sadb_x_ipsecrequest_mode = IPSEC_MODE_TRANSPORT;
        r.sadb_x_ipsecrequest_level =
            reqid ? IPSEC_LEVEL_UNIQUE : IPSEC_LEVEL_REQUIRE;
        r.sadb_x_ipsecrequest_reqid = reqid;
        put(&p, sizeof(p), &r, sizeof(r));
    }

    // The finished message, with its length, seq and pid.
    std::vector<uint8_t>& done(uint32_t seq) {
        sadb_msg h;
        std::memcpy(&h, &b_[0], sizeof(h));
        h.sadb_msg_len = uint16_t(b_.size() / 8);
        h.sadb_msg_seq = seq;
        h.sadb_msg_pid = uint32_t(getpid());
        std::memcpy(&b_[0], &h, sizeof(h));
        return b_;
    }

   private:
    std::vector<uint8_t> b_;
};

// A message from the kernel.
struct Reply {
    std::vector<uint8_t> b;

    sadb_msg hdr() const {
        sadb_msg h;
        std::memcpy(&h, &b[0], sizeof(h));
        return h;
    }

    // Extension exttype (its header and what follows), or null.
    const uint8_t* ext(uint16_t exttype, size_t* len = 0) const {
        size_t at = sizeof(sadb_msg);
        while (at + 4 <= b.size()) {
            uint16_t l, t;
            std::memcpy(&l, &b[at], 2);
            std::memcpy(&t, &b[at + 2], 2);
            if (!l || at + l * 8u > b.size()) break;
            if (t == exttype) {
                if (len) *len = l * 8u;
                return &b[at];
            }
            at += l * 8u;
        }
        return 0;
    }
};

// Address and port of an address ext, as "addr:port" ("[addr]:port" for
// IPv6), with its upper protocol in proto. False if there's none.
bool address_of(const Reply& r, uint16_t exttype, std::string& out,
                uint8_t* proto = 0) {
    size_t len = 0;
    const uint8_t* e = r.ext(exttype, &len);
    if (!e || len < sizeof(sadb_address) + sizeof(sockaddr_in)) return false;
    sadb_address a;
    std::memcpy(&a, e, sizeof(a));
    if (proto) *proto = a.sadb_address_proto;

    sockaddr_storage ss;
    std::memset(&ss, 0, sizeof(ss));
    std::memcpy(&ss, e + sizeof(a),
                std::min(len - sizeof(a), sizeof(ss)));
    char buf[INET6_ADDRSTRLEN];
    char port[8];
    if (ss.ss_family == AF_INET6) {
        const sockaddr_in6& s = reinterpret_cast<const sockaddr_in6&>(ss);
        if (!inet_ntop(AF_INET6, &s.sin6_addr, buf, sizeof(buf))) return false;
        re_snprintf(port, sizeof(port), "%u", ntohs(s.sin6_port));
        out = std::string("[") + buf + "]:" + port;
        return true;
    }
    if (ss.ss_family == AF_INET) {
        const sockaddr_in& s = reinterpret_cast<const sockaddr_in&>(ss);
        if (!inet_ntop(AF_INET, &s.sin_addr, buf, sizeof(buf))) return false;
        re_snprintf(port, sizeof(port), "%u", ntohs(s.sin_port));
        out = std::string(buf) + ":" + port;
        return true;
    }
    return false;
}

// A policy's selector as one string, for comparing policies.
std::string selector(uint8_t proto, const std::string& src,
                     const std::string& dst) {
    char p[8];
    re_snprintf(p, sizeof(p), "%u ", proto);
    return p + src + " -> " + dst;
}

std::string hostport(const std::string& addr, uint16_t port) {
    char p[8];
    re_snprintf(p, sizeof(p), "%u", port);
    return (addr.find(':') != std::string::npos ? "[" + addr + "]" : addr) +
           ":" + p;
}

// A PF_KEY socket; calls wait (bounded) for the kernel's answer.
class PfKey {
   public:
    PfKey() : fd_(socket(PF_KEY, SOCK_RAW, PF_KEY_V2)), err_(errno) {
        if (fd_ < 0) return;
        timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        // Dumps arrive all at once.
        int sz = 1 << 18;
        setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    }
    ~PfKey() {
        if (fd_ >= 0) close(fd_);
    }
    PfKey(const PfKey&) = delete;
    PfKey& operator=(const PfKey&) = delete;

    bool ok(std::string& why) const {
        if (fd_ >= 0) return true;
        why = std::string("PF_KEY socket: ") + std::strerror(err_);
#if defined(__linux__)
        if (err_ == EAFNOSUPPORT || err_ == EPROTONOSUPPORT)
            why += " (modprobe af_key)";
#endif
        if (err_ == EPERM || err_ == EACCES) why += " (needs root)";
        return false;
    }

    // Sends m and waits for its answer; 0 or an errno. The answer is in
    // reply if given. Answers are told apart by pid and seq (not type:
    // Linux may answer SPDDELETE2 as SPDDELETE); the seq is process-wide,
    // as the kernel broadcasts some answers to every PF_KEY socket.
    int call(Msg& m, Reply* reply = 0) {
        const uint32_t seq = ++g_seq;
        std::vector<uint8_t>& b = m.done(seq);
        if (send(fd_, &b[0], b.size(), 0) < 0) return errno;
        Reply r;
        for (;;) {
            if (int e = receive(r)) return e;
            const sadb_msg h = r.hdr();
            if (h.sadb_msg_pid != uint32_t(getpid()) || h.sadb_msg_seq != seq)
                continue;  // not ours
            if (h.sadb_msg_errno) return h.sadb_msg_errno;
            if (reply) *reply = r;
            return 0;
        }
    }

    // SADB_DUMP or SADB_X_SPDDUMP: every entry, ending with seq 0.
    int dump(uint8_t type, uint8_t satype, std::vector<Reply>& out) {
        Msg m(type, satype);
        std::vector<uint8_t>& b = m.done(++g_seq);
        if (send(fd_, &b[0], b.size(), 0) < 0) return errno;
        Reply r;
        for (;;) {
            if (int e = receive(r)) return e;
            const sadb_msg h = r.hdr();
            if (h.sadb_msg_pid != uint32_t(getpid()) ||
                h.sadb_msg_type != type)
                continue;
            if (h.sadb_msg_errno)  // ENOENT: nothing to dump
                return h.sadb_msg_errno == ENOENT ? 0 : h.sadb_msg_errno;
            out.push_back(r);
            if (h.sadb_msg_seq == 0) return 0;
        }
    }

   private:
    int receive(Reply& r) {
        r.b.resize(1 << 16);
        for (;;) {
            const ssize_t n = recv(fd_, &r.b[0], r.b.size(), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return errno == EAGAIN ? ETIMEDOUT : errno;
            if (size_t(n) < sizeof(sadb_msg)) continue;
            r.b.resize(size_t(n));
            return 0;
        }
    }

    int fd_;
    int err_;
};

std::string pfkey_error(const char* what, int e) {
    return std::string("PF_KEY ") + what + ": " + std::strerror(e);
}

}  // namespace

// TS 33.203 7.1: the UE's SAs, with u = us, p = the P-CSCF:
//   out  u:port_c -> p:port_s  SPI p.spi_s   in  p:port_s -> u:port_c  SPI our spi_c
//   out  u:port_s -> p:port_c  SPI p.spi_c   in  p:port_c -> u:port_s  SPI our spi_s
// (main.cpp gives one port for both, see ipsec.h)
// Keys (Annex I): hmac-md5-96 IK, hmac-sha-1-96 IK || 32 zero bits,
// aes-cbc CK. PF_KEY's HMAC algorithms are the 96-bit truncated ones.
bool IpsecSet::install(const std::string& local, const std::string& remote,
                       uint16_t port_c, uint16_t port_s, uint32_t spi_c,
                       uint32_t spi_s, const SecMech& server,
                       const std::vector<uint8_t>& ck,
                       const std::vector<uint8_t>& ik, std::string& why) {
    remove();

    if (ik.size() != 16 || (server.ealg == "aes-cbc" && ck.size() != 16)) {
        why = "AKA gave no 128-bit CK/IK";
        return false;
    }

    PfKey pk;
    if (!pk.ok(why)) return false;

    std::vector<uint8_t> ikey(ik);
    uint8_t aalg = SADB_AALG_MD5HMAC;
    if (server.alg == "hmac-sha-1-96") {
        ikey.resize(20, 0);
        aalg = SADB_AALG_SHA1HMAC;
    }
    // ESP needs the encryption key ext even for NULL (KAME), then empty.
    const bool aes = server.ealg == "aes-cbc";
    const uint8_t ealg = aes ? uint8_t(SADB_X_EALG_AESCBC)
                             : uint8_t(SADB_EALG_NULL);
    const std::vector<uint8_t> ekey = aes ? ck : std::vector<uint8_t>();

    // Our client port talks to the P-CSCF's server port, our server port
    // to its client port.
    struct Sa {
        bool out;
        uint16_t rport;
        uint32_t spi;
        uint16_t lport;
    };
    const Sa sas[4] = {
        {true, server.port_s, server.spi_s, port_c},
        {false, server.port_s, spi_c, port_c},
        {true, server.port_c, server.spi_c, port_s},
        {false, server.port_c, spi_s, port_s},
    };

    // SIP runs over UDP and TCP on the same ports (RFC 3261 18.1.1), so
    // the SAs select on addresses only and both protocols get policies.
    static const uint8_t kProtos[] = {IPPROTO_UDP, IPPROTO_TCP};

    for (size_t i = 0; i < 4; ++i) {
        const Sa& sa = sas[i];
        const uint32_t reqid = kReqidBase + (g_next_reqid++ % kReqidSpan);
        const std::string& src = sa.out ? local : remote;
        const std::string& dst = sa.out ? remote : local;
        const uint16_t sport = sa.out ? sa.lport : sa.rport;
        const uint16_t dport = sa.out ? sa.rport : sa.lport;

        Msg add(SADB_ADD, SADB_SATYPE_ESP);
        add.sa(sa.spi, aalg, ealg);
        add.sa2(reqid);
        if (!add.address(SADB_EXT_ADDRESS_SRC, src, 0, IPSEC_ULPROTO_ANY) ||
            !add.address(SADB_EXT_ADDRESS_DST, dst, 0, IPSEC_ULPROTO_ANY)) {
            why = "ipsec: bad address " + src + " or " + dst;
            remove();
            return false;
        }
        add.key(SADB_EXT_KEY_AUTH, ikey);
        add.key(SADB_EXT_KEY_ENCRYPT, ekey);
        if (int e = pk.call(add)) {
            char spi[32];
            re_snprintf(spi, sizeof(spi), "SADB_ADD spi 0x%08x", sa.spi);
            why = pfkey_error(spi, e);
            remove();
            return false;
        }
        SaRef ref = {src, dst, sa.spi};
        sas_.push_back(ref);

        for (size_t p = 0; p < 2; ++p) {
            // Inbound, the P-CSCF picks the SA by our port alone, and both
            // of ours are the same: it sends everything (responses from
            // port-s too) on the SA for our spi-s. So inbound policies
            // accept either SA (no reqid).
            Msg pol(SADB_X_SPDUPDATE, SADB_SATYPE_UNSPEC);
            pol.address(SADB_EXT_ADDRESS_SRC, src, sport, kProtos[p]);
            pol.address(SADB_EXT_ADDRESS_DST, dst, dport, kProtos[p]);
            pol.policy(sa.out ? IPSEC_DIR_OUTBOUND : IPSEC_DIR_INBOUND,
                       sa.out ? reqid : 0);
            Reply r;
            if (int e = pk.call(pol, &r)) {
                why = pfkey_error("SADB_X_SPDUPDATE", e);
                remove();
                return false;
            }
            PolicyRef ref = {
                selector(kProtos[p], hostport(src, sport),
                         hostport(dst, dport)),
                sa.out ? uint8_t(IPSEC_DIR_OUTBOUND)
                       : uint8_t(IPSEC_DIR_INBOUND),
                0};
            if (const uint8_t* x = r.ext(SADB_X_EXT_POLICY)) {
                sadb_x_policy xp;
                std::memcpy(&xp, x, sizeof(xp));
                ref.id = xp.sadb_x_policy_id;
            }
            policies_.push_back(ref);
        }
    }

    info("ipsec: SAs up (PF_KEY), %s/%s, %s:%u <-> %s:%u/%u, SPIs out "
         "0x%08x/0x%08x in 0x%08x/0x%08x\n",
         server.alg.c_str(), server.ealg.c_str(), local.c_str(), port_c,
         remote.c_str(), server.port_s, server.port_c, server.spi_s,
         server.spi_c, spi_c, spi_s);
    return true;
}

namespace {

void delete_sa(PfKey& pk, const std::string& src, const std::string& dst,
               uint32_t spi) {
    Msg m(SADB_DELETE, SADB_SATYPE_ESP);
    m.sa(spi, 0, 0);
    if (m.address(SADB_EXT_ADDRESS_SRC, src, 0, IPSEC_ULPROTO_ANY) &&
        m.address(SADB_EXT_ADDRESS_DST, dst, 0, IPSEC_ULPROTO_ANY))
        pk.call(m);
}

void delete_policy(PfKey& pk, uint8_t dir, uint32_t id) {
    Msg m(SADB_X_SPDDELETE2, SADB_SATYPE_UNSPEC);
    m.policy(dir, 0, id);
    pk.call(m);
}

// The address of an "addr:port" or "[addr]:port".
std::string host_of(const std::string& hp) {
    if (!hp.empty() && hp[0] == '[') return hp.substr(1, hp.find(']') - 1);
    return hp.substr(0, hp.rfind(':'));
}

}  // namespace

void IpsecSet::remove() {
    if (sas_.empty() && policies_.empty()) return;
    PfKey pk;
    std::string ignored;
    if (pk.ok(ignored)) {
        // A policy forget_shared() didn't catch was replaced by its SPDUPDATE
        // and has a new id: deleting the old one finds nothing.
        for (size_t i = 0; i < policies_.size(); ++i)
            if (policies_[i].id)
                delete_policy(pk, policies_[i].dir, policies_[i].id);
        for (size_t i = 0; i < sas_.size(); ++i)
            delete_sa(pk, sas_[i].src, sas_[i].dst, sas_[i].spi);
    }
    policies_.clear();
    sas_.clear();
}

std::string IpsecSet::stats() const {
    std::string res;
    PfKey pk;
    std::string why;
    if (!pk.ok(why)) return "  " + why + "\n";
    for (size_t i = 0; i < sas_.size(); ++i) {
        const SaRef& sa = sas_[i];
        char line[256];
        Msg m(SADB_GET, SADB_SATYPE_ESP);
        m.sa(sa.spi, 0, 0);
        m.address(SADB_EXT_ADDRESS_SRC, sa.src, 0, IPSEC_ULPROTO_ANY);
        m.address(SADB_EXT_ADDRESS_DST, sa.dst, 0, IPSEC_ULPROTO_ANY);
        Reply r;
        if (int e = pk.call(m, &r)) {
            re_snprintf(line, sizeof(line), "  esp spi 0x%08x %s -> %s: %s\n",
                        sa.spi, sa.src.c_str(), sa.dst.c_str(),
                        std::strerror(e));
            res += line;
            continue;
        }
        // Linux counts packets in allocations, KAME SA lookups (about the
        // same: one per packet).
        sadb_lifetime cur;
        std::memset(&cur, 0, sizeof(cur));
        if (const uint8_t* x = r.ext(SADB_EXT_LIFETIME_CURRENT))
            std::memcpy(&cur, x, sizeof(cur));
        re_snprintf(line, sizeof(line),
                    "  esp spi 0x%08x %s -> %s: %u packets, %llu bytes\n",
                    sa.spi, sa.src.c_str(), sa.dst.c_str(),
                    unsigned(cur.sadb_lifetime_allocations),
                    (unsigned long long)cur.sadb_lifetime_bytes);
        res += line;
    }
#if defined(__linux__)
    FILE* f = std::fopen("/proc/net/xfrm_stat", "r");
    if (f) {
        char buf[128];
        std::string nz;
        while (std::fgets(buf, sizeof(buf), f)) {
            char name[64];
            unsigned long v = 0;
            if (std::sscanf(buf, "%63s %lu", name, &v) == 2 && v)
                nz += std::string(" ") + name + "=" + std::to_string(v);
        }
        std::fclose(f);
        res += "  xfrm_stat:" + (nz.empty() ? std::string(" all zero") : nz) +
               "\n";
    }
#endif
    return res;
}

void IpsecSet::forget_shared(const IpsecSet& other) {
    for (size_t i = 0; i < policies_.size();) {
        bool shared = false;
        for (size_t j = 0; j < other.policies_.size(); ++j)
            shared = shared || (policies_[i].sel == other.policies_[j].sel &&
                                policies_[i].dir == other.policies_[j].dir);
        if (shared)
            policies_.erase(policies_.begin() + long(i));
        else
            ++i;
    }
}

// SAs with our reqids, outbound policies whose request has one, and the
// inbound policies that mirror those (ours carry no reqid, and KAME has no
// priority to mark them with).
void IpsecSet::flush_stale() {
    PfKey pk;
    std::string ignored;
    if (!pk.ok(ignored)) return;

    std::vector<Reply> sas;
    pk.dump(SADB_DUMP, SADB_SATYPE_ESP, sas);
    for (size_t i = 0; i < sas.size(); ++i) {
        const uint8_t* s2 = sas[i].ext(SADB_X_EXT_SA2);
        const uint8_t* s = sas[i].ext(SADB_EXT_SA);
        if (!s2 || !s) continue;
        sadb_x_sa2 x;
        sadb_sa sa;
        std::memcpy(&x, s2, sizeof(x));
        std::memcpy(&sa, s, sizeof(sa));
        if (x.sadb_x_sa2_reqid < kReqidBase ||
            x.sadb_x_sa2_reqid >= kReqidBase + kReqidSpan)
            continue;
        std::string src, dst;
        if (address_of(sas[i], SADB_EXT_ADDRESS_SRC, src) &&
            address_of(sas[i], SADB_EXT_ADDRESS_DST, dst))
            delete_sa(pk, host_of(src), host_of(dst), ntohl(sa.sadb_sa_spi));
    }

    struct Pol {
        std::string sel, rsel;  // its selector, and reversed
        uint8_t dir;
        uint32_t id;
        bool ours;
    };
    std::vector<Reply> dump;
    pk.dump(SADB_X_SPDDUMP, SADB_SATYPE_UNSPEC, dump);
    std::vector<Pol> pols;
    std::set<std::string> ours_out;  // reversed selectors of ours, outbound
    for (size_t i = 0; i < dump.size(); ++i) {
        size_t len = 0;
        const uint8_t* x = dump[i].ext(SADB_X_EXT_POLICY, &len);
        std::string src, dst;
        uint8_t proto = 0;
        if (!x || !address_of(dump[i], SADB_EXT_ADDRESS_SRC, src, &proto) ||
            !address_of(dump[i], SADB_EXT_ADDRESS_DST, dst))
            continue;
        sadb_x_policy xp;
        std::memcpy(&xp, x, sizeof(xp));
        Pol p = {selector(proto, src, dst), selector(proto, dst, src),
                 xp.sadb_x_policy_dir, xp.sadb_x_policy_id, false};
        if (len >= sizeof(xp) + sizeof(sadb_x_ipsecrequest)) {
            sadb_x_ipsecrequest r;
            std::memcpy(&r, x + sizeof(xp), sizeof(r));
            p.ours = p.dir == IPSEC_DIR_OUTBOUND &&
                     r.sadb_x_ipsecrequest_mode == IPSEC_MODE_TRANSPORT &&
                     r.sadb_x_ipsecrequest_reqid >= kReqidBase &&
                     r.sadb_x_ipsecrequest_reqid < kReqidBase + kReqidSpan;
            if (p.ours) ours_out.insert(p.rsel);
        }
        pols.push_back(p);
    }
    for (size_t i = 0; i < pols.size(); ++i) {
        const Pol& p = pols[i];
        if (p.ours || (p.dir == IPSEC_DIR_INBOUND && ours_out.count(p.sel)))
            delete_policy(pk, p.dir, p.id);
    }
}

}  // namespace nekoims
