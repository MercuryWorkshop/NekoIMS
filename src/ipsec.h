// IMS IPsec for sec-agree (TS 33.203 7, TS 24.229 5.1.1.2.1, RFC 3329).
//
// The P-CSCF picks one of our Security-Client offers in its 401; once the AKA
// gives CK/IK, four transport-mode ESP SAs and their policies go into the
// kernel. There is no IKE: keys come from the AKA, SPIs and ports from the
// headers.
//
// Outside Android the UE uses one port for both port-c and port-s, so libre
// keeps its single SIP socket; the P-CSCF's two ports keep the four SAs
// apart (global policies select on them). On Android the SAs are bound to
// sockets (IpSecManager), and a socket has one outbound SA, so the UE has a
// client port and a server port, each with its own sockets, as in TS 33.203.
//
// Backends (ipsec.cpp includes one):
// - ipsec_linux.cpp, Linux: shells out to `ip xfrm`. Behind an XFRM
//   interface (the ePDG tunnel's ims0), the kernel checks inbound policy for
//   packets that arrive on it with an SA in their secpath in the interface's
//   link netns, by its if_id, where charon's tunnel policy would reject our
//   transport SA. So the inbound policies are mirrored there (assumed to be
//   PID 1's netns, as with strongswan-dialer.py).
// - ipsec_unix.cpp, macOS/iOS and the BSDs (and Linux with
//   NEKOIMS_IPSEC_PFKEY): PF_KEYv2 messages, no XFRM interface support.
// - ipsec_android.cpp, Android: the app applies IpSecManager transport-mode
//   transforms to the SIP sockets of each port (src/android/bridge.h); no
//   root, no global policies. In root mode it can use ipsec_linux.cpp's
//   `ip xfrm` instead, run by the app's root helper (ipsec_set_backend), for
//   kernels whose IpSecManager support is broken (old vendor kernels).
// - ipsec_windows.cpp: none yet.

#ifndef NEKOIMS_IPSEC_H
#define NEKOIMS_IPSEC_H

#include <cstdint>
#include <string>
#include <vector>

#if !defined(_WIN32) && !defined(__linux__) && !defined(NEKOIMS_IPSEC_PFKEY) && \
    !defined(__ANDROID__)
#define NEKOIMS_IPSEC_PFKEY 1
#endif

namespace nekoims {

// One ipsec-3gpp entry of a Security-Client/-Server/-Verify header.
struct SecMech {
    std::string alg;   // hmac-md5-96, hmac-sha-1-96
    std::string ealg;  // aes-cbc, null (absent means null)
    uint32_t spi_c = 0, spi_s = 0;
    uint16_t port_c = 0, port_s = 0;
    double q = 0;
};

// The ipsec-3gpp entries of a header value (comma-separated list).
std::vector<SecMech> parse_security(const std::string& value);

// Highest-q entry we can install, or false. allow_null: ealg=null too.
bool pick_security(const std::vector<SecMech>& offers, SecMech& out,
                   bool allow_null = true);

// Our Security-Client value for spi_c/spi_s on port_c/port_s. allow_null:
// offer ealg=null too (not every platform can install it).
std::string security_client(uint32_t spi_c, uint32_t spi_s, uint16_t port_c,
                            uint16_t port_s, bool allow_null = true);

#if defined(__ANDROID__)
// "auto" (IpSecManager, then `ip xfrm` as root if that fails), "ipsecmanager"
// or "xfrm". Before the first IpsecSet.
void ipsec_set_backend(const std::string& name);
// Whether `ip xfrm` is in use (for ealg=null: the kernel's cipher_null).
bool ipsec_uses_xfrm();
#endif

// The SAs and policies of one registration.
class IpsecSet {
   public:
    IpsecSet() = default;
    ~IpsecSet() { remove(); }
    IpsecSet(const IpsecSet&) = delete;
    IpsecSet& operator=(const IpsecSet&) = delete;

    // local/remote: IP addresses (no port); covers SIP over UDP and TCP.
    // port_c/port_s: our protected client and server ports (equal outside
    // Android), spi_c/spi_s our SPIs for them.
    bool install(const std::string& local, const std::string& remote,
                 uint16_t port_c, uint16_t port_s, uint32_t spi_c,
                 uint32_t spi_s, const SecMech& server,
                 const std::vector<uint8_t>& ck,
                 const std::vector<uint8_t>& ik, std::string& why);
    void remove();
    // Forget policies other also has: it overwrote them (same selectors), so
    // remove() must leave them alone.
    void forget_shared(const IpsecSet& other);
    bool installed() const {
#if defined(__ANDROID__)
        return handle_ != 0 || !policies_.empty() || !reqids_.empty();
#elif defined(NEKOIMS_IPSEC_PFKEY)
        return !policies_.empty() || !sas_.empty();
#else
        return !policies_.empty() || !reqids_.empty();
#endif
    }

    // Per-SA packet/byte/error counters and the kernel's non-zero XFRM
    // error counters, for the log when the network goes quiet.
    std::string stats() const;

    // Leftovers of a previous run (our reqid range) in this netns.
    static void flush_stale();

   private:
#if defined(__ANDROID__)
    int handle_ = 0;  // the app's transforms, see src/android/bridge.h
    bool ipsecmanager_install(const std::string& local,
                              const std::string& remote, uint16_t port_c,
                              uint16_t port_s, uint32_t spi_c, uint32_t spi_s,
                              const SecMech& server,
                              const std::vector<uint8_t>& ck,
                              const std::vector<uint8_t>& ik, std::string& why);
    // ipsec_linux.cpp's, under these names on Android.
    bool xfrm_install(const std::string& local, const std::string& remote,
                      uint16_t port_c, uint16_t port_s, uint32_t spi_c,
                      uint32_t spi_s, const SecMech& server,
                      const std::vector<uint8_t>& ck,
                      const std::vector<uint8_t>& ik, std::string& why);
    void xfrm_remove();
    void xfrm_forget_shared(const IpsecSet& other);
    std::string xfrm_stats() const;
    static void xfrm_flush_stale();
    std::vector<uint32_t> reqids_;
    std::vector<std::string> policies_;
    std::vector<std::string> link_policies_;
#elif defined(NEKOIMS_IPSEC_PFKEY)
    struct SaRef {
        std::string src, dst;
        uint32_t spi;
    };
    struct PolicyRef {
        std::string sel;  // proto, addresses and ports, for forget_shared
        uint8_t dir;
        uint32_t id;  // the kernel's, for SADB_X_SPDDELETE2
    };
    std::vector<SaRef> sas_;
    std::vector<PolicyRef> policies_;
#else
    std::vector<uint32_t> reqids_;
    std::vector<std::string> policies_;  // "ip xfrm policy delete" args
    std::vector<std::string> link_policies_;  // same, in the link netns
#endif
};

}  // namespace nekoims

#endif
