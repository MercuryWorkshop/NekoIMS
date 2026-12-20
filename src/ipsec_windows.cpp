// Windows implementation of IpsecSet, included by ipsec.cpp. Not built on
// its own.
//
// Transport-mode ESP SAs through the Windows Filtering Platform, keyed by
// hand like strongSwan's kernel-wfp plugin does (no IKE: keys come from the
// AKA, SPIs and ports from the Security-* headers, see ipsec.h).
//
// WFP pairs SAs in "SA contexts": one inbound and one outbound SA, tied to
// an outbound and an inbound IPsec transport filter. TS 33.203 7.1 gives the
// UE four SAs, so a set is two contexts:
//
//   context S: out u:port -> p:port_s  SPI p.spi_s,  in p:port_s -> u  SPI spi_c
//   context C: out u:port -> p:port_c  SPI p.spi_c,  in p:*      -> u  SPI spi_s
//
// The filters select on addresses and ports without a protocol condition,
// so SIP over UDP and TCP both go through the SAs (RFC 3261 18.1.1).
//
// Inbound, the P-CSCF picks the SA by our port alone (ours are all the
// same) and sends everything, responses from port-s included, on the SA for
// our spi-s (see ipsec_linux.cpp). So context C's inbound filter takes any
// P-CSCF port and outweighs context S's, which only exists because WFP needs
// an inbound filter to set an SPI on.
//
// IPsecSaContext* calls are refused from a dynamic WFP session
// (FWP_E_DYNAMIC_SESSION_IN_PROGRESS), so the session is a plain one, as in
// strongSwan. Our filters carry a provider of our own instead, which
// flush_stale() uses to find what a previous run left behind.
//
// Needs Administrator (start.ps1 already elevates) and the Base Filtering
// Engine service (BFE, on by default).

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <rpc.h>
#include <fwpmu.h>

#include <cstring>
#include <sstream>

#ifdef _MSC_VER
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

// Transform and algorithm ids by their Windows SDK values: MinGW numbers
// some of these enums from 0 instead of 1 and lacks the *_TRANSFORM_ID_*
// initializers (see strongSwan's kernel_wfp_compat.h).
#define NEKOIMS_TRANSFORM_ESP_AUTH ((IPSEC_TRANSFORM_TYPE)2)
#define NEKOIMS_TRANSFORM_ESP_AUTH_AND_CIPHER ((IPSEC_TRANSFORM_TYPE)4)
#define NEKOIMS_AUTH_MD5 ((IPSEC_AUTH_TYPE)0)            // IPSEC_AUTH_MD5
#define NEKOIMS_AUTH_SHA_1 ((IPSEC_AUTH_TYPE)1)          // IPSEC_AUTH_SHA_1
#define NEKOIMS_AUTH_CONFIG_HMAC_MD5_96 ((IPSEC_AUTH_CONFIG)0)
#define NEKOIMS_AUTH_CONFIG_HMAC_SHA_1_96 ((IPSEC_AUTH_CONFIG)1)
#define NEKOIMS_CIPHER_AES_128 ((IPSEC_CIPHER_TYPE)3)    // IPSEC_CIPHER_TYPE_AES_128
#define NEKOIMS_CIPHER_CONFIG_CBC_AES_128 ((IPSEC_CIPHER_CONFIG)3)

namespace nekoims {

namespace {

// SA lifetimes. IPsecSaContextAdd*0 answers FWP_E_OUT_OF_BOUNDS
// (0x80320028) when one is outside what Windows allows, and the limits
// aren't documented for manual SAs; Windows Firewall's own quick-mode
// settings take 5-2880 minutes and 20480-2147483647 KB. Tried in order on
// that error, the first one accepted is kept for later SAs. A REGISTER that
// answers a new challenge installs a new set before the shortest expires.
struct Lifetime {
    UINT32 seconds, kilobytes, packets;
};
const Lifetime kLifetimes[] = {
    {28800, 2147483647u, 0},            // 8 h, accepted by Windows 11
    {172800, 2147483647u, 0},           // 48 h: refused there
    {172800, 2147483647u, 2147483647u},
    {172800, 2147483647u, 0xFFFFFFFFu},
    {3600, 100000, 0},                  // Windows' quick-mode defaults
    {3600, 100000, 0xFFFFFFFFu},
};
size_t g_lifetime = 0;
const DWORD kErrOutOfBounds = 0x80320028;  // FWP_E_OUT_OF_BOUNDS

// Byte order of IPv6 addresses in IPSEC_TRAFFIC1. Filter conditions take
// them in network order; strongSwan's kernel-wfp reverses all 16 bytes for
// IPSEC_TRAFFIC (host2address6), which Windows 11 refuses at
// IPsecSaContextSetSpi0 (FWP_E_INVALID_PARAMETER) when the result doesn't
// match the inbound filter. Network order first, the other on that error;
// whichever works is kept.
bool g_reverse_v6 = false;
const DWORD kErrInvalidParameter = 0x80320035;  // FWP_E_INVALID_PARAMETER

// WFP GUIDs, by value: MinGW's headers lack them and MSVC's only declare
// them (values from strongSwan's kernel_wfp_compat.c, i.e. the Windows SDK).
const GUID kCondLocalAddr = {
    0xd9ee00de, 0xc1ef, 0x4617, {0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}};
const GUID kCondRemoteAddr = {
    0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
const GUID kCondLocalPort = {
    0x0c1ba1af, 0x5765, 0x453f, {0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}};
const GUID kCondRemotePort = {
    0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
const GUID kLayerInTransportV4 = {
    0x5926dfc8, 0xe3cf, 0x4426, {0xa2, 0x83, 0xdc, 0x39, 0x3f, 0x5d, 0x0f, 0x9d}};
const GUID kLayerInTransportV6 = {
    0x634a869f, 0xfc23, 0x4b90, {0xb0, 0xc1, 0xbf, 0x62, 0x0a, 0x36, 0xae, 0x6f}};
const GUID kLayerOutTransportV4 = {
    0x09e61aea, 0xd214, 0x46e2, {0x9b, 0x21, 0xb2, 0x6b, 0x0b, 0x2f, 0x28, 0xc8}};
const GUID kLayerOutTransportV6 = {
    0xe1735bde, 0x013f, 0x4655, {0xb3, 0x51, 0xa4, 0x9e, 0x15, 0x76, 0x2d, 0xf0}};
const GUID kCalloutInTransportV4 = {
    0x5132900d, 0x5e84, 0x4b5f, {0x80, 0xe4, 0x01, 0x74, 0x1e, 0x81, 0xff, 0x10}};
const GUID kCalloutInTransportV6 = {
    0x49d3ac92, 0x2a6c, 0x4dcf, {0x95, 0x5f, 0x1c, 0x3b, 0xe0, 0x09, 0xdd, 0x99}};
const GUID kCalloutOutTransportV4 = {
    0x4b46bf0a, 0x4523, 0x4e57, {0xaa, 0x38, 0xa8, 0x79, 0x87, 0xc9, 0x10, 0xd9}};
const GUID kCalloutOutTransportV6 = {
    0x38d87722, 0xad83, 0x4f11, {0xa9, 0x1f, 0xdf, 0x0f, 0xb0, 0x77, 0x22, 0x5b}};

// IPSEC_SA_BUNDLE_FLAG_ASSUME_UDP_CONTEXT_OUTBOUND
const UINT32 kAssumeUdpContextOutbound = 1u << 11;
const DWORD kErrAlreadyExists = 0x80320009;  // FWP_E_ALREADY_EXISTS

// Our WFP provider ("NekoIMS sec-agree"), not persistent.
GUID kProvider = {
    0x4e4b494d, 0x5365, 0x6341, {0x9a, 0x67, 0x72, 0x65, 0x65, 0x33, 0x32, 0x39}};

HANDLE g_engine = NULL;
UINT64 g_weight = 0;  // FWPM_FILTER0 takes the 64-bit weight by pointer

std::string werr(DWORD res) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%08lx", (unsigned long)res);
    return buf;
}

// Opens the shared session and registers our provider, once.
bool engine(std::string& why) {
    if (g_engine) return true;
    FWPM_SESSION0 session;
    std::memset(&session, 0, sizeof(session));
    session.displayData.name = const_cast<wchar_t*>(L"NekoIMS sec-agree");
    session.displayData.description =
        const_cast<wchar_t*>(L"NekoIMS IMS IPsec (TS 33.203)");
    DWORD res =
        FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_engine);
    if (res != ERROR_SUCCESS) {
        g_engine = NULL;
        why = "FwpmEngineOpen0 failed: " + werr(res) +
              " (Administrator and the BFE service are needed)";
        return false;
    }
    FWPM_PROVIDER0 provider;
    std::memset(&provider, 0, sizeof(provider));
    provider.providerKey = kProvider;
    provider.displayData.name = const_cast<wchar_t*>(L"NekoIMS sec-agree");
    res = FwpmProviderAdd0(g_engine, &provider, NULL);
    if (res != ERROR_SUCCESS && res != kErrAlreadyExists) {
        why = "FwpmProviderAdd0 failed: " + werr(res);
        FwpmEngineClose0(g_engine);
        g_engine = NULL;
        return false;
    }
    return true;
}

struct Addr {
    bool v6 = false;
    UINT32 v4 = 0;    // host order, as WFP wants it
    UINT8 v6b[16];    // network order
};

bool parse_addr(const std::string& s, Addr& a) {
    in6_addr a6;
    in_addr a4;
    if (inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
        a.v6 = true;
        std::memcpy(a.v6b, &a6, 16);
        return true;
    }
    if (inet_pton(AF_INET, s.c_str(), &a4) == 1) {
        a.v6 = false;
        a.v4 = ntohl(a4.s_addr);
        return true;
    }
    return false;
}

void traffic_addr(const Addr& a, UINT8 out[16], UINT32& out4) {
    if (!a.v6) {
        out4 = a.v4;
        return;
    }
    for (int i = 0; i < 16; ++i)
        out[i] = g_reverse_v6 ? a.v6b[15 - i] : a.v6b[i];
}

// One IPsec transport filter: local/remote address, our port, and the
// P-CSCF's port unless rport is 0 (any).
// With rport 0 and a non-zero not_rport, every P-CSCF port but that one:
// two port ranges, which WFP ORs since they share a field.
bool add_filter(const Addr& local, const Addr& remote, uint16_t lport,
                uint16_t rport, bool inbound, UINT8 weight, UINT64& id,
                std::string& why, uint16_t not_rport = 0) {
    FWP_BYTE_ARRAY16 l6, r6;
    FWP_RANGE0 ranges[2];
    FWPM_FILTER_CONDITION0 conds[5];
    std::memset(conds, 0, sizeof(conds));
    UINT32 n = 0;

    conds[n].fieldKey = kCondLocalAddr;
    conds[n].matchType = FWP_MATCH_EQUAL;
    if (local.v6) {
        std::memcpy(l6.byteArray16, local.v6b, 16);
        conds[n].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        conds[n].conditionValue.byteArray16 = &l6;
    } else {
        conds[n].conditionValue.type = FWP_UINT32;
        conds[n].conditionValue.uint32 = local.v4;
    }
    ++n;

    conds[n].fieldKey = kCondRemoteAddr;
    conds[n].matchType = FWP_MATCH_EQUAL;
    if (remote.v6) {
        std::memcpy(r6.byteArray16, remote.v6b, 16);
        conds[n].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        conds[n].conditionValue.byteArray16 = &r6;
    } else {
        conds[n].conditionValue.type = FWP_UINT32;
        conds[n].conditionValue.uint32 = remote.v4;
    }
    ++n;

    conds[n].fieldKey = kCondLocalPort;
    conds[n].matchType = FWP_MATCH_EQUAL;
    conds[n].conditionValue.type = FWP_UINT16;
    conds[n].conditionValue.uint16 = lport;
    ++n;

    if (rport) {
        conds[n].fieldKey = kCondRemotePort;
        conds[n].matchType = FWP_MATCH_EQUAL;
        conds[n].conditionValue.type = FWP_UINT16;
        conds[n].conditionValue.uint16 = rport;
        ++n;
    } else if (not_rport) {
        std::memset(ranges, 0, sizeof(ranges));
        const uint16_t lo[2] = {1, uint16_t(not_rport + 1)};
        const uint16_t hi[2] = {uint16_t(not_rport - 1), 65535};
        for (int k = 0; k < 2; ++k) {
            if (lo[k] > hi[k] || (k == 1 && not_rport == 65535)) continue;
            ranges[k].valueLow.type = FWP_UINT16;
            ranges[k].valueLow.uint16 = lo[k];
            ranges[k].valueHigh.type = FWP_UINT16;
            ranges[k].valueHigh.uint16 = hi[k];
            conds[n].fieldKey = kCondRemotePort;
            conds[n].matchType = FWP_MATCH_RANGE;
            conds[n].conditionValue.type = FWP_RANGE_TYPE;
            conds[n].conditionValue.rangeValue = &ranges[k];
            ++n;
        }
    }

    FWPM_FILTER0 filter;
    std::memset(&filter, 0, sizeof(filter));
    filter.displayData.name = const_cast<wchar_t*>(
        inbound ? L"NekoIMS sec-agree in" : L"NekoIMS sec-agree out");
    filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filter.providerKey = &kProvider;
    if (local.v6) {
        filter.layerKey = inbound ? kLayerInTransportV6
                                  : kLayerOutTransportV6;
        filter.action.calloutKey = inbound
                                       ? kCalloutInTransportV6
                                       : kCalloutOutTransportV6;
    } else {
        filter.layerKey = inbound ? kLayerInTransportV4
                                  : kLayerOutTransportV4;
        filter.action.calloutKey = inbound
                                       ? kCalloutInTransportV4
                                       : kCalloutOutTransportV4;
    }
    // An exact 64-bit weight that grows with every filter we add, even
    // across runs: leftovers a cleanup missed (same conditions) never take
    // precedence over the filters of the SAs being installed.
    static UINT64 seq = 0;
    if (!seq) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        seq = ((UINT64(ft.dwHighDateTime) << 32) | ft.dwLowDateTime) /
              10000;  // ms since 1601, far below the top of the range
    }
    g_weight = ++seq;
    filter.weight.type = FWP_UINT64;
    filter.weight.uint64 = &g_weight;
    (void)weight;
    filter.numFilterConditions = n;
    filter.filterCondition = conds;

    const DWORD res = FwpmFilterAdd0(g_engine, &filter, NULL, &id);
    if (res != ERROR_SUCCESS) {
        why = std::string("FwpmFilterAdd0 (") + (inbound ? "in" : "out") +
              ") failed: " + werr(res);
        return false;
    }
    return true;
}

// One inbound or outbound SA of a context.
bool add_sa(UINT64 ctx, bool inbound, uint32_t spi, FWP_IP_VERSION ver,
            const SecMech& m, const std::vector<uint8_t>& ikey,
            const std::vector<uint8_t>& ck, std::string& why) {
    IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0 keys;
    std::memset(&keys, 0, sizeof(keys));
    const bool sha1 = m.alg == "hmac-sha-1-96";
    keys.saAuthInformation.authTransform.authTransformId.authType =
        sha1 ? NEKOIMS_AUTH_SHA_1 : NEKOIMS_AUTH_MD5;
    keys.saAuthInformation.authTransform.authTransformId.authConfig =
        sha1 ? NEKOIMS_AUTH_CONFIG_HMAC_SHA_1_96
             : NEKOIMS_AUTH_CONFIG_HMAC_MD5_96;
    keys.saAuthInformation.authKey.size = UINT32(ikey.size());
    keys.saAuthInformation.authKey.data = const_cast<UINT8*>(ikey.data());

    IPSEC_SA0 sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.spi = spi;
    if (m.ealg == "aes-cbc") {
        keys.saCipherInformation.cipherTransform.cipherTransformId
            .cipherType = NEKOIMS_CIPHER_AES_128;
        keys.saCipherInformation.cipherTransform.cipherTransformId
            .cipherConfig = NEKOIMS_CIPHER_CONFIG_CBC_AES_128;
        keys.saCipherInformation.cipherKey.size = UINT32(ck.size());
        keys.saCipherInformation.cipherKey.data = const_cast<UINT8*>(ck.data());
        sa.saTransformType = NEKOIMS_TRANSFORM_ESP_AUTH_AND_CIPHER;
        sa.espAuthAndCipherInformation = &keys;
    } else {
        sa.saTransformType = NEKOIMS_TRANSFORM_ESP_AUTH;
        sa.espAuthInformation = &keys.saAuthInformation;
    }

    const size_t n = sizeof(kLifetimes) / sizeof(kLifetimes[0]);
    DWORD res = ERROR_SUCCESS;
    for (; g_lifetime < n; ++g_lifetime) {
        const Lifetime& lt = kLifetimes[g_lifetime];
        IPSEC_SA_BUNDLE0 bundle;
        std::memset(&bundle, 0, sizeof(bundle));
        bundle.lifetime.lifetimeSeconds = lt.seconds;
        bundle.lifetime.lifetimeKilobytes = lt.kilobytes;
        bundle.lifetime.lifetimePackets = lt.packets;
        bundle.numSAs = 1;
        bundle.saList = &sa;
        bundle.ipVersion = ver;

        if (inbound) {
            res = IPsecSaContextAddInbound0(g_engine, ctx, &bundle);
        } else {
            bundle.flags |= kAssumeUdpContextOutbound;
            res = IPsecSaContextAddOutbound0(g_engine, ctx, &bundle);
        }
        if (res != kErrOutOfBounds) break;
        info("ipsec: lifetime %u s / %u KB / %u packets out of bounds\n",
             lt.seconds, lt.kilobytes, lt.packets);
    }
    if (g_lifetime == n) g_lifetime = n - 1;  // keep the last for the error
    if (res == ERROR_SUCCESS && g_lifetime)
        info("ipsec: SA lifetime %u s / %u KB / %u packets accepted\n",
             kLifetimes[g_lifetime].seconds, kLifetimes[g_lifetime].kilobytes,
             kLifetimes[g_lifetime].packets);
    if (res != ERROR_SUCCESS) {
        char s[16];
        std::snprintf(s, sizeof(s), "0x%08x", spi);
        why = std::string(inbound ? "IPsecSaContextAddInbound0"
                                  : "IPsecSaContextAddOutbound0") +
              " (SPI " + s + ") failed: " + werr(res);
        return false;
    }
    return true;
}

// Ids are kept in policies_ as "f:<filter id>" / "s:<SA context id>", so
// ipsec.h stays the same on every platform.
// After a refused SetSpi: how many filters of ours and SA contexts exist,
// to tell leftovers from a refusal of this set alone.
void log_wfp_state() {
    unsigned ours = 0, ctxs = 0, ctxs_ours = 0;
    HANDLE h = NULL;
    if (FwpmFilterCreateEnumHandle0(g_engine, NULL, &h) == ERROR_SUCCESS) {
        for (;;) {
            FWPM_FILTER0** f = NULL;
            UINT32 n = 0;
            if (FwpmFilterEnum0(g_engine, h, 64, &f, &n) != ERROR_SUCCESS ||
                !n) {
                if (f) FwpmFreeMemory0(reinterpret_cast<void**>(&f));
                break;
            }
            for (UINT32 i = 0; i < n; ++i)
                if (f[i]->providerKey &&
                    IsEqualGUID(*f[i]->providerKey, kProvider))
                    ++ours;
            FwpmFreeMemory0(reinterpret_cast<void**>(&f));
        }
        FwpmFilterDestroyEnumHandle0(g_engine, h);
    }
    h = NULL;
    if (IPsecSaContextCreateEnumHandle0(g_engine, NULL, &h) == ERROR_SUCCESS) {
        for (;;) {
            IPSEC_SA_CONTEXT1** c = NULL;
            UINT32 n = 0;
            if (IPsecSaContextEnum1(g_engine, h, 64, &c, &n) != ERROR_SUCCESS ||
                !n) {
                if (c) FwpmFreeMemory0(reinterpret_cast<void**>(&c));
                break;
            }
            for (UINT32 i = 0; i < n; ++i) {
                ++ctxs;
                const IPSEC_SA_DETAILS1* d[2] = {c[i]->inboundSa,
                                                 c[i]->outboundSa};
                for (int k = 0; k < 2; ++k)
                    if (d[k] && d[k]->transportFilter &&
                        d[k]->transportFilter->providerKey &&
                        IsEqualGUID(*d[k]->transportFilter->providerKey,
                                    kProvider)) {
                        ++ctxs_ours;
                        break;
                    }
            }
            FwpmFreeMemory0(reinterpret_cast<void**>(&c));
        }
        IPsecSaContextDestroyEnumHandle0(g_engine, h);
    }
    info("ipsec: WFP now has %u filter(s) of ours, %u SA context(s) "
         "(%u with SAs on our filters)\n", ours, ctxs, ctxs_ours);
}

std::string tag(char kind, UINT64 id) {
    std::ostringstream o;
    o << kind << ':' << id;
    return o.str();
}

}  // namespace

bool IpsecSet::install(const std::string& local, const std::string& remote,
                       uint16_t port, uint32_t spi_c, uint32_t spi_s,
                       const SecMech& server, const std::vector<uint8_t>& ck,
                       const std::vector<uint8_t>& ik, std::string& why) {
    remove();

    if (ik.size() != 16 || (server.ealg == "aes-cbc" && ck.size() != 16)) {
        why = "AKA gave no 128-bit CK/IK";
        return false;
    }
    Addr l, r;
    if (!parse_addr(local, l) || !parse_addr(remote, r) || l.v6 != r.v6) {
        why = "cannot parse " + local + " / " + remote;
        return false;
    }
    if (!engine(why)) return false;

    // TS 33.203 Annex I: hmac-sha-1-96 takes IK || 32 zero bits.
    std::vector<uint8_t> ikey(ik);
    if (server.alg == "hmac-sha-1-96") ikey.resize(20, 0);

    struct Ctx {
        uint16_t rport;    // P-CSCF port, outbound
        uint16_t in_rport; // P-CSCF port, inbound filter (0: any)
        uint32_t spi_out;  // the P-CSCF's
        uint32_t spi_in;   // ours
        UINT8 in_weight;
        uint16_t in_not_rport;  // with in_rport 0: every port but this one
    };
    // The inbound filters must not overlap: the P-CSCF's requests come from
    // any port but port-s, its responses from port-s. Overlapping ones made
    // SetSpi fail now and then for the second context.
    const Ctx ctxs[2] = {
        {server.port_s, server.port_s, server.spi_s, spi_c, 10, 0},
        {server.port_c, 0, server.spi_c, spi_s, 10, server.port_s},
    };
    const FWP_IP_VERSION ver = l.v6 ? FWP_IP_VERSION_V6 : FWP_IP_VERSION_V4;

    for (size_t i = 0; i < 2; ++i) {
        const Ctx& c = ctxs[i];
        UINT64 out_id = 0, in_id = 0, sa_id = 0;

        if (!add_filter(l, r, port, c.rport, false, 10, out_id, why)) {
            remove();
            return false;
        }
        policies_.push_back(tag('f', out_id));
        if (!add_filter(l, r, port, c.in_rport, true, c.in_weight, in_id,
                        why, c.in_not_rport)) {
            remove();
            return false;
        }
        policies_.push_back(tag('f', in_id));

        // SA context and inbound SPI, in either IPv6 byte order (see
        // g_reverse_v6): both only fail on the order at SetSpi.
        DWORD res = ERROR_SUCCESS;
        const bool order_before = g_reverse_v6;
        const int orders = l.v6 ? 2 : 1;
        for (int attempt = 0; attempt < orders; ++attempt) {
            IPSEC_TRAFFIC1 traffic;
            std::memset(&traffic, 0, sizeof(traffic));
            traffic.ipVersion = ver;
            traffic.trafficType = IPSEC_TRAFFIC_TYPE_TRANSPORT;
            traffic.ipsecFilterId = out_id;
            traffic_addr(l, traffic.localV6Address, traffic.localV4Address);
            traffic_addr(r, traffic.remoteV6Address, traffic.remoteV4Address);

            sa_id = 0;
            res = IPsecSaContextCreate1(g_engine, &traffic, NULL, NULL,
                                        &sa_id);
            if (res != ERROR_SUCCESS) {
                why = "IPsecSaContextCreate1 failed: " + werr(res);
                remove();
                return false;
            }

            IPSEC_GETSPI1 getspi;
            std::memset(&getspi, 0, sizeof(getspi));
            getspi.inboundIpsecTraffic = traffic;
            getspi.inboundIpsecTraffic.ipsecFilterId = in_id;
            getspi.ipVersion = ver;
            res = IPsecSaContextSetSpi0(g_engine, sa_id, &getspi, c.spi_in);
            // Also refused now and then right after the filters were added
            for (int tries = 1; res == kErrInvalidParameter && tries < 4;
                 ++tries) {
                Sleep(100 * tries);
                res = IPsecSaContextSetSpi0(g_engine, sa_id, &getspi,
                                            c.spi_in);
                if (res == ERROR_SUCCESS)
                    info("ipsec: SetSpi accepted on try %d\n", tries + 1);
            }
            if (res == ERROR_SUCCESS) break;

            IPsecSaContextDeleteById0(g_engine, sa_id);
            sa_id = 0;
            if (res != kErrInvalidParameter || attempt + 1 == orders) break;
            g_reverse_v6 = !g_reverse_v6;
            info("ipsec: SetSpi refused the IPv6 byte order, trying %s\n",
                 g_reverse_v6 ? "reversed" : "network order");
        }
        if (res != ERROR_SUCCESS) {
            // Neither order: not an order problem, keep the earlier guess
            g_reverse_v6 = order_before;
            log_wfp_state();
            char s[16];
            std::snprintf(s, sizeof(s), "0x%08x", c.spi_in);
            why = std::string("IPsecSaContextSetSpi0 (") + s +
                  ") failed: " + werr(res);
            remove();
            return false;
        }
        policies_.push_back(tag('s', sa_id));

        if (!add_sa(sa_id, true, c.spi_in, ver, server, ikey, ck, why) ||
            !add_sa(sa_id, false, c.spi_out, ver, server, ikey, ck, why)) {
            remove();
            return false;
        }
    }

    info("ipsec: WFP SAs up, %s/%s, %s:%u <-> %s:%u/%u, SPIs out "
         "0x%08x/0x%08x in 0x%08x/0x%08x\n",
         server.alg.c_str(), server.ealg.c_str(), local.c_str(), port,
         remote.c_str(), server.port_s, server.port_c, server.spi_s,
         server.spi_c, spi_c, spi_s);
    remember(local, remote, port, spi_c, spi_s, server, ck, ik);
    return true;
}

// What add_sa got accepted (before any SA: the first one it will try).
uint32_t IpsecSet::lifetime() { return kLifetimes[g_lifetime].seconds; }

void IpsecSet::remove() {
    if (g_engine) {
        // SA contexts first, then the filters they hang off.
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t i = 0; i < policies_.size(); ++i) {
                const std::string& p = policies_[i];
                if (p.size() < 3 || p[0] != (pass ? 'f' : 's')) continue;
                const UINT64 id = std::strtoull(p.c_str() + 2, NULL, 10);
                if (pass)
                    FwpmFilterDeleteById0(g_engine, id);
                else
                    IPsecSaContextDeleteById0(g_engine, id);
            }
        }
    }
    policies_.clear();
    link_policies_.clear();
    reqids_.clear();
}

std::string IpsecSet::stats() const {
    if (!g_engine) return std::string();
    std::string res;
    for (size_t i = 0; i < policies_.size(); ++i) {
        const std::string& p = policies_[i];
        if (p.size() < 3 || p[0] != 's') continue;
        IPSEC_SA_CONTEXT1* ctx = NULL;
        const UINT64 id = std::strtoull(p.c_str() + 2, NULL, 10);
        if (IPsecSaContextGetById1(g_engine, id, &ctx) != ERROR_SUCCESS ||
            !ctx)
            continue;
        char line[128];
        const UINT32 in = ctx->inboundSa && ctx->inboundSa->saBundle.numSAs
                              ? ctx->inboundSa->saBundle.saList[0].spi
                              : 0;
        const UINT32 out = ctx->outboundSa && ctx->outboundSa->saBundle.numSAs
                               ? ctx->outboundSa->saBundle.saList[0].spi
                               : 0;
        std::snprintf(line, sizeof(line),
                      "  SA context %llu: in 0x%08x out 0x%08x\n",
                      (unsigned long long)id, in, out);
        res += line;
        FwpmFreeMemory0(reinterpret_cast<void**>(&ctx));
    }
    // System-wide counters: WFP has no per-SA packet counts.
    IPSEC_STATISTICS0 st;
    std::memset(&st, 0, sizeof(st));
    if (IPsecGetStatistics0(g_engine, &st) == ERROR_SUCCESS) {
        char line[384];
        const IPSEC_ESP_DROP_PACKET_STATISTICS0& d = st.espDropPacketStatistics;
        std::snprintf(
            line, sizeof(line),
            "  esp drops: bad spi %u, decrypt %u, auth %u, replay %u, "
            "sa not ready %u\n"
            "  bytes: in %llu (transport %llu), out %llu (transport %llu)\n",
            d.invalidSpisOnInbound, d.decryptionFailuresOnInbound,
            d.authenticationFailuresOnInbound, d.replayCheckFailuresOnInbound,
            d.saNotInitializedOnInbound,
            (unsigned long long)st.inboundTrafficStatistics.authenticatedESPByteCount,
            (unsigned long long)st.inboundTrafficStatistics.transportByteCount,
            (unsigned long long)st.outboundTrafficStatistics.authenticatedESPByteCount,
            (unsigned long long)st.outboundTrafficStatistics.transportByteCount);
        res += line;
    }
    return res;
}

// Every set has its own filters and contexts here (no overwriting like
// `ip xfrm policy update`), so there is nothing shared to forget.
void IpsecSet::forget_shared(const IpsecSet&) {}

// Leftovers of a run that died before remove(): our provider's filters, and
// the SA contexts built on them (those first, a filter in use won't go).
void IpsecSet::flush_stale() {
    std::string why;
    if (!engine(why)) return;

    std::vector<UINT64> stale;
    HANDLE h = NULL;
    if (FwpmFilterCreateEnumHandle0(g_engine, NULL, &h) == ERROR_SUCCESS) {
        for (;;) {
            FWPM_FILTER0** f = NULL;
            UINT32 n = 0;
            if (FwpmFilterEnum0(g_engine, h, 64, &f, &n) != ERROR_SUCCESS ||
                !n) {
                if (f) FwpmFreeMemory0(reinterpret_cast<void**>(&f));
                break;
            }
            for (UINT32 i = 0; i < n; ++i)
                if (f[i]->providerKey &&
                    IsEqualGUID(*f[i]->providerKey, kProvider))
                    stale.push_back(f[i]->filterId);
            FwpmFreeMemory0(reinterpret_cast<void**>(&f));
        }
        FwpmFilterDestroyEnumHandle0(g_engine, h);
    }
    std::vector<UINT64> ctxs;
    h = NULL;
    if (IPsecSaContextCreateEnumHandle0(g_engine, NULL, &h) == ERROR_SUCCESS) {
        for (;;) {
            IPSEC_SA_CONTEXT1** c = NULL;
            UINT32 n = 0;
            if (IPsecSaContextEnum1(g_engine, h, 64, &c, &n) != ERROR_SUCCESS ||
                !n) {
                if (c) FwpmFreeMemory0(reinterpret_cast<void**>(&c));
                break;
            }
            for (UINT32 i = 0; i < n; ++i) {
                const IPSEC_SA_DETAILS1* d[2] = {c[i]->inboundSa,
                                                 c[i]->outboundSa};
                bool ours = false;
                for (int k = 0; k < 2 && !ours; ++k) {
                    if (!d[k] || !d[k]->transportFilter) continue;
                    const FWPM_FILTER0* tf = d[k]->transportFilter;
                    ours = tf->providerKey &&
                           IsEqualGUID(*tf->providerKey, kProvider);
                    for (size_t j = 0; j < stale.size() && !ours; ++j)
                        ours = stale[j] == tf->filterId;
                }
                if (ours) ctxs.push_back(c[i]->saContextId);
            }
            FwpmFreeMemory0(reinterpret_cast<void**>(&c));
        }
        IPsecSaContextDestroyEnumHandle0(g_engine, h);
    }
    if (stale.empty() && ctxs.empty()) return;
    unsigned bad = 0;
    DWORD last = ERROR_SUCCESS;
    for (size_t i = 0; i < ctxs.size(); ++i) {
        const DWORD r = IPsecSaContextDeleteById0(g_engine, ctxs[i]);
        if (r != ERROR_SUCCESS) ++bad, last = r;
    }
    for (size_t i = 0; i < stale.size(); ++i) {
        const DWORD r = FwpmFilterDeleteById0(g_engine, stale[i]);
        if (r != ERROR_SUCCESS) ++bad, last = r;
    }
    info("ipsec: removed %u stale WFP filter(s), %u SA context(s)\n",
         unsigned(stale.size()), unsigned(ctxs.size()));
    if (bad)
        warning("ipsec: %u stale WFP object(s) could not be removed (%s)\n",
                bad, werr(last).c_str());
}

// After a failed install: a new WFP session (a stuck one would fail every
// retry), the byte order guess back to network order, then the leftovers.
void IpsecSet::reset() {
    if (g_engine) {
        FwpmEngineClose0(g_engine);
        g_engine = NULL;
    }
    g_reverse_v6 = false;
    flush_stale();
}

}  // namespace nekoims
