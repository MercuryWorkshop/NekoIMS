// What NekoIMS needs from the Android app (android/app), over JNI. The app
// picks how: the platform's own APIs where the device has them, else the
// modem through ModemManager (android/modem). Implemented in jni.cpp.

#ifndef NEKOIMS_ANDROID_BRIDGE_H
#define NEKOIMS_ANDROID_BRIDGE_H

#include <cstdint>
#include <string>
#include <vector>

struct ua;

namespace nekoims {
namespace android {

// A simcard-server request ("type=imsi", "type=rand-autn&rand=..&autn=..
// &app=isim"), answered with the same JSON the HTTP server sends. false
// (and error) when the app can't, as for an HTTP error.
bool sim_query(const std::string& query, std::string& body,
               std::string& error);

// IMS IPsec SAs on sockets (IpSecManager transport mode), TS 33.203 7.1.
struct IpsecRequest {
    std::string local, remote;   // addresses, no ports
    uint16_t port_c = 0, port_s = 0;          // ours
    uint16_t server_port_c = 0, server_port_s = 0;
    uint32_t spi_c = 0, spi_s = 0;            // ours: inbound at port_c/_s
    uint32_t server_spi_c = 0, server_spi_s = 0;
    std::string alg, ealg;       // as in Security-Server
    std::vector<uint8_t> ck, ik;
    std::vector<int> fds_c, fds_s;  // our sockets bound to port_c/port_s
};
// A handle > 0 for ipsec_remove(), or 0 and why.
int ipsec_install(const IpsecRequest& req, std::string& why);
void ipsec_remove(int handle);
// Applies set handle's SA pair for our client (or server) port to fd, a new
// outgoing TCP socket, before it connects.
bool ipsec_apply(int handle, int fd, bool client_port);
// Whether the platform can install ealg=null.
bool ipsec_null_supported();

// Runs cmd with /system/bin/sh as root through the app's root helper:
// false if there's none (not root mode), else exit (its status) and out
// (its stdout and stderr).
bool root_shell(const std::string& cmd, int& exit, std::string& out);

// From main.cpp, on the libre thread:
void started(struct ua* ua);  // the IMS UA is up, REGISTER about to go out
void registration(bool registered, const std::string& why);
void stopping();              // re_main has returned, ua about to go

}  // namespace android
}  // namespace nekoims

#endif
