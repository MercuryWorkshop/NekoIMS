// JNI glue between libnekoims.so and the Android app (android/app,
// org.nekoims.android.Native): runs nekoims_main() on the app's thread,
// call control from the app (under re_thread_enter()), and the bridge.h
// calls into the app (SIM, IPsec, events).
//
// Calls into Java happen on the libre thread or an AKA worker; the app must
// not call back into native code synchronously from them (it posts).

#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <string>
#include <vector>

#include <re.h>
#include <baresip.h>
#include <cstdio>
#include <ctime>
#include <mutex>

#include <cstdlib>

#include "android/bridge.h"

int nekoims_main(int argc, char* argv[]);
void nekoims_request_stop();

namespace {

const char kTag[] = "nekoims";
const char kNativeClass[] = "org/nekoims/android/Native";

JavaVM* g_vm = nullptr;
jclass g_native = nullptr;  // global ref
jmethodID g_sim_query, g_ipsec_install, g_ipsec_remove, g_ipsec_apply, g_ipsec_null,
    g_root_shell,
    g_on_registration, g_on_call, g_on_started, g_on_stopped;

std::atomic<bool> g_running(false);  // nekoims_main() on some thread
std::atomic<bool> g_ready(false);    // libre up and the UA there
struct ua* g_ua = nullptr;  // libre thread only

// The calling thread's JNIEnv, attaching it (and detaching at its exit).
pthread_key_t g_detach_key;

void detach_thread(void*) {
    if (g_vm) g_vm->DetachCurrentThread();
}

JNIEnv* env() {
    JNIEnv* e = nullptr;
    if (g_vm->GetEnv(reinterpret_cast<void**>(&e), JNI_VERSION_1_6) == JNI_OK)
        return e;
    if (g_vm->AttachCurrentThread(&e, nullptr) != JNI_OK) return nullptr;
    pthread_setspecific(g_detach_key, e);
    return e;
}

// Logs and clears a pending Java exception; true if there was one.
bool java_failed(JNIEnv* e, const char* what) {
    if (!e->ExceptionCheck()) return false;
    jthrowable t = e->ExceptionOccurred();
    e->ExceptionClear();
    __android_log_print(ANDROID_LOG_ERROR, kTag, "%s: Java exception", what);
    jclass tc = e->GetObjectClass(t);
    jmethodID ts = e->GetMethodID(tc, "toString", "()Ljava/lang/String;");
    jstring s = static_cast<jstring>(e->CallObjectMethod(t, ts));
    if (!e->ExceptionCheck() && s) {
        const char* c = e->GetStringUTFChars(s, nullptr);
        __android_log_print(ANDROID_LOG_ERROR, kTag, "  %s", c);
        e->ReleaseStringUTFChars(s, c);
    }
    e->ExceptionClear();
    return true;
}

std::string str(JNIEnv* e, jstring s) {
    if (!s) return std::string();
    const char* c = e->GetStringUTFChars(s, nullptr);
    std::string out(c ? c : "");
    if (c) e->ReleaseStringUTFChars(s, c);
    return out;
}

jstring jstr(JNIEnv* e, const char* s) { return e->NewStringUTF(s ? s : ""); }

jbyteArray jbytes(JNIEnv* e, const std::vector<uint8_t>& v) {
    jbyteArray a = e->NewByteArray(jsize(v.size()));
    if (a && !v.empty())
        e->SetByteArrayRegion(a, 0, jsize(v.size()),
                              reinterpret_cast<const jbyte*>(v.data()));
    return a;
}

jintArray jints(JNIEnv* e, const std::vector<int>& v) {
    jintArray a = e->NewIntArray(jsize(v.size()));
    if (a && !v.empty())
        e->SetIntArrayRegion(a, 0, jsize(v.size()),
                             reinterpret_cast<const jint*>(v.data()));
    return a;
}

// stdout/stderr (NekoIMS and baresip print there) into logcat, and into
// $NEKOIMS_LOG (the app's files/native.log, for "Share log"): some ROMs keep
// only warnings and errors in logcat.
int g_log_pipe[2] = {-1, -1};
std::mutex g_log_mu;
FILE* g_log_file = nullptr;
size_t g_log_size = 0;
const size_t kLogMax = 8u << 20;

// A new log file for this run (main thread, before NekoIMS prints).
void open_log_file() {
    std::lock_guard<std::mutex> lk(g_log_mu);
    if (g_log_file) std::fclose(g_log_file);
    g_log_file = nullptr;
    g_log_size = 0;
    const char* path = std::getenv("NEKOIMS_LOG");
    if (path && *path) g_log_file = std::fopen(path, "w");
}

void log_to_file(const std::string& line) {
    std::lock_guard<std::mutex> lk(g_log_mu);
    if (!g_log_file || g_log_size > kLogMax) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);
    char stamp[32];
    std::strftime(stamp, sizeof(stamp), "%m-%d %H:%M:%S", &tm);
    const int n = std::fprintf(g_log_file, "%s.%03ld %s\n", stamp,
                               ts.tv_nsec / 1000000, line.c_str());
    if (n > 0) g_log_size += size_t(n);
    if (g_log_size > kLogMax) std::fputs("(log full)\n", g_log_file);
    std::fflush(g_log_file);
}

void* log_pump(void*) {
    char buf[1024];
    std::string line;
    ssize_t n;
    while ((n = read(g_log_pipe[0], buf, sizeof(buf))) > 0) {
        line.append(buf, size_t(n));
        size_t nl;
        while ((nl = line.find('\n')) != std::string::npos) {
            __android_log_write(ANDROID_LOG_INFO, kTag,
                                line.substr(0, nl).c_str());
            log_to_file(line.substr(0, nl));
            line.erase(0, nl + 1);
        }
    }
    return nullptr;
}

void start_log_pump() {
    if (g_log_pipe[0] >= 0 || pipe(g_log_pipe)) return;
    dup2(g_log_pipe[1], STDOUT_FILENO);
    dup2(g_log_pipe[1], STDERR_FILENO);
    setvbuf(stdout, nullptr, _IOLBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    pthread_t t;
    if (!pthread_create(&t, nullptr, log_pump, nullptr)) pthread_detach(t);
}

// Call events the app cares about, as Native.CALL_* (same order).
int call_event_code(enum bevent_ev ev) {
    switch (ev) {
    case BEVENT_CALL_INCOMING: return 0;
    case BEVENT_CALL_OUTGOING: return 1;
    case BEVENT_CALL_RINGING: return 2;
    case BEVENT_CALL_PROGRESS: return 3;
    case BEVENT_CALL_ESTABLISHED: return 4;
    case BEVENT_CALL_CLOSED: return 5;
    case BEVENT_CALL_HOLD: return 6;
    case BEVENT_CALL_RESUME: return 7;
    default: return -1;
    }
}

void event_handler(enum bevent_ev ev, struct bevent* event, void*) {
    // baresip 4 leaves accepting a new INVITE to a module (menu on the
    // desktop, which isn't loaded here): accept it, which sends 180 Ringing
    // and raises CALL_INCOMING, and the app rings through Telecom.
    if (ev == BEVENT_SIPSESS_CONN) {
        const struct sip_msg* msg = bevent_get_msg(event);
        struct ua* ua = msg ? uag_find_msg(msg) : nullptr;
        if (!ua || ua != g_ua) return;
        const int err = ua_accept(ua, msg);  // replies 500 itself on failure
        if (err) warning("nekoims: could not accept incoming call (%m)\n", err);
        bevent_stop(event);
        return;
    }

    const int code = call_event_code(ev);
    if (code < 0) return;
    struct call* call = bevent_get_call(event);
    if (!call || call_get_ua(call) != g_ua) return;

    JNIEnv* e = env();
    if (!e) return;
    jstring id = jstr(e, call_id(call));
    jstring peer = jstr(e, call_peeruri(call));
    jstring name = jstr(e, call_peername(call));
    jstring text = jstr(e, bevent_get_text(event));
    e->CallStaticVoidMethod(g_native, g_on_call, jint(code), id, peer, name,
                            text);
    java_failed(e, "onCall");
    e->DeleteLocalRef(id);
    e->DeleteLocalRef(peer);
    e->DeleteLocalRef(name);
    e->DeleteLocalRef(text);
}

// A call of ours by id; on the libre thread.
struct call* find_call(const std::string& id) {
    return id.empty() ? nullptr : uag_call_find(id.c_str());
}

// --- native methods --------------------------------------------------------

jint native_run(JNIEnv* e, jclass, jobjectArray args) {
    if (g_running.exchange(true)) return -EALREADY;
    open_log_file();
    start_log_pump();

    std::vector<std::string> a(1, "nekoims");
    const jsize n = args ? e->GetArrayLength(args) : 0;
    for (jsize i = 0; i < n; ++i) {
        jstring s = static_cast<jstring>(e->GetObjectArrayElement(args, i));
        a.push_back(str(e, s));
        e->DeleteLocalRef(s);
    }
    std::vector<char*> argv;
    for (size_t i = 0; i < a.size(); ++i) argv.push_back(&a[i][0]);
    argv.push_back(nullptr);

    const int rc = nekoims_main(int(a.size()), argv.data());
    g_running = false;
    return rc;
}

void stop_on_re_thread(int, void*) { nekoims_request_stop(); }

// Not inside re_thread_enter()/leave(): stopping may re_cancel(), which
// clears re->polling, and then re_thread_leave() would skip the unlock and
// leave re_main() blocked on the lock for good. So it runs on the re thread.
void native_stop(JNIEnv*, jclass) {
    if (!g_ready) return;
    re_thread_async_main(nullptr, stop_on_re_thread, nullptr);
}

jstring native_dial(JNIEnv* e, jclass, jstring juri) {
    const std::string uri = str(e, juri);
    std::string id;
    if (!g_ready) return nullptr;
    re_thread_enter();
    if (g_ua) {
        struct call* call = nullptr;
        int err = ua_connect(g_ua, &call, NULL, uri.c_str(), VIDMODE_OFF);
        if (err)
            warning("nekoims: dial %s: %m\n", uri.c_str(), err);
        else
            id = call_id(call);
    }
    re_thread_leave();
    return id.empty() ? nullptr : jstr(e, id.c_str());
}

jboolean native_answer(JNIEnv* e, jclass, jstring jid) {
    const std::string id = str(e, jid);
    int err = ENOENT;
    if (!g_ready) return JNI_FALSE;
    re_thread_enter();
    if (struct call* call = find_call(id)) err = ua_answer(g_ua, call, VIDMODE_OFF);
    re_thread_leave();
    return err ? JNI_FALSE : JNI_TRUE;
}

void native_hangup(JNIEnv* e, jclass, jstring jid, jint scode) {
    const std::string id = str(e, jid);
    if (!g_ready) return;
    re_thread_enter();
    if (struct call* call = find_call(id))
        ua_hangup(g_ua, call, uint16_t(scode), scode ? "Busy Here" : NULL);
    re_thread_leave();
}

jboolean native_hold(JNIEnv* e, jclass, jstring jid, jboolean hold) {
    const std::string id = str(e, jid);
    int err = ENOENT;
    if (!g_ready) return JNI_FALSE;
    re_thread_enter();
    if (struct call* call = find_call(id)) err = call_hold(call, hold);
    re_thread_leave();
    return err ? JNI_FALSE : JNI_TRUE;
}

void native_mute(JNIEnv* e, jclass, jstring jid, jboolean mute) {
    const std::string id = str(e, jid);
    if (!g_ready) return;
    re_thread_enter();
    if (struct call* call = find_call(id)) audio_mute(call_audio(call), mute);
    re_thread_leave();
}

void native_dtmf(JNIEnv* e, jclass, jstring jid, jchar key) {
    const std::string id = str(e, jid);
    if (!g_ready) return;
    re_thread_enter();
    if (struct call* call = find_call(id)) {
        call_send_digit(call, char(key));
        call_send_digit(call, KEYCODE_REL);
    }
    re_thread_leave();
}

const JNINativeMethod kMethods[] = {
    {"run", "([Ljava/lang/String;)I", reinterpret_cast<void*>(native_run)},
    {"stop", "()V", reinterpret_cast<void*>(native_stop)},
    {"dial", "(Ljava/lang/String;)Ljava/lang/String;",
     reinterpret_cast<void*>(native_dial)},
    {"answer", "(Ljava/lang/String;)Z", reinterpret_cast<void*>(native_answer)},
    {"hangup", "(Ljava/lang/String;I)V", reinterpret_cast<void*>(native_hangup)},
    {"hold", "(Ljava/lang/String;Z)Z", reinterpret_cast<void*>(native_hold)},
    {"mute", "(Ljava/lang/String;Z)V", reinterpret_cast<void*>(native_mute)},
    {"dtmf", "(Ljava/lang/String;C)V", reinterpret_cast<void*>(native_dtmf)},
};

}  // namespace

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
    g_vm = vm;
    pthread_key_create(&g_detach_key, detach_thread);

    JNIEnv* e = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&e), JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;
    jclass c = e->FindClass(kNativeClass);
    if (!c) return JNI_ERR;
    g_native = static_cast<jclass>(e->NewGlobalRef(c));

    struct {
        jmethodID* id;
        const char *name, *sig;
    } m[] = {
        {&g_sim_query, "simQuery", "(Ljava/lang/String;)[Ljava/lang/String;"},
        {&g_ipsec_install, "ipsecInstall",
         "(Ljava/lang/String;Ljava/lang/String;IIIIIIIILjava/lang/String;"
         "Ljava/lang/String;[B[B[I[I[Ljava/lang/String;)I"},
        {&g_ipsec_remove, "ipsecRemove", "(I)V"},
        {&g_ipsec_apply, "ipsecApply", "(IIZ)Z"},
        {&g_ipsec_null, "ipsecNullSupported", "()Z"},
        {&g_root_shell, "rootShell", "(Ljava/lang/String;)[Ljava/lang/String;"},
        {&g_on_registration, "onRegistration", "(ZLjava/lang/String;)V"},
        {&g_on_call, "onCall",
         "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;"
         "Ljava/lang/String;)V"},
        {&g_on_started, "onStarted", "()V"},
        {&g_on_stopped, "onStopped", "()V"},
    };
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        *m[i].id = e->GetStaticMethodID(c, m[i].name, m[i].sig);
        if (!*m[i].id) {
            __android_log_print(ANDROID_LOG_ERROR, kTag, "no %s%s", m[i].name,
                                m[i].sig);
            return JNI_ERR;
        }
    }
    if (e->RegisterNatives(c, kMethods,
                           sizeof(kMethods) / sizeof(kMethods[0])))
        return JNI_ERR;
    return JNI_VERSION_1_6;
}

// --- bridge.h ----------------------------------------------------------------

namespace nekoims {
namespace android {

bool sim_query(const std::string& query, std::string& body,
               std::string& error) {
    JNIEnv* e = env();
    if (!e) {
        error = "no JNI";
        return false;
    }
    jstring q = jstr(e, query.c_str());
    jobjectArray r = static_cast<jobjectArray>(
        e->CallStaticObjectMethod(g_native, g_sim_query, q));
    e->DeleteLocalRef(q);
    if (java_failed(e, "simQuery") || !r || e->GetArrayLength(r) != 2) {
        error = "the app's SIM failed";
        return false;
    }
    jstring status = static_cast<jstring>(e->GetObjectArrayElement(r, 0));
    jstring text = static_cast<jstring>(e->GetObjectArrayElement(r, 1));
    const bool ok = str(e, status) == "ok";
    (ok ? body : error) = str(e, text);
    e->DeleteLocalRef(status);
    e->DeleteLocalRef(text);
    e->DeleteLocalRef(r);
    return ok;
}

bool root_shell(const std::string& cmd, int& exit, std::string& out) {
    JNIEnv* e = env();
    if (!e) return false;
    jstring c = jstr(e, cmd.c_str());
    jobjectArray r = static_cast<jobjectArray>(
        e->CallStaticObjectMethod(g_native, g_root_shell, c));
    e->DeleteLocalRef(c);
    if (java_failed(e, "rootShell") || !r) return false;  // no root helper
    if (e->GetArrayLength(r) != 2) {
        e->DeleteLocalRef(r);
        return false;
    }
    jstring status = static_cast<jstring>(e->GetObjectArrayElement(r, 0));
    jstring text = static_cast<jstring>(e->GetObjectArrayElement(r, 1));
    exit = std::atoi(str(e, status).c_str());
    out = str(e, text);
    e->DeleteLocalRef(status);
    e->DeleteLocalRef(text);
    e->DeleteLocalRef(r);
    return true;
}

int ipsec_install(const IpsecRequest& q, std::string& why) {
    JNIEnv* e = env();
    if (!e) {
        why = "no JNI";
        return 0;
    }
    jobjectArray why_out =
        e->NewObjectArray(1, e->FindClass("java/lang/String"), nullptr);
    jstring local = jstr(e, q.local.c_str()), remote = jstr(e, q.remote.c_str()),
            alg = jstr(e, q.alg.c_str()), ealg = jstr(e, q.ealg.c_str());
    jbyteArray ck = jbytes(e, q.ck), ik = jbytes(e, q.ik);
    jintArray fc = jints(e, q.fds_c), fs = jints(e, q.fds_s);

    const jint h = e->CallStaticIntMethod(
        g_native, g_ipsec_install, local, remote, jint(q.port_c),
        jint(q.port_s), jint(q.server_port_c), jint(q.server_port_s),
        jint(q.spi_c), jint(q.spi_s), jint(q.server_spi_c),
        jint(q.server_spi_s), alg, ealg, ck, ik, fc, fs, why_out);
    if (java_failed(e, "ipsecInstall")) {
        why = "the app's IPsec threw";
    } else if (h <= 0) {
        jstring w = static_cast<jstring>(e->GetObjectArrayElement(why_out, 0));
        why = w ? str(e, w) : std::string("the app's IPsec failed");
    }
    const jobject refs[] = {why_out, local, remote, alg, ealg, ck, ik, fc, fs};
    for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); ++i)
        e->DeleteLocalRef(refs[i]);
    return h > 0 ? h : 0;
}

void ipsec_remove(int handle) {
    JNIEnv* e = env();
    if (!e) return;
    e->CallStaticVoidMethod(g_native, g_ipsec_remove, jint(handle));
    java_failed(e, "ipsecRemove");
}

bool ipsec_apply(int handle, int fd, bool client_port) {
    JNIEnv* e = env();
    if (!e) return false;
    const jboolean r = e->CallStaticBooleanMethod(
        g_native, g_ipsec_apply, jint(handle), jint(fd), jboolean(client_port));
    return !java_failed(e, "ipsecApply") && r;
}

bool ipsec_null_supported() {
    JNIEnv* e = env();
    if (!e) return false;
    const jboolean r = e->CallStaticBooleanMethod(g_native, g_ipsec_null);
    return !java_failed(e, "ipsecNullSupported") && r;
}

void started(struct ua* ua) {
    g_ua = ua;
    g_ready = true;
    bevent_register(event_handler, NULL);
    JNIEnv* e = env();
    if (!e) return;
    e->CallStaticVoidMethod(g_native, g_on_started);
    java_failed(e, "onStarted");
}

void registration(bool registered, const std::string& why) {
    JNIEnv* e = env();
    if (!e) return;
    jstring w = jstr(e, why.c_str());
    e->CallStaticVoidMethod(g_native, g_on_registration,
                            registered ? JNI_TRUE : JNI_FALSE, w);
    java_failed(e, "onRegistration");
    e->DeleteLocalRef(w);
}

void stopping() {
    g_ready = false;
    if (g_ua) bevent_unregister(event_handler);
    g_ua = nullptr;
    JNIEnv* e = env();
    if (!e) return;
    e->CallStaticVoidMethod(g_native, g_on_stopped);
    java_failed(e, "onStopped");
}

}  // namespace android
}  // namespace nekoims
