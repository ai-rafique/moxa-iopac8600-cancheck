// cancheck — passive CAN bus checker / sniffer for Moxa ioPAC 8600 (SocketCAN).
//
// Why this works when "slcans are occupied":
//   SocketCAN is a multi-listener architecture. Binding a PF_CAN/SOCK_RAW socket
//   to an interface does NOT take exclusive ownership: every raw socket bound to
//   an interface receives a copy of every frame on the bus. The only thing that is
//   exclusive on an slcan setup is the serial tty that `slcand` holds — and this
//   tool never touches slcand, the tty, or the interface configuration. It only
//   attaches a read-only listener to whatever slcanX netdevs already exist and are
//   up. It never transmits and never changes interface state, so it cannot disturb
//   the process that currently owns the port, and that process cannot lock it out.
//
// Contrast: Moxa's proprietary CAN API (MX_RTU_CanOpen ...) opens the port as a
// CANopen master and takes ownership — that is exactly what fails / conflicts when
// the port is occupied. This tool deliberately avoids that path.

#include <linux/can.h>
#include <linux/can/raw.h>
#include <linux/can/error.h>

#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <ifaddrs.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <algorithm>
#include <unistd.h>
#include <sys/time.h>

// ARPHRD_CAN is the interface hardware type reported by CAN netdevs.
#ifndef ARPHRD_CAN
#define ARPHRD_CAN 280
#endif

static volatile sig_atomic_t g_stop = 0;
static void on_sigint(int) { g_stop = 1; }

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------
struct Options {
    std::string iface;                 // empty => require -a or -l
    bool all = false;                  // sniff every CAN interface
    bool list = false;                 // just list interfaces and exit
    bool errors = false;               // include error frames
    bool relative = false;             // timestamps relative to first frame
    bool quiet = false;                // suppress per-frame output (stats only)
    long limit = 0;                    // stop after N frames (0 = unlimited)
    long stat_interval = 0;            // periodic stats every N seconds (0 = off)
    long bitrate = 0;                  // known bus bitrate for load estimate
    std::vector<can_filter> filters;   // acceptance filters
};

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------
struct Stats {
    uint64_t frames = 0;
    uint64_t data_bytes = 0;
    uint64_t bus_bits = 0;             // rough on-wire bit count (for load %)
    uint64_t errors = 0;
    uint64_t rtr = 0;
    std::map<canid_t, uint64_t> per_id;
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static std::vector<std::string> list_can_interfaces() {
    std::vector<std::string> out;
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0) return out;
    std::map<std::string, bool> seen;
    for (struct ifaddrs *p = ifap; p; p = p->ifa_next) {
        if (!p->ifa_name) continue;
        std::string name = p->ifa_name;
        if (seen.count(name)) continue;
        // Confirm it's a CAN device via SIOCGIFHWADDR type.
        int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
        if (s < 0) { break; }
        struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
        if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0 &&
            ifr.ifr_hwaddr.sa_family == ARPHRD_CAN) {
            out.push_back(name);
            seen[name] = true;
        }
        close(s);
    }
    freeifaddrs(ifap);
    return out;
}

static bool iface_is_up(const char *name) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) return false;
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    bool up = false;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0)
        up = (ifr.ifr_flags & IFF_UP) && (ifr.ifr_flags & IFF_RUNNING);
    close(s);
    return up;
}

// Approximate classic-CAN on-wire bit count including worst-case stuffing.
// SOF+ID+control+CRC+ACK+EOF overhead ~= 47 bits (std) / 67 bits (ext),
// plus 8 bits per data byte, plus ~ up to 24% stuffing. Good enough for a
// rough bus-load figure, not a certified measurement.
static uint64_t frame_bus_bits(const can_frame &f) {
    bool eff = f.can_id & CAN_EFF_FLAG;
    int overhead = eff ? 67 : 47;
    int databits = (f.can_id & CAN_RTR_FLAG) ? 0 : (f.can_dlc & 0x0F) * 8;
    int raw = overhead + databits;
    return (uint64_t)(raw * 1.2); // ~20% average stuffing allowance
}

static void print_ts(FILE *out, const struct timeval &tv,
                     const struct timeval &base, bool relative) {
    if (relative) {
        double d = (tv.tv_sec - base.tv_sec) + (tv.tv_usec - base.tv_usec) / 1e6;
        fprintf(out, "(%10.6f) ", d);
    } else {
        fprintf(out, "(%lld.%06ld) ", (long long)tv.tv_sec, (long)tv.tv_usec);
    }
}

static void decode_error(const can_frame &f, char *buf, size_t n) {
    // Error frames carry the reason in can_id flags and in data[].
    std::string s;
    canid_t id = f.can_id;
    auto add = [&](const char *t){ if(!s.empty()) s += ","; s += t; };
    if (id & CAN_ERR_TX_TIMEOUT) add("tx-timeout");
    if (id & CAN_ERR_LOSTARB)    add("lost-arbitration");
    if (id & CAN_ERR_CRTL) {
        uint8_t c = f.data[1];
        if (c & CAN_ERR_CRTL_RX_OVERFLOW) add("rx-overflow");
        if (c & CAN_ERR_CRTL_TX_OVERFLOW) add("tx-overflow");
        if (c & CAN_ERR_CRTL_RX_WARNING)  add("rx-warning");
        if (c & CAN_ERR_CRTL_TX_WARNING)  add("tx-warning");
        if (c & CAN_ERR_CRTL_RX_PASSIVE)  add("rx-error-passive");
        if (c & CAN_ERR_CRTL_TX_PASSIVE)  add("tx-error-passive");
        if (c & CAN_ERR_CRTL_ACTIVE)      add("error-active");
        if (!c) add("controller");
    }
    if (id & CAN_ERR_PROT)    add("protocol-violation");
    if (id & CAN_ERR_TRX)     add("transceiver");
    if (id & CAN_ERR_ACK)     add("no-ack");
    if (id & CAN_ERR_BUSOFF)  add("BUS-OFF");
    if (id & CAN_ERR_BUSERROR)add("bus-error");
    if (id & CAN_ERR_RESTARTED) add("controller-restarted");
    if (s.empty()) s = "unspecified";
    snprintf(buf, n, "%s", s.c_str());
}

static void print_frame(FILE *out, const char *ifname, const can_frame &f,
                        const struct timeval &tv, const struct timeval &base,
                        bool relative) {
    print_ts(out, tv, base, relative);
    fprintf(out, "%-7s ", ifname);

    if (f.can_id & CAN_ERR_FLAG) {
        char eb[128]; decode_error(f, eb, sizeof(eb));
        fprintf(out, "ERR  %s\n", eb);
        return;
    }

    bool eff = f.can_id & CAN_EFF_FLAG;
    canid_t id = f.can_id & (eff ? CAN_EFF_MASK : CAN_SFF_MASK);
    if (eff) fprintf(out, "%08X ", id);
    else     fprintf(out, "%03X ", id);

    if (f.can_id & CAN_RTR_FLAG) {
        fprintf(out, "[R%d]\n", f.can_dlc & 0x0F);
    } else {
        int dlc = f.can_dlc & 0x0F;
        fprintf(out, "[%d] ", dlc);
        for (int i = 0; i < dlc; ++i) fprintf(out, "%02X ", f.data[i]);
        fprintf(out, "\n");
    }
}

static void print_stats(FILE *out, const Stats &st, double elapsed,
                        long bitrate) {
    fprintf(out, "\n--- cancheck statistics (%.1fs) ---\n", elapsed);
    fprintf(out, "frames        : %llu\n", (unsigned long long)st.frames);
    fprintf(out, "error frames  : %llu\n", (unsigned long long)st.errors);
    fprintf(out, "remote frames : %llu\n", (unsigned long long)st.rtr);
    fprintf(out, "data bytes    : %llu\n", (unsigned long long)st.data_bytes);
    fprintf(out, "unique IDs    : %zu\n", st.per_id.size());
    if (elapsed > 0)
        fprintf(out, "avg rate      : %.1f frames/s\n", st.frames / elapsed);
    if (bitrate > 0 && elapsed > 0) {
        double load = 100.0 * (st.bus_bits / elapsed) / (double)bitrate;
        fprintf(out, "bus load est  : %.1f%% of %ld bit/s\n", load, bitrate);
    } else if (elapsed > 0) {
        fprintf(out, "wire bits/s   : %.0f (pass -b <bitrate> for load%%)\n",
                st.bus_bits / elapsed);
    }
    // Top talkers.
    std::vector<std::pair<canid_t, uint64_t>> v(st.per_id.begin(), st.per_id.end());
    std::sort(v.begin(), v.end(),
              [](const std::pair<canid_t, uint64_t> &a,
                 const std::pair<canid_t, uint64_t> &b) {
                  return a.second > b.second;
              });
    size_t top = v.size() < 10 ? v.size() : 10;
    if (top) fprintf(out, "top IDs        :\n");
    for (size_t i = 0; i < top; ++i)
        fprintf(out, "   %08X : %llu\n", v[i].first,
                (unsigned long long)v[i].second);
    fprintf(out, "-----------------------------------\n");
    fflush(out);
}

// ---------------------------------------------------------------------------
static bool parse_filter(const char *arg, can_filter &out) {
    // Format: ID:MASK in hex, e.g. 123:7FF or 18FF00FF:1FFFFFFF
    const char *colon = strchr(arg, ':');
    if (!colon) return false;
    canid_t id = (canid_t)strtoul(arg, nullptr, 16);
    canid_t mask = (canid_t)strtoul(colon + 1, nullptr, 16);
    // Heuristic: values beyond 11-bit range are extended IDs.
    if (id > CAN_SFF_MASK || mask > CAN_SFF_MASK) {
        id   |= CAN_EFF_FLAG;
        mask |= CAN_EFF_FLAG;
    }
    out.can_id = id;
    out.can_mask = mask;
    return true;
}

static void usage(const char *prog) {
    fprintf(stderr,
"cancheck — passive CAN sniffer/checker (works while slcan is in use)\n\n"
"Usage: %s [options] [interface]\n\n"
"  interface     CAN netdev to sniff (e.g. slcan0). Omit with -a or -l.\n"
"  -a            sniff ALL CAN interfaces at once\n"
"  -l            list CAN interfaces and their state, then exit\n"
"  -e            include error frames (bus-off, warnings, no-ack, ...)\n"
"  -f ID:MASK    acceptance filter (hex, repeatable), e.g. -f 18FF00FF:1FFFFFFF\n"
"  -r            timestamps relative to the first frame\n"
"  -q            quiet: don't print frames, only statistics\n"
"  -n COUNT      stop after COUNT frames\n"
"  -i SECONDS    print running statistics every SECONDS\n"
"  -b BITRATE    known bus bitrate (e.g. 250000) for a bus-load estimate\n"
"  -h            this help\n\n"
"The tool never transmits and never reconfigures the interface, so it cannot\n"
"disturb — or be locked out by — whatever already owns the port.\n",
        prog);
}

int main(int argc, char **argv) {
    Options opt;
    int c;
    while ((c = getopt(argc, argv, "aleqrhf:n:i:b:")) != -1) {
        switch (c) {
            case 'a': opt.all = true; break;
            case 'l': opt.list = true; break;
            case 'e': opt.errors = true; break;
            case 'q': opt.quiet = true; break;
            case 'r': opt.relative = true; break;
            case 'f': {
                can_filter flt;
                if (!parse_filter(optarg, flt)) {
                    fprintf(stderr, "bad filter: %s (want ID:MASK hex)\n", optarg);
                    return 2;
                }
                opt.filters.push_back(flt);
                break;
            }
            case 'n': opt.limit = strtol(optarg, nullptr, 10); break;
            case 'i': opt.stat_interval = strtol(optarg, nullptr, 10); break;
            case 'b': opt.bitrate = strtol(optarg, nullptr, 10); break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 2;
        }
    }
    if (optind < argc) opt.iface = argv[optind];

    if (opt.list) {
        auto ifs = list_can_interfaces();
        if (ifs.empty()) {
            printf("No CAN interfaces found.\n");
            printf("Is slcand running? e.g. slcand -o -s6 /dev/ttyM0 slcan0 && "
                   "ip link set slcan0 up\n");
            return 0;
        }
        printf("%-10s %s\n", "IFACE", "STATE");
        for (auto &n : ifs)
            printf("%-10s %s\n", n.c_str(), iface_is_up(n.c_str()) ? "UP" : "DOWN");
        return 0;
    }

    if (!opt.all && opt.iface.empty()) {
        fprintf(stderr, "error: specify an interface, or use -a / -l\n\n");
        usage(argv[0]);
        return 2;
    }

    // --- open the read-only raw socket ---------------------------------------
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) { perror("socket(PF_CAN)"); return 1; }

    // Enlarge the receive buffer so bursts on a busy bus don't get dropped.
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    // Kernel-provided receive timestamps.
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof(on));

    // Acceptance filters (optional).
    if (!opt.filters.empty())
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER,
                   opt.filters.data(),
                   opt.filters.size() * sizeof(can_filter));

    // Error frames (optional). CAN_ERR_MASK = report every error class.
    if (opt.errors) {
        can_err_mask_t em = CAN_ERR_MASK;
        setsockopt(s, SOL_CAN_RAW, CAN_RAW_ERR_FILTER, &em, sizeof(em));
    }

    // We never want copies of frames we send (we don't send any), and we do not
    // want loopback traffic — keep it strictly what's on the wire.
    int zero = 0;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_RECV_OWN_MSGS, &zero, sizeof(zero));

    // Bind: a specific interface, or ifindex 0 = receive from ALL CAN devices.
    struct sockaddr_can addr; memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    if (opt.all) {
        addr.can_ifindex = 0;
    } else {
        struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, opt.iface.c_str(), IFNAMSIZ - 1);
        if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
            fprintf(stderr, "error: interface '%s' not found (%s)\n",
                    opt.iface.c_str(), strerror(errno));
            fprintf(stderr, "hint: run '%s -l' to list CAN interfaces\n", argv[0]);
            close(s);
            return 1;
        }
        if (!iface_is_up(opt.iface.c_str()))
            fprintf(stderr, "warning: %s is DOWN — no frames until it is brought up "
                            "(this tool will not change its state)\n",
                    opt.iface.c_str());
        addr.can_ifindex = ifr.ifr_ifindex;
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(s); return 1;
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    fprintf(stderr, "cancheck: listening (read-only) on %s%s. Ctrl-C to stop.\n",
            opt.all ? "ALL CAN interfaces" : opt.iface.c_str(),
            opt.errors ? " [+error frames]" : "");

    // --- receive loop --------------------------------------------------------
    Stats st;
    struct timeval start{}, base{}, last_stat{};
    gettimeofday(&start, nullptr);
    last_stat = start;
    bool have_base = false;
    std::unordered_map<int, std::string> ifnames;

    while (!g_stop) {
        struct can_frame frame;
        struct sockaddr_can src; memset(&src, 0, sizeof(src));
        struct iovec iov; iov.iov_base = &frame; iov.iov_len = sizeof(frame);
        char ctrl[256];
        struct msghdr msg; memset(&msg, 0, sizeof(msg));
        msg.msg_name = &src;       msg.msg_namelen = sizeof(src);
        msg.msg_iov = &iov;        msg.msg_iovlen = 1;
        msg.msg_control = ctrl;    msg.msg_controllen = sizeof(ctrl);

        ssize_t n = recvmsg(s, &msg, 0);
        if (n < 0) {
            if (errno == EINTR) break;      // Ctrl-C
            perror("recvmsg");
            break;
        }
        if (n < (ssize_t)sizeof(struct can_frame)) continue;

        // Extract the kernel timestamp from ancillary data.
        struct timeval tv{};
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_TIMESTAMP) {
                memcpy(&tv, CMSG_DATA(cm), sizeof(tv));
            }
        }
        if (tv.tv_sec == 0) gettimeofday(&tv, nullptr);
        if (!have_base) { base = tv; have_base = true; }

        // Resolve source interface name (cached).
        const char *ifname = opt.all ? "?" : opt.iface.c_str();
        if (opt.all) {
            auto it = ifnames.find(src.can_ifindex);
            if (it == ifnames.end()) {
                char nm[IFNAMSIZ] = {0};
                if_indextoname(src.can_ifindex, nm);
                ifnames[src.can_ifindex] = nm[0] ? nm : "?";
                it = ifnames.find(src.can_ifindex);
            }
            ifname = it->second.c_str();
        }

        // Accounting.
        st.frames++;
        if (frame.can_id & CAN_ERR_FLAG) {
            st.errors++;
        } else {
            canid_t key = frame.can_id &
                          ((frame.can_id & CAN_EFF_FLAG) ? CAN_EFF_MASK : CAN_SFF_MASK);
            st.per_id[key]++;
            if (frame.can_id & CAN_RTR_FLAG) st.rtr++;
            else st.data_bytes += (frame.can_dlc & 0x0F);
            st.bus_bits += frame_bus_bits(frame);
        }

        if (!opt.quiet)
            print_frame(stdout, ifname, frame, tv, base, opt.relative);

        // Periodic stats.
        if (opt.stat_interval > 0 &&
            (tv.tv_sec - last_stat.tv_sec) >= opt.stat_interval) {
            struct timeval now; gettimeofday(&now, nullptr);
            double el = (now.tv_sec - start.tv_sec) +
                        (now.tv_usec - start.tv_usec) / 1e6;
            print_stats(stderr, st, el, opt.bitrate);
            last_stat = tv;
        }

        if (opt.limit && (long)st.frames >= opt.limit) break;
    }

    struct timeval end; gettimeofday(&end, nullptr);
    double elapsed = (end.tv_sec - start.tv_sec) +
                     (end.tv_usec - start.tv_usec) / 1e6;
    print_stats(stderr, st, elapsed, opt.bitrate);

    close(s);
    return 0;
}
