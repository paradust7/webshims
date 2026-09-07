/*
MIT License

Copyright (c) 2022 paradust7

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
#pragma once

#include <iostream>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string>
#include <cstring>
#include <cassert>
#include <algorithm>

namespace emsocket {

//
// An IPv4 or IPv6 socket address.
//
// A default constructed SocketAddr has no address family yet (AF_UNSPEC).
// Its port can still be set and read, so that a socket can be bound to a
// port before the family of the address is known.
//
class SocketAddr {
public:
    SocketAddr() {
        clear();
    }

    SocketAddr(const std::string &ip, uint16_t port) {
        clear();
        setIP(ip);
        setPort(port);
    }

    SocketAddr(const struct sockaddr *addr, socklen_t addrlen) {
        clear();
        if (!addr) {
            return;
        }
        if (addr->sa_family == AF_INET && addrlen >= (socklen_t)sizeof(u.sin)) {
            memcpy(&u.sin, addr, sizeof(u.sin));
        } else if (addr->sa_family == AF_INET6 && addrlen >= (socklen_t)sizeof(u.sin6)) {
            memcpy(&u.sin6, addr, sizeof(u.sin6));
        }
    }

    int getFamily() const {
        return u.sa.sa_family;
    }

    bool isIPv4() const {
        return u.sa.sa_family == AF_INET;
    }

    bool isIPv6() const {
        return u.sa.sa_family == AF_INET6;
    }

    // True once an address family has been established.
    bool isValid() const {
        return isIPv4() || isIPv6();
    }

    // Returns the address without brackets, e.g. "1.2.3.4" or "2001:db8::1".
    std::string getIP() const {
        char buf[INET6_ADDRSTRLEN];
        const void *src;
        if (isIPv6()) {
            src = &u.sin6.sin6_addr;
        } else if (isIPv4()) {
            src = &u.sin.sin_addr;
        } else {
            return std::string();
        }
        if (!inet_ntop(u.sa.sa_family, src, buf, sizeof(buf))) {
            return std::string();
        }
        return std::string(buf);
    }

    // Accepts an IPv4 or IPv6 literal. Setting the address establishes the
    // family, so any port already set is carried over.
    bool setIP(const std::string &ip) {
        uint16_t port = getPort();
        struct in_addr addr4;
        if (1 == inet_pton(AF_INET, ip.c_str(), &addr4)) {
            clear();
            u.sin.sin_family = AF_INET;
            u.sin.sin_addr = addr4;
            setPort(port);
            return true; // success
        }
        struct in6_addr addr6;
        if (1 == inet_pton(AF_INET6, ip.c_str(), &addr6)) {
            clear();
            u.sin6.sin6_family = AF_INET6;
            u.sin6.sin6_addr = addr6;
            setPort(port);
            return true; // success
        }
        return false; // fail
    }

    uint16_t getPort() const {
        return ntohs(isIPv6() ? u.sin6.sin6_port : u.sin.sin_port);
    }

    void setPort(uint16_t port) {
        if (isIPv6()) {
            u.sin6.sin6_port = htons(port);
        } else {
            u.sin.sin_port = htons(port);
        }
    }

    SocketAddr(const SocketAddr &o) {
        memcpy(&u, &o.u, sizeof(u));
    }

    SocketAddr& operator=(const SocketAddr &o) {
        memcpy(&u, &o.u, sizeof(u));
        return *this;
    }

    void clear() {
        memset(&u, 0, sizeof(u));
    }

    bool isLocalHost() const {
        if (isIPv6()) {
            return IN6_IS_ADDR_LOOPBACK(&u.sin6.sin6_addr);
        }
        return (u.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    }

    // The loopback address of this address' family.
    static SocketAddr localHost(bool ipv6, uint16_t port) {
        return SocketAddr(ipv6 ? "::1" : "127.0.0.1", port);
    }

    // The wildcard address of this address' family.
    static SocketAddr anyAddr(bool ipv6, uint16_t port) {
        return SocketAddr(ipv6 ? "::" : "0.0.0.0", port);
    }

    // The same peer as a socket of the given family sees it. An IPv6
    // socket sees an IPv4 peer as ::ffff:1.2.3.4, the way a real dual stack
    // socket presents it, and that is the form the reply is sent back in.
    // An address that has no form in the other family is left alone.
    SocketAddr asFamily(bool ipv6) const {
        if (!isValid() || ipv6 == isIPv6()) {
            return *this;
        }
        SocketAddr out;
        if (ipv6) {
            out.u.sin6.sin6_family = AF_INET6;
            uint8_t *bytes = (uint8_t *)&out.u.sin6.sin6_addr;
            bytes[10] = 0xff;
            bytes[11] = 0xff;
            memcpy(&bytes[12], &u.sin.sin_addr, 4);
        } else {
            if (!IN6_IS_ADDR_V4MAPPED(&u.sin6.sin6_addr)) {
                return *this;
            }
            out.u.sin.sin_family = AF_INET;
            memcpy(&out.u.sin.sin_addr, ((const uint8_t *)&u.sin6.sin6_addr) + 12, 4);
        }
        out.setPort(getPort());
        return out;
    }

    void copyTo(struct sockaddr *addr, socklen_t *addr_len) const {
        if (!addr || !addr_len) {
                return;
        }
        socklen_t len = sockaddr_len();
        memcpy(addr, &u.sa, std::min((size_t)*addr_len, (size_t)len));
        *addr_len = len;
    }

    bool operator==(const SocketAddr &o) const {
        if (u.sa.sa_family != o.u.sa.sa_family) {
            return false;
        }
        if (isIPv6()) {
            return (
                u.sin6.sin6_port == o.u.sin6.sin6_port &&
                0 == memcmp(&u.sin6.sin6_addr, &o.u.sin6.sin6_addr, sizeof(u.sin6.sin6_addr)));
        }
        return (
            u.sin.sin_port == o.u.sin.sin_port &&
            u.sin.sin_addr.s_addr == o.u.sin.sin_addr.s_addr);
    }

    bool operator!=(const SocketAddr &o) const {
        return !(*this == o);
    }

    const struct sockaddr* sockaddr_ptr() {
        return (const struct sockaddr*)&u.sa;
    }

    socklen_t sockaddr_len() const {
        return isIPv6() ? sizeof(u.sin6) : sizeof(u.sin);
    }

    uint32_t addr32() const {
        assert(u.sa.sa_family == AF_INET);
        return u.sin.sin_addr.s_addr;
    }

    const struct in6_addr& addr128() const {
        assert(u.sa.sa_family == AF_INET6);
        return u.sin6.sin6_addr;
    }

private:
    union {
        struct sockaddr sa;
        struct sockaddr_in sin;
        struct sockaddr_in6 sin6;
    } u;
};

static inline std::ostream& operator<<(std::ostream &os, const SocketAddr &addr) {
    if (addr.isIPv6()) {
        os << "[" << addr.getIP() << "]:" << addr.getPort();
    } else {
        os << addr.getIP() << ":" << addr.getPort();
    }
    return os;
}

} // namespace
