#include <utility>
#include <chrono>
#include <array>
#include <exception>
#include <sstream>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <signal.h>

#include <coroio/all.hpp>

#ifdef __linux__
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#endif

extern "C" {
#include <cmocka.h>
}

#include "server.crt"
#include "server.key"

namespace {

static uint32_t rand_(uint32_t* seed) {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 17;
    *seed ^= *seed << 5;
    return *seed;
}

int getport() {
    static int port = 8000;
    return port++;
}

} // namespace

using namespace NNet;

#ifdef __linux__
#define DISABLE_URING1 \
    if (uring.Kernel() < std::make_tuple(6, 0, 0)) { \
        std::cerr << "Temporary disable " << __FUNCTION__ << " for " << uring.KernelStr() << "\n"; \
        return; \
    } \

#define DISABLE_URING \
    if constexpr(std::is_same_v<TPoller, TUring>) { \
        TUring& uring = static_cast<TUring&>(loop.Poller()); \
        DISABLE_URING1 \
    }
#else
#define DISABLE_URING
#endif

static constexpr std::chrono::milliseconds maxDiration(10000);

void test_timespec(void**) {
    auto t1 =  std::chrono::seconds(4);
    auto t2 =  std::chrono::seconds(10);
    auto ts = GetTimespec(TTime(t1), TTime(t2), maxDiration);
    assert_int_equal(ts.tv_sec, 6);
    assert_int_equal(ts.tv_nsec, 0);

    auto t3 =  std::chrono::milliseconds(10001);
    ts = GetTimespec(TTime(t1), TTime(t3), maxDiration);
    assert_int_equal(ts.tv_sec, 6);
    assert_int_equal(ts.tv_nsec, 1000*1000);

    auto t4 = std::chrono::minutes(10000);
    ts = GetTimespec(TTime(t1), TTime(t4), maxDiration);
    assert_int_equal(ts.tv_sec, 10);
    assert_int_equal(ts.tv_nsec, 0);
}

void test_addr(void**) {
    int port = getport();
    TAddress address("127.0.0.1", port);
    auto low = std::get<sockaddr_in>(address.Addr());
    assert_true(low.sin_port == ntohs(port));
    assert_true(low.sin_family == AF_INET);

    unsigned int value = ntohl((127<<24)|(0<<16)|(0<<8)|1);
    assert_true(memcmp(&low.sin_addr, &value, 4) == 0);
}

void test_addr6(void**) {
    int port = getport();
    TAddress address("::1", port);
    auto low = std::get<sockaddr_in6>(address.Addr());
    assert_true(low.sin6_port == ntohs(port));
    assert_true(low.sin6_family == AF_INET6);
}

void test_bad_addr(void**) {
    int port = getport();
    int flag = 0;
    try {
        TAddress address("wtf", port);
    } catch (const std::exception& ex) {
        flag = 1;
    }
    assert_int_equal(flag, 1);
}

void test_host_port_parsing(void**) {
    auto reject = [](const std::string& value) {
        bool rejected = false;
        try { THostPort endpoint(value); } catch (const std::invalid_argument&) { rejected = true; }
        assert_true(rejected);
    };
    for (const auto& value : {"", "localhost", ":80", "localhost:", "localhost:0",
             "localhost:65536", "localhost:80x", "host name:80", "host:80:90",
             "[]:80", "[localhost]:80", "[::1]", "[::1]:80:90", "example..com:80"})
        reject(value);
    reject(std::string(64, 'x') + ":80");
    reject(std::string(500, 'x') + ":80");

    const THostPort ipv4("127.0.0.1:43123");
    assert_string_equal(ipv4.GetHost().c_str(), "127.0.0.1");
    assert_int_equal(ipv4.GetPort(), 43123);

    const THostPort ipv6("[::1]:43124");
    assert_string_equal(ipv6.GetHost().c_str(), "::1");
    assert_int_equal(ipv6.GetPort(), 43124);

    const THostPort unbracketedIpv6("::1:43126");
    assert_string_equal(unbracketedIpv6.GetHost().c_str(), "::1");
    assert_int_equal(unbracketedIpv6.GetPort(), 43126);

    const THostPort fromFields("localhost", 43125);
    assert_string_equal(fromFields.GetHost().c_str(), "localhost");
    assert_int_equal(fromFields.GetPort(), 43125);
    const THostPort absoluteName("example.com.:43127");
    assert_string_equal(absoluteName.GetHost().c_str(), "example.com.");
    assert_int_equal(absoluteName.GetPort(), 43127);
    for (int invalidPort : {0, -1, 65536}) {
        bool rejected = false;
        try { THostPort endpoint("127.0.0.1", invalidPort); } catch (const std::invalid_argument&) { rejected = true; }
        assert_true(rejected);
    }
    bool rejectedEmptyHost = false;
    try { THostPort endpoint("", 80); } catch (const std::invalid_argument&) { rejectedEmptyHost = true; }
    assert_true(rejectedEmptyHost);
}

void test_dns_name_encoding_enforces_wire_limits_and_absolute_names(void**) {
    std::string expected("\x03" "www" "\x07" "example" "\x03" "com", 16);
    expected.push_back('\0');
    assert_true(TDetail::EncodeDnsName("www.example.com") == expected);
    assert_true(TDetail::EncodeDnsName("www.example.com.") == expected);
    assert_true(TDetail::EncodeDnsName(".") == std::string(1, '\0'));

    const auto maxName = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
        std::string(63, 'c') + "." + std::string(61, 'd');
    assert_int_equal(TDetail::EncodeDnsName(maxName).size(), 255);
    assert_int_equal(TDetail::EncodeDnsName(maxName + ".").size(), 255);

    const auto reject = [](const std::string& name) {
        bool rejected = false;
        try { (void)TDetail::EncodeDnsName(name); }
        catch (const std::invalid_argument&) { rejected = true; }
        assert_true(rejected);
    };
    reject("");
    reject(".example.com");
    reject("example..com");
    reject(std::string(64, 'x'));
    reject(maxName + "x");
    reject(std::string("bad\thost"));
}

template<typename TPoller>
void test_listen(void**) {
    int port = getport();
    TLoop<TPoller> loop;
    TAddress address("127.0.0.1", port);
    TSocket socket(std::move(address), loop.Poller());
    socket.Bind();
    socket.Listen();
}

template<typename TPoller>
void test_accept(void**) {
    int port = getport();
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    TSocket clientSocket{};
    socket.Bind();
    socket.Listen();

    TFuture<void> h1 = [](TPoller& poller, int port) -> TFuture<void>
    {
        try {
            TSocket client(TAddress{"127.0.0.1", port}, poller);
            co_await client.Connect();
        } catch (const std::exception& ex) {
            std::cerr << "Error on connect: " << ex.what() << std::endl;
        }
        co_return;
    }(loop.Poller(), port);

    TFuture<void> h2 = [](TSocket* socket, TSocket* clientSocket) -> TFuture<void>
    {
        try {
            *clientSocket = std::move(co_await socket->Accept());
        } catch (const std::exception& ex) {
            std::cerr << "Error on accept: " << ex.what() << std::endl;
        }
        co_return;
    }(&socket, &clientSocket);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    in_addr addr1 = std::get<sockaddr_in>(clientSocket.Addr().Addr()).sin_addr;
    in_addr addr2 = std::get<sockaddr_in>(socket.Addr().Addr()).sin_addr;
    assert_memory_equal(&addr1, &addr2, 4);
}

#ifndef _WIN32
// Both ends of a TCP connection disable Nagle's algorithm, or a reply written
// in pieces waits for a delayed ACK.
template<typename TPoller>
void test_tcp_nodelay(void**) {
    int port = getport();
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    TSocket accepted{};
    socket.Bind();
    socket.Listen();
    TSocket client(TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket* client) -> TFuture<void> {
        co_await client->Connect();
    }(&client);
    TFuture<void> h2 = [](TSocket* socket, TSocket* accepted) -> TFuture<void> {
        *accepted = std::move(co_await socket->Accept());
    }(&socket, &accepted);
    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    for (int fd : {client.Fd(), accepted.Fd()}) {
        int value = 0;
        socklen_t len = sizeof(value);
        assert_int_equal(getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len), 0);
        assert_true(value != 0);
    }
}


// A closed socket's descriptor stays open until the next poll has removed its
// registration, so its number cannot be reused (for example by another thread)
// while the old registration is still being removed. The poller's destructor
// closes what is still queued.
template<typename TPoller>
void test_close_after_registration_removal(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int fd = -1;
    {
        TLoop loop;
        TSocket socket(TAddress{"127.0.0.1", getport()}, loop.Poller());
        fd = socket.Fd();
        socket.Close();
        assert_true(fcntl(fd, F_GETFD) >= 0);
        loop.Step();
        assert_true(fcntl(fd, F_GETFD) < 0);

        TSocket other(TAddress{"127.0.0.1", getport()}, loop.Poller());
        fd = other.Fd();
    }
    assert_true(fcntl(fd, F_GETFD) < 0);
}

// Listening, connected and accepted sockets are closed on exec, so they do not
// leak into a program the process starts.
template<typename TPoller>
void test_socket_cloexec(void**) {
    int port = getport();
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    TSocket accepted{};
    socket.Bind();
    socket.Listen();
    TSocket client(TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket* client) -> TFuture<void> {
        co_await client->Connect();
    }(&client);
    TFuture<void> h2 = [](TSocket* socket, TSocket* accepted) -> TFuture<void> {
        *accepted = std::move(co_await socket->Accept());
    }(&socket, &accepted);
    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    for (int fd : {socket.Fd(), client.Fd(), accepted.Fd()}) {
        const int flags = fcntl(fd, F_GETFD, 0);
        assert_true(flags >= 0);
        assert_true(flags & FD_CLOEXEC);
    }
}
#endif

template<typename TPoller>
void test_write_after_connect(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();
    char send_buf[128] = "Hello";
    char rcv_buf[256] = {0};

    TFuture<void> h1 = [](TPoller& poller, char* buf, int size, int port) -> TFuture<void>
    {
        try {
            TSocket client(TAddress{"127.0.0.1", port}, poller);
            co_await client.Connect();
            co_await client.WriteSome(buf, size);
        } catch (const std::exception& ex) {
            std::cerr << "Error1: " << ex.what() << "\n";
        }
        co_return;
    }(loop.Poller(), send_buf, sizeof(send_buf), port);

    TFuture<void> h2 = [](TSocket* socket, char* buf, int size) -> TFuture<void>
    {
        try {
            TSocket clientSocket = std::move(co_await socket->Accept());
            co_await clientSocket.ReadSome(buf, size);
        } catch (const std::exception& ex) {
            std::cerr << "Error2: " << ex.what() << "\n";
        }
        co_return;
    }(&socket, rcv_buf, sizeof(rcv_buf));

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_true(memcmp(&send_buf, &rcv_buf, sizeof(send_buf))==0);
}

template<typename TPoller>
void test_write_after_accept(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();
    char send_buf[128] = "Hello";
    char rcv_buf[256] = {0};

    TFuture<void> h1 = [](TPoller& poller, char* buf, int size, int port) -> TFuture<void>
    {
        try {
            TSocket client(TAddress{"127.0.0.1", port}, poller);
            co_await client.Connect();
            co_await client.ReadSome(buf, size);
        } catch (const std::exception& ex) {
            std::cerr << "Error1: " << ex.what() << "\n";
        }
        co_return;
    }(loop.Poller(), rcv_buf, sizeof(rcv_buf), port);

    TFuture<void> h2 = [](TSocket* socket, char* buf, int size) -> TFuture<void>
    {
        try {
            TSocket clientSocket = std::move(co_await socket->Accept());
            auto s = co_await clientSocket.WriteSome(buf, size);
        } catch (const std::exception& ex) {
            std::cerr << "Error2: " << ex.what() << "\n";
        }
        co_return;
    }(&socket, send_buf, sizeof(send_buf));

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_true(memcmp(&send_buf, &rcv_buf, sizeof(send_buf))==0);
}

template<typename TPoller>
void test_read_write_same_socket(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();
    char buf1[128] = {0};
    char buf2[128] = {0};

    TSocket client(TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket& client) -> TFuture<void>
    {
        co_await client.Connect();
        co_return;
    }(client);

    TFuture<void> h2 = [](TSocket* socket, char* buf, int size) -> TFuture<void>
    {
        TSocket clientSocket = std::move(co_await socket->Accept());
        char b[128] = "Hello from server";
        co_await clientSocket.WriteSomeYield(b, sizeof(b));
        co_await clientSocket.ReadSomeYield(buf, size);
        co_return;
    }(&socket, buf1, sizeof(buf1));

    while (!h1.done()) {
        loop.Step();
    }

    TFuture<void> h3 = [](TSocket& client) -> TFuture<void>
    {
        char b[128] = "Hello from client";
        co_await client.WriteSomeYield(b, sizeof(b));
        co_return;
    }(client);

    TFuture<void> h4 = [](TSocket& client, char* buf, int size) -> TFuture<void>
    {
        co_await client.ReadSomeYield(buf, size);
        co_return;
    }(client, buf2, sizeof(buf2));

    while (!(h1.done() && h2.done() && h3.done() && h4.done())) {
        loop.Step();
    }

    assert_string_equal(buf1, "Hello from client");
    assert_string_equal(buf2, "Hello from server");
}

#ifdef __linux__
// A listener on the loopback whose accept queue is full. Linux drops the SYNs
// of further connections, so a connect to it neither succeeds nor fails before
// its deadline, whatever the machine's network.
struct TFullListener {
    TFullListener() {
        Listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        assert_true(Listener >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert_int_equal(0, bind(Listener, (sockaddr*)&addr, sizeof(addr)));
        assert_int_equal(0, listen(Listener, 0));
        socklen_t len = sizeof(addr);
        assert_int_equal(0, getsockname(Listener, (sockaddr*)&addr, &len));
        Port = ntohs(addr.sin_port);
        // Connect until a connection is not established: the queue is full.
        for (int i = 0; i < 16; ++i) {
            int client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            assert_true(client >= 0);
            Clients.push_back(client);
            if (connect(client, (sockaddr*)&addr, sizeof(addr)) == 0) {
                continue;
            }
            assert_int_equal(EINPROGRESS, errno);
            pollfd pfd{client, POLLOUT, 0};
            if (poll(&pfd, 1, 500) == 0) {
                return;
            }
        }
        fail_msg("the accept queue of a listener with backlog 0 did not fill");
    }

    ~TFullListener() {
        for (int client : Clients) {
            close(client);
        }
        close(Listener);
    }

    int Listener = -1;
    int Port = 0;
    std::vector<int> Clients;
};
#endif

template<typename TPoller>
void test_connection_timeout(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
#ifdef __linux__
    TFullListener listener;
    TAddress address{"127.0.0.1", listener.Port};
#else
    TAddress address{"10.0.0.1", getport()};
#endif
    TLoop loop;
    bool timeout = false;

    TFuture<void> h = [](TPoller& poller, bool& timeout, TAddress address) -> TFuture<void>
    {
        TSocket client(std::move(address), poller);
        try {
            co_await client.Connect(TClock::now()+std::chrono::milliseconds(100));
        } catch (const std::system_error& ex) {
            if (ex.code() == std::errc::timed_out) {
                timeout = true;
            } else {
                throw;
            }
        }
        co_return;
    }(loop.Poller(), timeout, address);

    while (!h.done()) {
        loop.Step();
    }

    assert_true(timeout);
}

template<typename TPoller>
void test_remove_connection_timeout(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    bool timeout = false;

    TFuture<void> h = [](TPoller& poller, bool& timeout, int port) -> TFuture<void>
    {
        TSocket client(TAddress{"127.0.0.1", port}, poller);
        try {
            co_await client.Connect(TClock::now()+std::chrono::milliseconds(10));
            co_await poller.Sleep(std::chrono::milliseconds(100));
        } catch (const std::system_error& ex) {
            if (ex.code() == std::errc::timed_out) {
                timeout = true;
            } else {
                throw;
            }
        }
        co_return;
    }(loop.Poller(), timeout, port);

    while (!h.done()) {
        loop.Step();
    }

    assert_false(timeout);
}

template<typename TPoller>
void test_connection_refused_on_write(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    std::error_code err;

    TFuture<void> h = [](TPoller& poller, std::error_code* err, int port) -> TFuture<void>
    {
        TSocket clientSocket(TAddress{"127.0.0.1", port}, poller);
        char buffer[] = "test";
        try {
            // set timeout (windows workaround)
            co_await clientSocket.Connect(TClock::now()+std::chrono::milliseconds(100));
            co_await clientSocket.WriteSome(buffer, sizeof(buffer));
        } catch (const std::system_error& ex) {
            *err = ex.code();
        }
        co_return;
    }(loop.Poller(), &err, port);

    while (!h.done()) {
        loop.Step();
    }

    // EPIPE in MacOS
    // std::errc::timed_out for windows
    assert_true(err == std::errc::timed_out || err.value() == ECONNREFUSED || err.value() == EPIPE);
}

template<typename TPoller>
void test_connection_refused_on_read(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    std::error_code err;

    TFuture<void> h = [](TPoller& poller, std::error_code* err, int port) -> TFuture<void>
    {
        TSocket clientSocket(TAddress{"127.0.0.1", port}, poller);
        char buffer[] = "test";
        try {
            // set timeout (windows workaround)
            co_await clientSocket.Connect(TClock::now()+std::chrono::milliseconds(100));
            co_await clientSocket.ReadSome(buffer, sizeof(buffer));
        } catch (const std::system_error& ex) {
            *err = ex.code();
        }
        co_return;
    }(loop.Poller(), &err, port);

    while (!h.done()) {
        loop.Step();
    }

    // std::errc::timed_out for windows
    assert_true(err == std::errc::timed_out || err.value() == ECONNREFUSED);
}

template<typename TPoller>
void test_timeout(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    TLoop loop;
    auto now = std::chrono::steady_clock::now();
    auto timeout = std::chrono::milliseconds(100);
    TTime next;
    TFuture<void> h = [](TPollerBase& poller, TTime* next, std::chrono::milliseconds timeout) -> TFuture<void>
    {
        co_await poller.Sleep(timeout);
        *next = std::chrono::steady_clock::now();
        co_return;
    } (loop.Poller(), &next, timeout);

    while (!h.done()) {
        loop.Step();
    }

    assert_true(next >= now + timeout);
}

template<typename TPoller>
void test_timeout2(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    TLoop loop;
    auto now = std::chrono::steady_clock::now();
    auto timeout1 = std::chrono::milliseconds(100);
    auto timeout2 = std::chrono::milliseconds(200);
    int val1, val2, val;
    val1 = val2 = val = 0;
    TFuture<void> h1 = [](TPollerBase& poller, std::chrono::milliseconds timeout, int* val1, int* val) -> TFuture<void>
    {
        co_await poller.Sleep(timeout);
        (*val)++;
        *val1 = *val;
        co_return;
    } (loop.Poller(), timeout1, &val1, &val);

    TFuture<void> h2 = [](TPollerBase& poller, std::chrono::milliseconds timeout, int* val1, int* val) -> TFuture<void>
    {
        co_await poller.Sleep(timeout);
        (*val)++;
        *val1 = *val;
        co_return;
    } (loop.Poller(), timeout2, &val2, &val);

    while (!h1.done() || !h2.done()) {
        loop.Step();
    }

    assert_true(val1 == 1);
    assert_true(val2 == 2);
    assert_true(val == 2);
}

template<typename TPoller>
void test_read_write_full(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    int port = getport();
    std::vector<char> data(1024*1024);
    int cur = 0;
    for (auto& ch : data) {
        ch = cur + 'a';
        cur = (cur + 1) % ('z' - 'a' + 1);
    }

    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    TSocket client(NNet::TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket& client, const std::vector<char>& data) -> TFuture<void>
    {
        co_await client.Connect();
        co_await TByteWriter(client).Write(data.data(), data.size());
        co_return;
    }(client, data);

    std::vector<char> received(1024*1024);
    TFuture<void> h2 = [](TSocket& server, std::vector<char>& received) -> TFuture<void>
    {
        auto client = std::move(co_await server.Accept());
        co_await TByteReader(client).Read(received.data(), received.size());
        co_return;
    }(socket, received);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_memory_equal(data.data(), received.data(), data.size());
}

template<typename TPoller>
void test_read_write_struct(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    struct Test {
        std::array<char, 1024> data;
    };
    Test data;

    int cur = 0;
    for (auto& ch : data.data) {
        ch = cur + 'a';
        cur = (cur + 1) % ('z' - 'a' + 1);
    }

    int port = getport();
    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    TSocket client(NNet::TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket& client, auto& data) -> TFuture<void>
    {
        co_await client.Connect();
        co_await TByteWriter(client).Write(&data, data.data.size());
        co_return;
    }(client, data);

    Test received;
    TFuture<void> h2 = [](TSocket& server, auto& received) -> TFuture<void>
    {
        auto client = std::move(co_await server.Accept());
        received = co_await TStructReader<Test, TSocket>(client).Read();
        co_return;
    }(socket, received);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_memory_equal(data.data.data(), received.data.data(), data.data.size());
}

template<typename TPoller>
void test_read_write_lines(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    uint32_t seed = 31337;

    std::vector<std::string> lines;
    for (int i = 0; i < 10; i++) {
        int len = rand_(&seed) % 16 + 1;
        int letter = 'a' + i % ('z' - 'a' + 1);
        std::string line(len, letter); line.back() = '\n';
        lines.emplace_back(std::move(line));
    }

    int port = getport();
    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    TFuture<void> h1 = [](auto& poller, auto& lines, int port) -> TFuture<void>
    {
        TSocket client(NNet::TAddress{"127.0.0.1", port}, poller);
        co_await client.Connect();
        for (auto& line : lines) {
            co_await TByteWriter(client).Write(line.data(), line.size());
        }
        co_return;
    }(loop.Poller(), lines, port);

    std::vector<std::string> received;
    TFuture<void> h2 = [](TSocket& server, auto& received) -> TFuture<void>
    {
        auto client = std::move(co_await server.Accept());
        auto reader = TLineReader<TSocket>(client, 16);
        TLine line;
        do {
            line = co_await reader.Read();
            if (line) {
                std::string s; s = line.Part1; s += line.Part2;
                received.emplace_back(std::move(s));
            }
        } while (line);
        co_return;
    }(socket, received);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_int_equal(lines.size(), received.size());
    for (int i = 0; i < lines.size(); i++) {
        assert_string_equal(lines[i].data(), received[i].data());
    }
}

void test_line_splitter(void**) {
    TLineSplitter splitter(16);
    uint32_t seed = 31337;
    for (int i = 0; i < 10000; i++) {
        int len = rand_(&seed) % 16 + 1;
        int letter = 'a' + i % ('z' - 'a' + 1);
        std::string line(len, letter); line.back() = '\n';
        splitter.Push(line.data(), len);
        auto l = splitter.Pop();
        std::string result = std::string(l.Part1);
        result += l.Part2;
        assert_string_equal(line.data(), result.data());
    }

    for (int i = 0; i < 10000; i++) {
        std::vector<std::string> lines;

        int total = 0;
        while (1) {
            int len = rand_(&seed) % 6 + 1;
            total += len; if (total > 16) break;
            int letter = 'a' + i % ('z' - 'a' + 1);
            std::string line(len, letter); line.back() = '\n';
            splitter.Push(line.data(), len);
            lines.push_back(line);
        }

        for (int i = 0; i < lines.size(); i++) {
            auto l = splitter.Pop();
            std::string result = std::string(l.Part1);
            result += l.Part2;
            assert_string_equal(lines[i].data(), result.data());
        }
    }
}

void test_zero_copy_line_splitter(void**) {
    TZeroCopyLineSplitter splitter(16);
    uint32_t seed = 31337;
    for (int i = 0; i < 1000; i++) {
        int len = rand_(&seed) % 16 + 1;
        int letter = 'a' + i % ('z' - 'a' + 1);
        std::string line(len, letter); line.back() = '\n';
        splitter.Push(line.data(), len);
        auto l = splitter.Pop();
        std::string result = std::string(l.Part1);
        result += l.Part2;
        assert_string_equal(line.data(), result.data());
    }

    for (int i = 0; i < 10000; i++) {
        std::vector<std::string> lines;

        int total = 0;
        while (1) {
            int len = rand_(&seed) % 6 + 1;
            total += len; if (total > 16) break;
            int letter = 'a' + i % ('z' - 'a' + 1);
            std::string line(len, letter); line.back() = '\n';
            splitter.Push(line.data(), len);
            lines.push_back(line);
        }

        for (int i = 0; i < lines.size(); i++) {
            auto l = splitter.Pop();
            std::string result = std::string(l.Part1);
            result += l.Part2;
            assert_string_equal(lines[i].data(), result.data());
        }
    }
}

// A line which ends exactly at the end of the ring buffer must not make the
// next line look empty: TLineReader stops at the first empty line.
template<typename TSplitter>
void check_line_at_buffer_end() {
    constexpr int maxLen = 16;
    for (int first = 1; first <= maxLen; ++first) {
        TSplitter splitter(maxLen);
        std::vector<std::string> lines{std::string(first, 'a'), std::string(2 * maxLen - first, 'b'),
            std::string(5, 'c'), std::string(7, 'd')};
        for (auto& line : lines) line.back() = '\n';
        for (const auto& line : lines) {
            splitter.Push(line.data(), line.size());
            auto l = splitter.Pop();
            assert_true(bool(l));
            std::string result = std::string(l.Part1);
            result += l.Part2;
            assert_string_equal(line.data(), result.data());
        }
        assert_false(bool(splitter.Pop()));
    }
}

void test_line_splitter_line_at_buffer_end(void**) {
    check_line_at_buffer_end<TLineSplitter>();
    check_line_at_buffer_end<TZeroCopyLineSplitter>();
}

void test_self_id(void**) {
    void* id;
    TFuture<void> h = [](void** id) -> TFuture<void> {
        *id = (co_await Self()).address();
        co_return;
    }(&id);

    assert_ptr_equal(id, h.raw().address());
}

void test_resolv_nameservers(void**) {
    std::string data = R"__(nameserver 127.0.0.1
nameserver 192.168.0.2
nameserver 127.0.0.2
    )__";
    std::istringstream iss(data);
    TResolvConf conf(iss);

    assert_int_equal(conf.Nameservers.size(), 3);

    data = "";
    iss = std::istringstream(data);
    conf = TResolvConf(iss);
    assert_int_equal(conf.Nameservers.size(), 1);
}

template<typename TPoller>
void test_resolver(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    TLoop loop;
#ifdef _WIN32
    TResolver<TPollerBase> resolver(TAddress{"8.8.8.8", 53}, loop.Poller());
#else
    TResolver<TPollerBase> resolver(loop.Poller());
#endif

    std::vector<TAddress> addresses;
    TFuture<void> h1 = [](auto& resolver, std::vector<TAddress>& addresses) -> TFuture<void> {
        addresses = co_await resolver.Resolve("www.google.com");
        //for (auto& addr : addresses) {
        //    std::cout << addr.ToString() << "\n";
        //}
        co_return;
    }(resolver, addresses);

    while (!(h1.done())) {
        loop.Step();
    }

    assert_true(!addresses.empty());
}

template<typename TPoller>
void test_resolve_bad_name(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    TLoop loop;
    TResolver<TPollerBase> resolver(loop.Poller());

    std::exception_ptr ex;
    TFuture<void> h1 = [](auto& resolver, auto& ex) -> TFuture<void> {
        try {
            co_await resolver.Resolve("bad.host.name.wtf123");
        } catch (const std::exception& ) {
            ex = std::current_exception();
        }
    }(resolver, ex);

    while (!(h1.done())) {
        loop.Step();
    }

    assert_true(!!ex);
}

template<typename TPoller>
void test_read_write_full_ssl(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    int port = getport();
    std::vector<char> data(1024);
    int cur = 0;
    for (auto& ch : data) {
        ch = cur + 'a';
        cur = (cur + 1) % ('z' - 'a' + 1);
    }

    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    TSocket client(NNet::TAddress{"127.0.0.1", port}, loop.Poller());

    TFuture<void> h1 = [](TSocket&& client, const std::vector<char>& data) -> TFuture<void>
    {
        TSslContext ctx = TSslContext::Client();
        auto sslClient = TSslSocket(std::move(client), ctx);
        co_await sslClient.Connect();
        co_await TByteWriter(sslClient).Write(data.data(), data.size());
        co_return;
    }(std::move(client), data);

    std::vector<char> received(1024*1024);
    TFuture<void> h2 = [](TSocket& server, std::vector<char>& received) -> TFuture<void>
    {
        TSslContext ctx = TSslContext::ServerFromMem(testMemCert, testMemKey);
        auto client = std::move(co_await server.Accept());
        auto sslClient = TSslSocket(std::move(client), ctx);
        co_await sslClient.AcceptHandshake();
        co_await TByteReader(sslClient).Read(received.data(), received.size());
        co_return;
    }(socket, received);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_memory_equal(data.data(), received.data(), data.size());
}

// Pausing AcceptHandshake once leaves ReadSome and WriteSome to resume the
// handshake (upstream c0a0459).
void PauseFirstClientHello(TSslContext& ctx, bool* paused) {
    SSL_CTX_set_client_hello_cb(ctx.Ctx, [](SSL*, int*, void* arg) {
        return std::exchange(*static_cast<bool*>(arg), true) ? SSL_CLIENT_HELLO_SUCCESS : SSL_CLIENT_HELLO_RETRY;
    }, paused);
}

template<typename TPoller>
void ssl_handshake_failure(bool dropOnError) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    int port = getport();
    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();
    TSocket client(NNet::TAddress{"127.0.0.1", port}, loop.Poller());

    TSslContext clientCtx = TSslContext::Client();
    TSslContext serverCtx = TSslContext::ServerFromMem(testMemCert, testMemKey);
    bool paused = false;
    PauseFirstClientHello(serverCtx, &paused);
    // The client has no certificate, so the resumed handshake fails.
    SSL_CTX_set_verify(serverCtx.Ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);

    TFuture<void> h1 = [](TSocket&& client, TSslContext& ctx) -> TFuture<void>
    {
        auto sslClient = TSslSocket(std::move(client), ctx);
        try { co_await sslClient.Connect(); } catch (const std::exception&) { }
    }(std::move(client), clientCtx);

    int failed = 0;
    TFuture<void> h2 = [](TSocket& server, TSslContext& ctx, bool dropOnError, int& failed) -> TFuture<void>
    {
        std::optional<TSslSocket<TSocket>> sslServer;
        sslServer.emplace(std::move(co_await server.Accept()), ctx);
        try {
            co_await sslServer->AcceptHandshake();
        } catch (const std::exception&) { }

        char buf[16];
        auto reader = sslServer->ReadSome(buf, sizeof(buf));
        auto writer = sslServer->WriteSome("x", 1);
        try {
            co_await reader;
        } catch (const std::exception&) {
            failed++;
        }
        if (dropOnError) {
            // While the waiters are being resumed, destroy the socket with the
            // writer still waiting, then the writer.
            sslServer.reset();
            co_return;
        }
        try {
            co_await writer;
        } catch (const std::exception&) {
            failed++;
        }
    }(socket, serverCtx, dropOnError, failed);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!(h1.done() && h2.done()) && std::chrono::steady_clock::now() < deadline) {
        loop.Step();
    }

    assert_true(h1.done() && h2.done());
    assert_true(paused);
    assert_int_equal(dropOnError ? 1 : 2, failed);
}

template<typename TPoller>
void test_ssl_handshake_failure_resumes_waiters(void**) {
    ssl_handshake_failure<TPoller>(false);
}

template<typename TPoller>
void test_ssl_handshake_failure_drop_connection(void**) {
    ssl_handshake_failure<TPoller>(true);
}

template<typename TPoller>
void test_ssl_handshake_waiter_reenters(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;

    int port = getport();
    TLoop loop;
    TSocket socket(NNet::TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();
    TSocket client(NNet::TAddress{"127.0.0.1", port}, loop.Poller());

    TSslContext clientCtx = TSslContext::Client();
    TSslContext serverCtx = TSslContext::ServerFromMem(testMemCert, testMemKey);
    bool paused = false;
    PauseFirstClientHello(serverCtx, &paused);

    TFuture<void> h1 = [](TSocket&& client, TSslContext& ctx) -> TFuture<void>
    {
        auto sslClient = TSslSocket(std::move(client), ctx);
        co_await sslClient.Connect();
        char ch = 0;
        co_await TByteReader(sslClient).Read(&ch, 1);
        co_await TByteWriter(sslClient).Write(&ch, 1);
    }(std::move(client), clientCtx);

    char echo = 0;
    TFuture<void> h2 = [](TSocket& server, TSslContext& ctx, char& echo) -> TFuture<void>
    {
        auto sslServer = TSslSocket(std::move(co_await server.Accept()), ctx);
        try {
            co_await sslServer.AcceptHandshake();
        } catch (const std::exception&) { }

        // On readiness pollers WriteSome completes inside its resume by the
        // handshake, so the read enters WaitHandshake again while the waiters
        // are being resumed.
        co_await sslServer.WriteSome("k", 1);
        co_await TByteReader(sslServer).Read(&echo, 1);
    }(socket, serverCtx, echo);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!(h1.done() && h2.done()) && std::chrono::steady_clock::now() < deadline) {
        loop.Step();
    }

    assert_true(h1.done() && h2.done());
    assert_true(paused);
    assert_int_equal('k', echo);
}

template<typename TPoller>
void test_future_chaining(void**) {
    TFuture<int> intFuture = []() -> TFuture<int> {
        co_return 1;
    }();

    TFuture<double> doubleFuture = intFuture.Apply([](int value) -> double {
        return value * 1.5;
    });

    double val = -1;
    [&](TFuture<double>&& f, double* val) -> TFuture<void> {
        *val = co_await f;
    }(std::move(doubleFuture), &val);

    assert_true(std::abs(val - 1.5) < 1e-13);
}

template<typename TPoller>
void test_futures_any(void**) {
    using TLoop = TLoop<TPoller>;
    TLoop loop;

    int ok = 0;
    TFuture<void> h2 = [](TPoller& poller, int* ok) -> TFuture<void> {
        std::vector<TFuture<void>> futures;
        futures.emplace_back([](TPoller& poller) -> TFuture<void> {
            co_await poller.Sleep(std::chrono::milliseconds(100));
            co_return;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<void> {
            co_await poller.Sleep(std::chrono::milliseconds(200));
            co_return;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<void> {
            co_await poller.Sleep(std::chrono::milliseconds(201));
            co_return;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<void> {
            co_await poller.Sleep(std::chrono::milliseconds(202));
            co_return;
        }(poller));
        co_await Any(std::move(futures));
        *ok = 1;
        co_return;
    }(loop.Poller(), &ok);

    while (!h2.done()) {
        loop.Step();
    }

    while (loop.Poller().TimersSize() > 0) {
        loop.Step();
    }

    assert_true(ok == 1);
}

template<typename TPoller>
void test_futures_any_result(void**) {
    using TLoop = TLoop<TPoller>;
    TLoop loop;

    int ok = 0;
    TFuture<void> h2 = [](TPoller& poller, int* ok) -> TFuture<void> {
        std::vector<TFuture<int>> futures;
        futures.emplace_back([](TPoller& poller) -> TFuture<int> {
            co_await poller.Sleep(std::chrono::milliseconds(204));
            co_return 1;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<int> {
            co_await poller.Sleep(std::chrono::milliseconds(100));
            co_return 2;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<int> {
            co_await poller.Sleep(std::chrono::milliseconds(201));
            co_return 3;
        }(poller));
        futures.emplace_back([](TPoller& poller) -> TFuture<int> {
            co_await poller.Sleep(std::chrono::milliseconds(202));
            co_return 4;
        }(poller));
        *ok = co_await Any(std::move(futures));
        co_return;
    }(loop.Poller(), &ok);

    while (!h2.done()) {
        loop.Step();
    }

    while (loop.Poller().TimersSize() > 0) {
        loop.Step();
    }

    assert_true(ok == 2);
}

template<typename TPoller>
void test_futures_any_same_wakeup(void**) {
    using TLoop = TLoop<TPoller>;
    TLoop loop;

    int ok = 0;
    TFuture<void> h2 = [](TPoller& poller, int* ok) -> TFuture<void> {
        std::vector<TFuture<void>> futures;
        auto until = TClock::now() + std::chrono::milliseconds(100);
        futures.emplace_back([](TPoller& poller, TTime until, int* ok) -> TFuture<void> {
            co_await poller.Sleep(until);
            (*ok)++;
            co_return;
        }(poller, until, ok));
        futures.emplace_back([](TPoller& poller, TTime until, int* ok) -> TFuture<void> {
            co_await poller.Sleep(until);
            (*ok)++;
            co_return;
        }(poller, until, ok));
        futures.emplace_back([](TPoller& poller, TTime until, int* ok) -> TFuture<void> {
            co_await poller.Sleep(until);
            (*ok)++;
            co_return;
        }(poller, until, ok));
        futures.emplace_back([](TPoller& poller, TTime until, int* ok) -> TFuture<void> {
            co_await poller.Sleep(until);
            (*ok)++;
            co_return;
        }(poller, until, ok));
        co_await Any(std::move(futures));
        (*ok)++;
        co_return;
    }(loop.Poller(), &ok);

    while (!h2.done()) {
        loop.Step();
    }

    while (loop.Poller().TimersSize() > 0) {
        loop.Step();
    }

    assert_true(ok == 2);
}

template<typename TPoller>
void test_futures_all(void**) {
    std::vector<int> r;
    TFuture<void> h1 = [](std::vector<int>* r) -> TFuture<void> {
        std::vector<TFuture<int>> futures;
        futures.emplace_back([]() -> TFuture<int> { co_return 1; }());
        futures.emplace_back([]() -> TFuture<int> { co_return 2; }());
        futures.emplace_back([]() -> TFuture<int> { co_return 3; }());
        futures.emplace_back([]() -> TFuture<int> { co_return 4; }());
        *r = co_await All(std::move(futures));
        co_return;
    }(&r);

    assert_true(r == (std::vector<int>{1, 2, 3, 4}));

    int ok = 0;
    TFuture<void> h2 = [](int* ok) -> TFuture<void> {
        std::vector<TFuture<void>> futures;
        futures.emplace_back([]() -> TFuture<void> { co_return; }());
        futures.emplace_back([]() -> TFuture<void> { co_return; }());
        futures.emplace_back([]() -> TFuture<void> { co_return; }());
        futures.emplace_back([]() -> TFuture<void> { co_return; }());
        co_await All(std::move(futures));
        *ok = 1;
        co_return;
    }(&ok);

    assert_true(ok == 1);
}

#ifdef __linux__

namespace {

struct TTestSuspendPromise;

struct TTestSuspendTask : std::coroutine_handle<TTestSuspendPromise>
{
    using promise_type = TTestSuspendPromise;
};

struct TTestSuspendPromise
{
    TTestSuspendTask get_return_object() { return { TTestSuspendTask::from_promise(*this) }; }
    std::suspend_always initial_suspend() { return {}; }
    std::suspend_always final_suspend() noexcept { return {}; }
    void return_void() {}
    void unhandled_exception() {}
};

} // namespace

void test_uring_create(void**) {
    TUring uring(256);
}

void test_uring_write(void**) {
    TUring uring(256);
    char buf[1] = {'e'};
    char rbuf[1] = {'k'};
    int p[2];
    assert_int_equal(0, pipe(p));
    uring.Write(p[1], buf, 1, nullptr);
    assert_int_equal(uring.Wait(), 1);
    int err = read(p[0], rbuf, 1);
    assert_true(rbuf[0] == 'e');
}

void test_uring_read(void**) {
    TUring uring(256);
    char buf[1] = {'e'};
    char rbuf[1] = {'k'};
    int p[2];
    assert_int_equal(0, pipe(p));
    assert_int_equal(1, write(p[1], buf, 1));
    uring.Read(p[0], rbuf, 1, nullptr);
    assert_int_equal(uring.Wait(), 1);
    assert_true(rbuf[0] == 'e');
}

void test_uring_read_more_than_write(void**) {
    TUring uring(256);
    char buf[1] = {'e'};
    char rbuf[10] = "test test";
    int p[2];
    assert_int_equal(0, pipe(p));
    assert_int_equal(1, write(p[1], buf, 1));
    TFuture<void> h = []() -> TFuture<void> { co_return; }();
    uring.Read(p[0], rbuf, sizeof(rbuf), h.raw());
    assert_int_equal(uring.Wait(), 1);
    assert_int_equal(uring.Result(), 1);
    assert_true(rbuf[0] == 'e');
}

void test_uring_write_resume(void**) {
    TUring uring(256);
    char buf[1] = {'e'};
    char rbuf[1] = {'k'};
    int p[2];
    assert_int_equal(0, pipe(p));
    int r = 31337;
    TFuture<void> h = [](TUring* uring, int* r) -> TFuture<void> {
        co_await std::suspend_always();
        *r = uring->Result();
        co_return;
    }(&uring, &r);
    uring.Write(p[1], buf, 1, h.raw());
    assert_true(!h.done());
    assert_int_equal(uring.Wait(), 1);
    uring.WakeupReadyHandles();
    int err = read(p[0], rbuf, 1);
    assert_true(rbuf[0] == 'e');
    assert_int_equal(r, 1);
    assert_true(h.done());
}

void test_uring_read_resume(void**) {
    TUring uring(256);
    char buf[1] = {'e'};
    char rbuf[1] = {'k'};
    int p[2];
    assert_int_equal(0, pipe(p));
    int r = 31337;
    TFuture<void> h = [](TUring* uring, int* r) -> TFuture<void> {
        co_await std::suspend_always();
        *r = uring->Result();
        co_return;
    }(&uring, &r);
    assert_int_equal(1, write(p[1], buf, 1));
    uring.Read(p[0], rbuf, 1, h.raw());
    assert_true(!h.done());
    assert_int_equal(uring.Wait(), 1);
    uring.WakeupReadyHandles();
    assert_true(rbuf[0] == 'e');
    assert_int_equal(r, 1);
    assert_true(h.done());
}

void test_uring_no_sqe(void** ) {
    TUring uring(1);
    char rbuf[1] = {'k'};
    int p[2]; assert_int_equal(0, pipe(p));
    assert_int_equal(1, write(p[1], rbuf, 1));
    assert_int_equal(1, write(p[1], rbuf, 1));
    uring.Read(p[0], rbuf, 1, nullptr);
    uring.Read(p[0], rbuf, 1, nullptr);
    int k = uring.Wait();
    assert_true(k == 1 || k == 2);
    if (k == 1) {
        assert_int_equal(1, uring.Wait());
    }
}

template<typename TPoller>
void test_remote_disconnect(void**) {
    bool changed = false;
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    int port = getport();
    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller());
    socket.Bind();
    socket.Listen();

    TFuture<void> h1 = [](TPoller& poller, bool *changed, int port) -> TFuture<void>
    {
        auto clientSocket = TSocket(TAddress{"127.0.0.1", port}, poller);
        co_await clientSocket.Connect();
        co_await clientSocket.Monitor();
        *changed = true;
        co_return;
    }(loop.Poller(), &changed, port);

    TFuture<void> h2 = [](TSocket* socket) -> TFuture<void>
    {
        auto clientSocket = co_await socket->Accept();
        clientSocket.Close();
        co_return;
    }(&socket);

    while (!(h1.done() && h2.done())) {
        loop.Step();
    }

    assert_true(changed);
}

#ifdef __linux__
namespace {

// Suspends until the poller resumes it as a waiter of the given kind on fd.
struct TWaitFor {
    TPollerBase* Poller;
    int Fd;
    int Type;
    bool await_ready() { return false; }
    void await_suspend(std::coroutine_handle<> h) {
        if (Type == TEvent::READ) Poller->AddRead(Fd, h);
        else if (Type == TEvent::WRITE) Poller->AddWrite(Fd, h);
        else Poller->AddRemoteHup(Fd, h);
    }
    void await_resume() { }
};

// A connected socket pair whose first socket cannot write more.
std::array<int, 2> FullSocketPair() {
    int fds[2];
    assert_int_equal(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds));
    char chunk[4096] = {};
    while (write(fds[0], chunk, sizeof(chunk)) > 0) { }
    assert_int_equal(EAGAIN, errno);
    return {fds[0], fds[1]};
}

} // namespace

template<typename TPoller>
void test_waiters_of_one_descriptor_keep_each_other(void**) {
    using TLoop = TLoop<TPoller>;
    TLoop loop;
    auto [fd, peer] = FullSocketPair();

    auto wait = [](TPollerBase* poller, int fd, int type, bool* woke) -> TFuture<void> {
        co_await TWaitFor{poller, fd, type};
        *woke = true;
    };
    bool read = false, written = false;
    // Both waiters are registered in the same Poll(), the reader first.
    TFuture<void> reader = wait(&loop.Poller(), fd, TEvent::READ, &read);
    TFuture<void> writer = wait(&loop.Poller(), fd, TEvent::WRITE, &written);
    loop.Step();
    assert_false(read || written);

    // The descriptor becomes readable while the writer still waits.
    assert_int_equal(1, write(peer, "x", 1));
    for (int i = 0; i < 20 && !read; ++i) {
        loop.Step();
    }
    assert_true(read);
    assert_false(written);

    char drain[4096];
    while (::read(peer, drain, sizeof(drain)) > 0) { }
    for (int i = 0; i < 20 && !written; ++i) {
        loop.Step();
    }
    assert_true(written);
    close(fd);
    close(peer);
}

template<typename TPoller>
void test_hangup_wakes_writer_and_hangup_waiter(void**) {
    using TLoop = TLoop<TPoller>;
    TLoop loop;
    auto [fd, peer] = FullSocketPair();

    auto wait = [](TPollerBase* poller, int fd, int type, bool* woke) -> TFuture<void> {
        co_await TWaitFor{poller, fd, type};
        *woke = true;
    };
    bool hangup = false, written = false;
    TFuture<void> monitor = wait(&loop.Poller(), fd, TEvent::RHUP, &hangup);
    TFuture<void> writer = wait(&loop.Poller(), fd, TEvent::WRITE, &written);
    loop.Step();
    assert_false(hangup || written);

    close(peer);
    for (int i = 0; i < 20 && !(hangup && written); ++i) {
        loop.Step();
    }
    assert_true(hangup);
    assert_true(written);
    close(fd);
}
#endif

#ifdef __linux__
template<typename TPoller>
void test_error_only_event_wakes_reader(void**) {
    using TLoop = TLoop<TPoller>;
    using TSocket = typename TPoller::TSocket;
    // A port with no listener: bind a datagram socket, read its port, close it.
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    assert_true(probe >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert_int_equal(0, bind(probe, (sockaddr*)&addr, sizeof(addr)));
    socklen_t len = sizeof(addr);
    assert_int_equal(0, getsockname(probe, (sockaddr*)&addr, &len));
    int port = ntohs(addr.sin_port);
    close(probe);

    TLoop loop;
    TSocket socket(TAddress{"127.0.0.1", port}, loop.Poller(), SOCK_DGRAM);
    TFuture<void> connect = [](TSocket* socket) -> TFuture<void> {
        co_await socket->Connect();
    }(&socket);
    while (!connect.done()) {
        loop.Step();
    }

    std::error_code err;
    TFuture<void> reader = [](TSocket* socket, std::error_code* err) -> TFuture<void> {
        char buf[16];
        try {
            co_await socket->ReadSome(buf, sizeof(buf), TClock::now() + std::chrono::seconds(2));
        } catch (const std::system_error& ex) {
            *err = ex.code();
        }
    }(&socket, &err);
    assert_false(reader.done());

    // The port-unreachable reply leaves an error on the socket and nothing to
    // read, so the backend reports only an error for the waiting reader.
    assert_int_equal(1, send(socket.Fd(), "x", 1, 0));

    while (!reader.done()) {
        loop.Step();
    }
    assert_int_equal(ECONNREFUSED, err.value());
}
#endif

#ifdef __linux__
void test_epoll_removal_after_descriptor_reuse_is_safe(void**) {
    TEPoll poller;
    int descriptors[2];
    assert_int_equal(pipe(descriptors), 0);
    const int closedDescriptor = descriptors[0];

    poller.AddRead(closedDescriptor, std::noop_coroutine());
    assert_int_equal(close(closedDescriptor), 0);
    const int replacementDescriptor = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert_int_equal(replacementDescriptor, closedDescriptor);

    poller.RemoveEvent(closedDescriptor);
    poller.Poll();

    assert_int_equal(close(replacementDescriptor), 0);
    assert_int_equal(close(descriptors[1]), 0);
}
#endif

/* temporary disable
void test_uring_cancel(void** ) {
    TUring uring(16);
    DISABLE_URING1

    char rbuf[1] = {'k'};
    int p[2]; assert_int_equal(0, pipe(p));
    assert_int_equal(1, write(p[1], rbuf, 1));
    assert_int_equal(1, write(p[1], rbuf, 1));
    TTestSuspendTask h = []() -> TTestSuspendTask { co_return; }();
    uring.Read(p[0], rbuf, 1, h);
    uring.Cancel(h);
    assert_int_equal(1, uring.Wait());
    assert_true(rbuf[0] == 'k');
    h.destroy();
}
*/

#endif

#define my_unit_test(f, a) { #f "(" #a ")", f<a>, NULL, NULL, NULL }
#define my_unit_test2(f, a, b) \
    { #f "(" #a ")", f<a>, NULL, NULL, NULL }, \
    { #f "(" #b ")", f<b>, NULL, NULL, NULL }
#define my_unit_test3(f, a, b, c) \
    { #f "(" #a ")", f<a>, NULL, NULL, NULL }, \
    { #f "(" #b ")", f<b>, NULL, NULL, NULL }, \
    { #f "(" #c ")", f<c>, NULL, NULL, NULL }
#define my_unit_test4(f, a, b, c, d) \
    { #f "(" #a ")", f<a>, NULL, NULL, NULL }, \
    { #f "(" #b ")", f<b>, NULL, NULL, NULL }, \
    { #f "(" #c ")", f<c>, NULL, NULL, NULL }, \
    { #f "(" #d ")", f<d>, NULL, NULL, NULL }

#ifdef __linux__
#define my_unit_poller(f) my_unit_test4(f, TSelect, TPoll, TEPoll, TUring)
#elif defined(__APPLE__) || defined(__FreeBSD__)
#define my_unit_poller(f) my_unit_test3(f, TSelect, TPoll, TKqueue)
#elif defined(_WIN32)
#define my_unit_poller(f) my_unit_test4(f, TSelect, TPoll, TEPoll, TIOCp)
#else
#define my_unit_poller(f) my_unit_test2(f, TSelect, TPoll)
#endif

int main() {
    TInitializer init;

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_addr),
        cmocka_unit_test(test_addr6),
        cmocka_unit_test(test_bad_addr),
        cmocka_unit_test(test_host_port_parsing),
        cmocka_unit_test(test_dns_name_encoding_enforces_wire_limits_and_absolute_names),
        cmocka_unit_test(test_timespec),
        cmocka_unit_test(test_line_splitter),
        cmocka_unit_test(test_zero_copy_line_splitter),
        cmocka_unit_test(test_line_splitter_line_at_buffer_end),
        cmocka_unit_test(test_self_id),
        cmocka_unit_test(test_resolv_nameservers),
        my_unit_poller(test_listen),
        my_unit_poller(test_timeout),
        my_unit_poller(test_timeout2),
        my_unit_poller(test_accept),
#ifndef _WIN32
        my_unit_poller(test_tcp_nodelay),
        my_unit_poller(test_socket_cloexec),
        my_unit_poller(test_close_after_registration_removal),
#endif
        my_unit_poller(test_write_after_connect),
        my_unit_poller(test_write_after_accept),
        my_unit_poller(test_connection_timeout),
        my_unit_poller(test_remove_connection_timeout),
        my_unit_poller(test_connection_refused_on_write),
        my_unit_poller(test_connection_refused_on_read),
        my_unit_poller(test_read_write_same_socket),
        my_unit_poller(test_read_write_full),
        my_unit_poller(test_read_write_struct),
        my_unit_poller(test_read_write_lines),
        my_unit_poller(test_future_chaining),
        my_unit_poller(test_futures_any),
        my_unit_poller(test_futures_any_result),
        my_unit_poller(test_futures_any_same_wakeup),
        my_unit_poller(test_futures_all),
#ifndef _WIN32
        my_unit_test2(test_read_write_full_ssl, TSelect, TPoll),
        my_unit_test2(test_ssl_handshake_failure_resumes_waiters, TSelect, TPoll),
        my_unit_test2(test_ssl_handshake_failure_drop_connection, TSelect, TPoll),
        my_unit_test2(test_ssl_handshake_waiter_reenters, TSelect, TPoll),
#endif
        my_unit_test2(test_resolver, TSelect, TPoll),
        my_unit_test2(test_resolve_bad_name, TSelect, TPoll),
#ifdef __linux__
        my_unit_test2(test_remote_disconnect, TPoll, TEPoll),
        my_unit_test3(test_error_only_event_wakes_reader, TSelect, TPoll, TEPoll),
        my_unit_test3(test_waiters_of_one_descriptor_keep_each_other, TSelect, TPoll, TEPoll),
        my_unit_test2(test_hangup_wakes_writer_and_hangup_waiter, TPoll, TEPoll),
        cmocka_unit_test(test_epoll_removal_after_descriptor_reuse_is_safe),
        cmocka_unit_test(test_uring_create),
        cmocka_unit_test(test_uring_write),
        cmocka_unit_test(test_uring_read),
        cmocka_unit_test(test_uring_read_more_than_write),
        cmocka_unit_test(test_uring_write_resume),
        cmocka_unit_test(test_uring_read_resume),
        cmocka_unit_test(test_uring_no_sqe),
        // cmocka_unit_test(test_uring_cancel), // temporary disable
#endif
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
