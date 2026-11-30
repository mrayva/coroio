#pragma once

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Mswsock.h> // for ConnectEx, AcceptEx
#include <io.h>
#else
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>
#endif

#include <variant>

#include "poller.hpp"

#ifdef _WIN32
int pipe(int pipes[2]);
int socketpair(int domain, int type, int protocol, SOCKET socks[2]);
int socketpair(int domain, int type, int protocol, int socks[2]);
#endif

namespace NNet {

#ifdef _WIN32
extern LPFN_CONNECTEX ConnectEx;
extern LPFN_ACCEPTEX AcceptEx;
extern LPFN_GETACCEPTEXSOCKADDRS GetAcceptExSockaddrs;
#endif

class TInitializer {
public:
    TInitializer();
#ifdef _WIN32
    ~TInitializer();
#endif
};

class TAddress {
public:
    TAddress(const std::string& addr, int port);
    TAddress(sockaddr_in addr);
    TAddress(sockaddr_in6 addr);
    TAddress(sockaddr* addr, socklen_t len);
    TAddress() = default;

    const std::variant<sockaddr_in, sockaddr_in6>& Addr() const;
    std::pair<const sockaddr*, int> RawAddr() const;
    bool operator == (const TAddress& other) const;
    int Domain() const;
    TAddress WithPort(int port) const;

    std::string ToString() const;

private:
    std::variant<sockaddr_in, sockaddr_in6> Addr_ = {};
};

class TSocketOps {
public:
    TSocketOps(TPollerBase& poller, int domain, int type);
    TSocketOps(int fd, TPollerBase& poller);
    TSocketOps() = default;

    TPollerBase* Poller() { return Poller_; }

protected:
    int Create(int domain, int type);
    int Setup(int s);

    TPollerBase* Poller_ = nullptr;
    int Fd_ = -1;
};

template<typename TSockOps>
class TSocketBase: public TSocketOps {
public:
    TSocketBase(TPollerBase& poller, int domain, int type): TSocketOps(poller, domain, type)
    { }

    TSocketBase(int fd, TPollerBase& poller): TSocketOps(fd, poller)
    { }

    TSocketBase() = default;
    TSocketBase(const TSocketBase& other) = delete;
    TSocketBase& operator=(TSocketBase& other) const = delete;

    ~TSocketBase() {
        Close();
    }

    auto ReadSome(void* buf, size_t size) {
        struct TAwaitableRead: public TAwaitable<TAwaitableRead> {
            void run() {
                this->ret = TSockOps::read(this->fd, this->b, this->s);
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddRead(this->fd, h);
            }
        };
        return TAwaitableRead{Poller_,Fd_,buf,size};
    }

    auto ReadSome(void* buf, size_t size, TTime deadline) {
        struct TAwaitableRead: public TAwaitable<TAwaitableRead> {
            TAwaitableRead(TPollerBase* poller, int fd, void* buf, size_t size, TTime deadline)
                : TAwaitable<TAwaitableRead>{poller, fd, buf, size}
                , deadline(deadline)
            { }

            void run() {
                this->ret = TSockOps::read(this->fd, this->b, this->s);
            }

            bool await_ready() {
                this->SafeRun();
                return (this->ready = (this->ret >= 0));
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddRead(this->fd, h);
                if (deadline != TTime::max()) {
                    timerId = this->poller->AddTimer(deadline, h);
                    timerRegistered = true;
                }
            }

            ssize_t await_resume() {
                const bool timedOut = timerRegistered && this->poller->RemoveTimer(timerId, deadline);
                timerRegistered = false;
                if (timedOut) {
                    this->poller->RemoveEvent(this->fd);
                    throw std::system_error(std::make_error_code(std::errc::timed_out));
                }
                if (!this->ready) this->SafeRun();
                return this->ret;
            }

            TTime deadline;
            unsigned timerId = 0;
            bool timerRegistered = false;
        };
        return TAwaitableRead{Poller_, Fd_, buf, size, deadline};
    }

    // force read on next loop iteration
    auto ReadSomeYield(void* buf, size_t size) {
        struct TAwaitableRead: public TAwaitable<TAwaitableRead> {
            bool await_ready() {
                return (this->ready = false);
            }

            void run() {
                this->ret = TSockOps::read(this->fd, this->b, this->s);
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddRead(this->fd, h);
            }
        };
        return TAwaitableRead{Poller_,Fd_,buf,size};
    }

    auto WriteSome(const void* buf, size_t size) {
        struct TAwaitableWrite: public TAwaitable<TAwaitableWrite> {
            void run() {
                this->ret = TSockOps::write(this->fd, this->b, this->s);
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddWrite(this->fd, h);
            }
        };
        return TAwaitableWrite{Poller_,Fd_,const_cast<void*>(buf),size};
    }

    auto WriteSome(const void* buf, size_t size, TTime deadline) {
        struct TAwaitableWrite: public TAwaitable<TAwaitableWrite> {
            TAwaitableWrite(TPollerBase* poller, int fd, const void* buf, size_t size, TTime deadline)
                : TAwaitable<TAwaitableWrite>{poller, fd, const_cast<void*>(buf), size}
                , deadline(deadline)
            { }

            void run() {
                this->ret = TSockOps::write(this->fd, this->b, this->s);
            }

            bool await_ready() {
                this->SafeRun();
                return (this->ready = (this->ret >= 0));
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddWrite(this->fd, h);
                if (deadline != TTime::max()) {
                    timerId = this->poller->AddTimer(deadline, h);
                    timerRegistered = true;
                }
            }

            ssize_t await_resume() {
                const bool timedOut = timerRegistered && this->poller->RemoveTimer(timerId, deadline);
                timerRegistered = false;
                if (timedOut) {
                    this->poller->RemoveEvent(this->fd);
                    throw std::system_error(std::make_error_code(std::errc::timed_out));
                }
                if (!this->ready) this->SafeRun();
                return this->ret;
            }

            TTime deadline;
            unsigned timerId = 0;
            bool timerRegistered = false;
        };
        return TAwaitableWrite{Poller_, Fd_, buf, size, deadline};
    }

    auto WriteSomeYield(const void* buf, size_t size) {
        struct TAwaitableWrite: public TAwaitable<TAwaitableWrite> {
            bool await_ready() {
                return (this->ready = false);
            }

            void run() {
                this->ret = TSockOps::write(this->fd, this->b, this->s);
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddWrite(this->fd, h);
            }
        };
        return TAwaitableWrite{Poller_,Fd_,const_cast<void*>(buf),size};
    }

    auto Monitor() {
        struct TAwaitableClose: public TAwaitable<TAwaitableClose> {
            void run() {
                this->ret = true;
            }

            void await_suspend(std::coroutine_handle<> h) {
                this->poller->AddRemoteHup(this->fd, h);
            }
        };
        return TAwaitableClose{Poller_,Fd_};
    }

    void Close()
    {
        if (Fd_ >= 0) {
            // The poller closes it once its registration is removed.
            Poller_->Close(Fd_, TSockOps::CloseType);
            Fd_ = -1;
        }
    }

protected:
    template<typename T>
    struct TAwaitable {
        bool await_ready() {
            SafeRun();
            return (ready = (ret >= 0));
        }

        int await_resume() {
            if (!ready) {
                SafeRun();
            }
            return ret;
        }

        void SafeRun() {
            ((T*)this)->run();
#ifdef _WIN32
            if (ret < 0 && WSAGetLastError() != WSAEWOULDBLOCK ) {
                throw std::system_error(WSAGetLastError(), std::generic_category());
            }
#else
            if (ret < 0 && !(errno==EINTR||errno==EAGAIN||errno==EINPROGRESS)) {
                throw std::system_error(errno, std::generic_category());
            }
#endif
        }

        TPollerBase* poller = nullptr;
        int fd = -1;
        void* b = nullptr; size_t s = 0;
        int ret = -1;
        bool ready = false;
    };
};

class TFileOps {
public:
    static constexpr int CloseType = TEvent::CLOSE_FILE; ///< Passed to TPollerBase::Close().
    static auto read(int fd, void* buf, size_t count) {
        return ::read(fd, buf, count);
    }

    static auto write(int fd, const void* buf, size_t count) {
        return ::write(fd, buf, count);
    }

    static auto close(int fd) {
        return ::close(fd);
    }
};

class TFileHandle: public TSocketBase<TFileOps> {
public:
    TFileHandle(int fd, TPollerBase& poller)
        : TSocketBase(fd, poller)
    { }

    TFileHandle(TFileHandle&& other);
    TFileHandle& operator=(TFileHandle&& other);

    TFileHandle() = default;
};

class TSockOps {
public:
    static constexpr int CloseType = TEvent::CLOSE_SOCKET; ///< Passed to TPollerBase::Close().
    static auto read(int fd, void* buf, size_t count) {
        return ::recv(fd, static_cast<char*>(buf), count, 0);
    }

    static auto write(int fd, const void* buf, size_t count) {
#ifdef MSG_NOSIGNAL
        return ::send(fd, static_cast<const char*>(buf), count, MSG_NOSIGNAL);
#else
        return ::send(fd, static_cast<const char*>(buf), count, 0);
#endif
    }

    static auto close(int fd) {
        if (fd >= 0) {
#ifdef _WIN32
            ::closesocket(fd);
#else
            ::close(fd);
#endif
        }
    }
};

class TSocket: public TSocketBase<TSockOps> {
public:
    using TPoller = TPollerBase;

    TSocket() = default;

    TSocket(TAddress&& addr, TPollerBase& poller, int type = SOCK_STREAM);
    TSocket(const TAddress& addr, int fd, TPollerBase& poller);
    TSocket(const TAddress& addr, TPollerBase& poller, int type = SOCK_STREAM);

    TSocket(TSocket&& other);
    TSocket& operator=(TSocket&& other);

    auto Connect(TTime deadline = TTime::max()) {
        struct TAwaitable {
            bool await_ready() {
                int ret = connect(fd, addr.first, addr.second);
#ifdef _WIN32
                if (ret < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                    throw std::system_error(WSAGetLastError(), std::generic_category(), "connect");
                }
#else
                if (ret < 0 && !(errno == EINTR||errno==EAGAIN||errno==EINPROGRESS)) {
                    throw std::system_error(errno, std::generic_category(), "connect");
                }
#endif
                return ret >= 0;
            }

            void await_suspend(std::coroutine_handle<> h) {
                poller->AddWrite(fd, h);
                if (deadline != TTime::max()) {
                    timerId = poller->AddTimer(deadline, h);
                    timerRegistered = true;
                }
            }

            void await_resume() {
                const bool timedOut = timerRegistered && poller->RemoveTimer(timerId, deadline);
                timerRegistered = false;
                if (timedOut) {
                    poller->RemoveEvent(fd);
                    throw std::system_error(std::make_error_code(std::errc::timed_out));
                }

                int socketError = 0;
#ifdef _WIN32
                int errorSize = sizeof(socketError);
                if (::getsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_ERROR,
                        reinterpret_cast<char*>(&socketError), &errorSize) == SOCKET_ERROR)
                    throw std::system_error(WSAGetLastError(), std::generic_category(), "getsockopt(SO_ERROR)");
#else
                socklen_t errorSize = sizeof(socketError);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorSize) < 0)
                    throw std::system_error(errno, std::generic_category(), "getsockopt(SO_ERROR)");
#endif
                if (socketError)
                    throw std::system_error(socketError, std::generic_category(), "connect");
            }

            TPollerBase* poller;
            int fd;
            std::pair<const sockaddr*, int> addr;
            TTime deadline;
            unsigned timerId = 0;
            bool timerRegistered = false;
        };
        return TAwaitable{Poller_, Fd_, Addr_.RawAddr(), deadline};
    }

    auto Accept(TTime deadline = TTime::max()) {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->AddRead(fd, h);
                if (deadline != TTime::max()) {
                    timerId = poller->AddTimer(deadline, h);
                    timerRegistered = true;
                }
            }
            TSocket await_resume() {
                const bool timedOut = timerRegistered && poller->RemoveTimer(timerId, deadline);
                timerRegistered = false;
                if (timedOut) {
                    poller->RemoveEvent(fd);
                    throw std::system_error(std::make_error_code(std::errc::timed_out));
                }
                char clientaddr[sizeof(sockaddr_in6)];
                socklen_t len = sizeof(sockaddr_in6);

                int clientfd = accept(fd, reinterpret_cast<sockaddr*>(&clientaddr[0]), &len);
                if (clientfd < 0) {
                    throw std::system_error(errno, std::generic_category(), "accept");
                }

                return TSocket{TAddress{reinterpret_cast<sockaddr*>(&clientaddr[0]), len}, clientfd, *poller};
            }

            TPollerBase* poller;
            int fd;
            TTime deadline;
            unsigned timerId = 0;
            bool timerRegistered = false;
        };

        return TAwaitable{Poller_, Fd_, deadline};
    }

    void Bind();
    void Listen(int backlog = 128);
    const TAddress& Addr() const;
    int Fd() const;

protected:
    TAddress Addr_;
};

template<typename T>
class TPollerDrivenSocket: public TSocket
{
public:
    using TPoller = T;

    TPollerDrivenSocket(TAddress addr, T& poller)
        : TSocket(std::move(addr), poller)
        , Poller_(&poller)
    {
        Poller_->Register(Fd_);
    }

    TPollerDrivenSocket(const TAddress& addr, int fd, T& poller)
        : TSocket(addr, fd, poller)
        , Poller_(&poller)
    {
        Poller_->Register(Fd_);
    }

    TPollerDrivenSocket(int fd, T& poller)
        : TSocket({}, fd, poller)
        , Poller_(&poller)
    {
        Poller_->Register(Fd_);
    }

    TPollerDrivenSocket() = default;

    auto Accept() {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->Accept(fd, reinterpret_cast<sockaddr*>(&addr[0]), &len, h);
            }

            TPollerDrivenSocket<T> await_resume() {
                int clientfd = poller->Result();
                if (clientfd < 0) {
                    throw std::system_error(-clientfd, std::generic_category(), "accept");
                }

                return TPollerDrivenSocket<T>{TAddress{reinterpret_cast<sockaddr*>(&addr[0]), len}, clientfd, *poller};
            }

            T* poller;
            int fd;

            char addr[2*(sizeof(sockaddr_in6)+16)] = {0}; // use additional memory for windows
            socklen_t len = sizeof(addr);
        };

        return TAwaitable{Poller_, Fd_};
    }

    auto Connect(TTime deadline = TTime::max()) {
        struct TAwaitable {
            bool await_ready() const { return false; }

            void await_suspend(std::coroutine_handle<> h) {
                poller->Connect(fd, addr.first, addr.second, h);
                if (deadline != TTime::max()) {
                    timerId = poller->AddTimer(deadline, h);
                }
            }

            void await_resume() {
                if (deadline != TTime::max() && poller->RemoveTimer(timerId, deadline)) {
                    poller->Cancel(fd);
                    throw std::system_error(std::make_error_code(std::errc::timed_out));
                }
                int ret = poller->Result();
                if (ret < 0) {
                    throw std::system_error(-ret, std::generic_category(), "connect");
                }
            }

            T* poller;
            int fd;
            std::pair<const sockaddr*, int> addr;
            TTime deadline;
            unsigned timerId = 0;
        };
        return TAwaitable{Poller_, Fd_, Addr().RawAddr(), deadline};
    }

    auto ReadSome(void* buf, size_t size) {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->Recv(fd, buf, size, h);
            }

            ssize_t await_resume() {
                int ret = poller->Result();
                if (ret < 0) {
                    throw std::system_error(-ret, std::generic_category());
                }
                return ret;
            }

            T* poller;
            int fd;

            void* buf;
            size_t size;
        };

        return TAwaitable{Poller_, Fd_, buf, size};
    }

    auto WriteSome(const void* buf, size_t size) {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->Send(fd, buf, size, h);
            }

            ssize_t await_resume() {
                int ret = poller->Result();
                if (ret < 0) {
                    throw std::system_error(-ret, std::generic_category());
                }
                return ret;
            }

            T* poller;
            int fd;

            const void* buf;
            size_t size;
        };

        return TAwaitable{Poller_, Fd_, buf, size};
    }

    auto WriteSomeYield(const void* buf, size_t size) {
        return WriteSome(buf, size);
    }

    auto ReadSomeYield(void* buf, size_t size) {
        return ReadSome(buf, size);
    }

private:
    T* Poller_;
};

template<typename T>
class TPollerDrivenFileHandle: public TFileHandle
{
public:
    using TPoller = T;

    TPollerDrivenFileHandle(int fd, T& poller)
        : TFileHandle(fd, poller)
        , Poller_(&poller)
    { }

    auto ReadSome(void* buf, size_t size) {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->Read(fd, buf, size, h);
            }

            ssize_t await_resume() {
                int ret = poller->Result();
                if (ret < 0) {
                    throw std::system_error(-ret, std::generic_category());
                }
                return ret;
            }

            T* poller;
            int fd;

            void* buf;
            size_t size;
        };

        return TAwaitable{Poller_, Fd_, buf, size};
    }

    auto WriteSome(const void* buf, size_t size) {
        struct TAwaitable {
            bool await_ready() const { return false; }
            void await_suspend(std::coroutine_handle<> h) {
                poller->Write(fd, buf, size, h);
            }

            ssize_t await_resume() {
                int ret = poller->Result();
                if (ret < 0) {
                    throw std::system_error(-ret, std::generic_category());
                }
                return ret;
            }

            T* poller;
            int fd;

            const void* buf;
            size_t size;
        };

        return TAwaitable{Poller_, Fd_, buf, size};
    }

    auto WriteSomeYield(const void* buf, size_t size) {
        return WriteSome(buf, size);
    }

    auto ReadSomeYield(void* buf, size_t size) {
        return ReadSome(buf, size);
    }

private:
    T* Poller_;
};

} // namespace NNet
