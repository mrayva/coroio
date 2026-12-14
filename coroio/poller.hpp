#pragma once

#include <algorithm>
#include <chrono>
#include <iostream>
#include <vector>
#include <map>
#include <queue>
#include <assert.h>

#include "base.hpp"

#ifdef Yield
#undef Yield
#endif

namespace NNet {

namespace NDetail {
void CloseDescriptor(int fd, bool file); ///< TFileOps::close or TSockOps::close.
} // namespace NDetail

class TPollerBase {
public:
    TPollerBase() = default;
    TPollerBase(const TPollerBase& ) = delete;
    TPollerBase& operator=(const TPollerBase& ) = delete;

    /// Closes what Close() queued and no Poll() applied.
    ~TPollerBase() {
        CloseQueued();
    }

    unsigned AddTimer(TTime deadline, THandle h) {
        Timers_.emplace(TTimer{deadline, TimerId_, h});
        return TimerId_++;
    }

    bool RemoveTimer(unsigned timerId, TTime deadline) {
        bool fired = timerId == LastFiredTimer_;
        if (!fired) {
            Timers_.emplace(TTimer{deadline, timerId, {}}); // insert empty timer before existing
        }
        return fired;
    }

    void AddRead(int fd, THandle h) {
        MaxFd_ = std::max(MaxFd_, fd);
        Changes_.emplace_back(TEvent{fd, TEvent::READ, h});
    }

    void AddWrite(int fd, THandle h) {
        MaxFd_ = std::max(MaxFd_, fd);
        Changes_.emplace_back(TEvent{fd, TEvent::WRITE, h});
    }

    void AddRemoteHup(int fd, THandle h) {
        MaxFd_ = std::max(MaxFd_, fd);
        Changes_.emplace_back(TEvent{fd, TEvent::RHUP, h});
    }

    /**
     * Closes fd after the next Poll() has removed its registration: closing
     * first would let the number be reused (for example by another thread
     * opening a file) while the backend still removes the old registration.
     * Until then fd stays open with whatever it holds, such as a listener's
     * address. ~TPollerBase closes what is still queued.
     * @param type TEvent::CLOSE_SOCKET or TEvent::CLOSE_FILE.
     */
    void Close(int fd, int type) {
        RemoveEvent(fd);
        Changes_.back().Type |= type;
    }

    void RemoveEvent(int fd) {
        // TODO: resume waiting coroutines here
        MaxFd_ = std::max(MaxFd_, fd);
        // A descriptor may be closed and reused before Poll() applies queued
        // registrations. Drop those old changes so they cannot target the new
        // object that inherited the same descriptor number.
        Changes_.erase(std::remove_if(Changes_.begin(), Changes_.end(),
            [fd](const TEvent& event) { return event.Fd == fd; }), Changes_.end());
        // Poll() may already have copied this descriptor's readiness into the
        // ready queue before a competing timer resumed its coroutine. Clear the
        // queued handles in place so the later WakeupReadyHandles pass cannot
        // resume an awaiter a second time.
        for (auto& event : ReadyEvents_)
            if (event.Fd == fd) event.Handle = {};
        Changes_.emplace_back(TEvent{fd, TEvent::READ|TEvent::WRITE|TEvent::RHUP, {}});
    }

    void RemoveEvent(THandle /*h*/) {
        // TODO: Add new vector for this type of removing
        // Will be called in destuctor of unfinished futures
    }

    auto Sleep(TTime until) {
        struct TAwaitableSleep {
            TAwaitableSleep(TPollerBase* poller, TTime n)
                : poller(poller)
                , n(n)
            { }
            ~TAwaitableSleep() {
                if (poller) {
                    poller->RemoveTimer(timerId, n);
                }
            }

            TAwaitableSleep(TAwaitableSleep&& other)
                : poller(other.poller)
                , n(other.n)
            {
                other.poller = nullptr;
            }

            TAwaitableSleep(const TAwaitableSleep&) = delete;
            TAwaitableSleep& operator=(const TAwaitableSleep&) = delete;

            bool await_ready() {
                return false;
            }

            void await_suspend(std::coroutine_handle<> h) {
                timerId = poller->AddTimer(n, h);
            }

            void await_resume() { poller = nullptr; }

            TPollerBase* poller;
            TTime n;
            unsigned timerId = 0;
        };

        return TAwaitableSleep{this,until};
    }

    template<typename Rep, typename Period>
    auto Sleep(std::chrono::duration<Rep,Period> duration) {
        return Sleep(TClock::now() + duration);
    }

    auto Yield() {
        return Sleep(TTime{});
    }

    void Wakeup(TEvent&& change) {
        change.Handle.resume();
        if (Changes_.empty() || !Changes_.back().Match(change)) {
            if (change.Fd >= 0) {
                change.Handle = {};
                Changes_.emplace_back(std::move(change));
            }
        }
    }

    void WakeupReadyHandles() {
        for (auto&& ev : ReadyEvents_) {
            if (ev.Handle) Wakeup(std::move(ev));
        }
    }

    void SetMaxDuration(std::chrono::milliseconds maxDuration) {
        MaxDuration_ = maxDuration;
        MaxDurationTs_ = GetMaxDuration(MaxDuration_);
    }

    auto TimersSize() const {
        return Timers_.size();
    }

protected:
    timespec GetTimeout() const {
        return Timers_.empty()
            ? MaxDurationTs_
            : Timers_.top().Deadline == TTime{}
                ? timespec {0, 0}
                : GetTimespec(TClock::now(), Timers_.top().Deadline, MaxDuration_);
    }

    static constexpr timespec GetMaxDuration(std::chrono::milliseconds duration) {
        auto p1 = std::chrono::duration_cast<std::chrono::seconds>(duration);
        auto p2 = std::chrono::duration_cast<std::chrono::nanoseconds>(duration - p1);
        timespec ts;
        ts.tv_sec = p1.count();
        ts.tv_nsec = p2.count();
        return ts;
    }

    void Reset() {
        // The backend applied the removals before calling this.
        CloseQueued();
        ReadyEvents_.clear();
        Changes_.clear();
        MaxFd_ = 0;
    }

    /// Makes every waiter in @p ev ready. For errors and hang-ups, often reported together:
    /// an error that wakes nobody would be reported again on every call, and waking
    /// once per flag would resume a waiter twice when several flags arrive together.
    void ReadyAll(int fd, const THandlePair& ev) {
        if (ev.Read) {
            ReadyEvents_.emplace_back(TEvent{fd, TEvent::READ, ev.Read});
        }
        if (ev.Write) {
            ReadyEvents_.emplace_back(TEvent{fd, TEvent::WRITE, ev.Write});
        }
        if (ev.RHup) {
            ReadyEvents_.emplace_back(TEvent{fd, TEvent::RHUP, ev.RHup});
        }
    }

    void CloseQueued() {
        for (auto& change : Changes_) {
            if (change.Type & TEvent::CLOSE) {
                NDetail::CloseDescriptor(change.Fd, change.Type & TEvent::CLOSE_FILE);
                change.Type &= ~TEvent::CLOSE;
            }
        }
    }

    void ProcessTimers() {
        auto now = TClock::now();
        bool first = true;
        unsigned prevId = 0;

        while (!Timers_.empty()&&Timers_.top().Deadline <= now) {
            TTimer timer = Timers_.top(); Timers_.pop();

            if ((first || prevId != timer.Id) && timer.Handle) { // skip removed timers
                LastFiredTimer_ = timer.Id;
                timer.Handle.resume();
            }

            first = false;
            prevId = timer.Id;
        }

        LastTimersProcessTime_ = now;
    }

    int MaxFd_ = -1;
    std::vector<TEvent> Changes_;
    std::vector<TEvent> ReadyEvents_;
    unsigned TimerId_ = 0;
    std::priority_queue<TTimer> Timers_;
    TTime LastTimersProcessTime_;
    unsigned LastFiredTimer_ = (unsigned)(-1);
    std::chrono::milliseconds MaxDuration_ = std::chrono::milliseconds(100);
    timespec MaxDurationTs_ = GetMaxDuration(MaxDuration_);
};

} // namespace NNet
