/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>
#include <new>
#include <utility>

namespace bsx {

// size zeroed bytes in pages of their own, kept out of swap and core dumps where the platform
// allows.  nullptr when they can't be mapped.
void *lockedPageAlloc(size_t size);
// Zeroes the bytes before giving them back.
void lockedPageFree(void *ptr, size_t size);

// One long-lived secret, held in pages of its own from emplace() to reset().
//
// It owns its memory, so it has no other object's lifetime to respect: unlike a secure_allocator
// member, it can belong to an object with static storage, which outlives the locked pool.
template <typename T> class LockedSecret {
  public:
    LockedSecret() = default;
    ~LockedSecret() { reset(); }
    LockedSecret(const LockedSecret &) = delete;
    LockedSecret &operator=(const LockedSecret &) = delete;

    template <typename... Args> T &emplace(Args &&...args)
    {
        static_assert(alignof(T) <= alignof(std::max_align_t));
        reset();
        void *page = lockedPageAlloc(sizeof(T));
        if (!page) {
            throw std::bad_alloc();
        }
        try {
            m_value = new (page) T(std::forward<Args>(args)...);
        } catch (...) {
            lockedPageFree(page, sizeof(T));
            throw;
        }
        return *m_value;
    }

    void reset()
    {
        if (!m_value) {
            return;
        }
        m_value->~T();
        lockedPageFree(m_value, sizeof(T));
        m_value = nullptr;
    }

    explicit operator bool() const { return m_value != nullptr; }
    T &operator*() { return *m_value; }
    const T &operator*() const { return *m_value; }
    T *operator->() { return m_value; }
    const T *operator->() const { return m_value; }

  private:
    T *m_value{nullptr};
};

} // namespace bsx
