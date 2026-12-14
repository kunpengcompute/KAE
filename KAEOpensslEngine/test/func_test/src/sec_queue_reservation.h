// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <gtest/gtest.h>
#include <vector>

namespace lite {
constexpr int queue_limit = 10;

// Keep the nodes checked out together. Returning each one immediately could
// count the same queue ten times. Always return a partially acquired batch.
template<class Get, class Put>
testing::AssertionResult reserve_queues(int count, Get get, Put put)
{
    if (count < 1 || count > queue_limit)
        return testing::AssertionFailure() << "Invalid SEC queue count " << count;

    std::vector<decltype(get())> nodes;
    nodes.reserve(count);
    for (int i = 0; i < count; ++i) {
        auto *node = get();
        if (!node)
            break;
        nodes.push_back(node);
    }
    int returned = 0;
    for (auto *node : nodes)
        if (put(node) == 1)
            ++returned;
    if (returned != static_cast<int>(nodes.size()))
        return testing::AssertionFailure() << "Failed to return SEC queues to the pool";
    if (returned != count)
        return testing::AssertionFailure() << "Insufficient SEC queues (" << returned << "/" << count
                                           << "), refusing software fallback";
    return testing::AssertionSuccess();
}
} // namespace lite
