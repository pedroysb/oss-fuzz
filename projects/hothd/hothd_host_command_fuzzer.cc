// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

// Fuzzes hothd's HostCommandImpl wire-protocol framing/validation, message
// utilities, console ring-buffer delta tracker, log collector request/response
// handling, MessageFile transport, and MTD flash copy routines.
//
// Rationale: HostCommandImpl and LogCollectorUtil sit directly on the boundary
// between untrusted host/D-Bus command callers and Hoth hardware mailbox
// responses. Bugs here (OOB reads/writes, integer overflows, malformed frame
// handling, scrolling-buffer desync) can crash or compromise the BMC hothd
// daemon.

#include <mtd/mtd-user.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <fuzzer/FuzzedDataProvider.h>
#include <stdplus/raw.hpp>

#include "google3/ec_commands.h"
#include "google3/host_commands.h"
#include "host_command.hpp"
#include "log_collector_util.hpp"
#include "message_file.hpp"
#include "message_intf.hpp"
#include "message_util.hpp"
#include "mtd_util.hpp"
#include "sys.hpp"

namespace {

using google::hoth::MessageFile;
using google::hoth::MessageIntf;
using google::hoth::internal::calculateChecksum;
using google::hoth::internal::ConsoleDeltaTracker;
using google::hoth::internal::EC_RES_INVALID_COMMAND;
using google::hoth::internal::EC_RES_INVALID_VERSION;
using google::hoth::internal::EC_RES_SUCCESS;
using google::hoth::internal::generateErrorResponse;
using google::hoth::internal::HostCommandImpl;
using google::hoth::internal::LogCollectorUtil;
using google::hoth::internal::MtdImpl;
using google::hoth::internal::populateReqHeader;
using google::hoth::internal::RateLimiter;
using google::hoth::internal::ReqHeader;
using google::hoth::internal::reqLen;
using google::hoth::internal::RspHeader;
using google::hoth::internal::rspLen;
using google::hoth::internal::SUPPORTED_STRUCT_VERSION;
using google::hoth::internal::Sys;

// In-memory mock MessageIntf serving fuzzer-driven Hoth mailbox responses.
class FuzzerMessageIntf : public MessageIntf {
public:
    explicit FuzzerMessageIntf(FuzzedDataProvider& provider) : provider_(provider) {}

    void send(const uint8_t* /*buf*/, size_t /*size*/, size_t /*seek*/) override {
        uint8_t mode = provider_.ConsumeIntegralInRange<uint8_t>(0, 9);
        if (mode == 9) {
            throw std::runtime_error("mock send failure");
        }
        // Prepare the response frame that subsequent recv() calls will read.
        if (mode == 8) {
            // Completely raw unframed bytes (tests bad struct_version / bad checksum).
            size_t len = provider_.ConsumeIntegralInRange<size_t>(0, 256);
            resp_ = provider_.ConsumeBytes<uint8_t>(len);
            return;
        }
        // Build a valid-header response frame with fuzzed status & payload so
        // fuzzing reaches post-checksum validation and console/log logic.
        size_t payload_len = provider_.ConsumeIntegralInRange<size_t>(0, 256);
        if (mode == 0) {
            payload_len = 0; // Triggers console EOF cleanly.
        }
        auto payload = provider_.ConsumeBytes<uint8_t>(payload_len);
        RspHeader hdr = {};
        hdr.struct_version = SUPPORTED_STRUCT_VERSION;
        hdr.checksum = 0;
        if (mode == 6) {
            hdr.result = EC_RES_INVALID_COMMAND;
        } else if (mode == 7) {
            hdr.result = EC_RES_INVALID_VERSION;
        } else {
            hdr.result = (mode <= 4) ? EC_RES_SUCCESS
                                     : provider_.ConsumeIntegral<uint16_t>();
        }
        hdr.data_len = static_cast<uint16_t>(payload.size());
        hdr.reserved = 0;

        auto hdr_span = stdplus::raw::asSpan<uint8_t>(hdr);
        resp_.clear();
        resp_.reserve(sizeof(RspHeader) + payload.size());
        resp_.insert(resp_.end(), hdr_span.begin(), hdr_span.end());
        resp_.insert(resp_.end(), payload.begin(), payload.end());
        if (mode != 5) {
            resp_[offsetof(RspHeader, checksum)] =
                static_cast<uint8_t>(0U - calculateChecksum(resp_));
        }
    }

    void recv(uint8_t* buf, size_t size, size_t seek) override {
        if (seek > resp_.size() || size > resp_.size() - seek) {
            throw std::runtime_error("mock recv EOF");
        }
        if (size > 0) {
            std::memcpy(buf, resp_.data() + seek, size);
        }
    }

    void claim_transport() override {
        if (provider_.ConsumeIntegralInRange<uint8_t>(0, 31) == 0) {
            throw std::runtime_error("mock claim failure");
        }
    }

    void release_transport() override {}

private:
    FuzzedDataProvider& provider_;
    std::vector<uint8_t> resp_;
};

// In-memory Sys mock for MessageFile and MtdImpl::flashCopy without touching disk.
class InMemorySys : public Sys {
public:
    InMemorySys(FuzzedDataProvider& provider, size_t capacity) :
        provider_(provider), storage_(capacity, 0xff) {}

    int open(const char* /*pathname*/, int /*flags*/) const override {
        if (provider_.ConsumeIntegralInRange<uint8_t>(0, 15) == 0) {
            errno = EIO;
            return -1;
        }
        offset_ = 0;
        return 7;
    }

    int close(int /*fd*/) const override {
        return 0;
    }

    off_t lseek(int /*fd*/, off_t offset, int whence) const override {
        if (whence == SEEK_SET) {
            if (offset < 0 || static_cast<size_t>(offset) > storage_.size()) {
                errno = EINVAL;
                return -1;
            }
            offset_ = static_cast<size_t>(offset);
            return static_cast<off_t>(offset_);
        }
        return -1;
    }

    ssize_t read(int /*fd*/, void* buf, size_t count) const override {
        if (offset_ >= storage_.size()) {
            return 0;
        }
        size_t avail = std::min(count, storage_.size() - offset_);
        // Optionally simulate partial reads.
        if (avail > 1 && provider_.ConsumeBool()) {
            avail = provider_.ConsumeIntegralInRange<size_t>(1, avail);
        }
        std::memcpy(buf, storage_.data() + offset_, avail);
        // Occasionally inject corruption to cover MTD validation mismatch.
        if (avail > 0 && provider_.ConsumeIntegralInRange<uint8_t>(0, 15) == 0) {
            static_cast<uint8_t*>(buf)[0] ^= 0xff;
        }
        offset_ += avail;
        return static_cast<ssize_t>(avail);
    }

    ssize_t write(int /*fd*/, const void* buf, size_t count) const override {
        if (offset_ >= storage_.size()) {
            return 0;
        }
        size_t avail = std::min(count, storage_.size() - offset_);
        if (avail > 1 && provider_.ConsumeBool()) {
            avail = provider_.ConsumeIntegralInRange<size_t>(1, avail);
        }
        std::memcpy(storage_.data() + offset_, buf, avail);
        offset_ += avail;
        return static_cast<ssize_t>(avail);
    }

    int ioctl(int /*fd*/, uint64_t request, void* arg) const override {
        if (request == MEMGETINFO && arg != nullptr) {
            auto* info = static_cast<mtd_info_t*>(arg);
            std::memset(info, 0, sizeof(*info));
            info->size = static_cast<uint32_t>(storage_.size());
            info->erasesize = 4096;
            return 0;
        }
        if (request == MEMERASE) {
            if (provider_.ConsumeIntegralInRange<uint8_t>(0, 15) == 0) {
                errno = EIO;
                return -1;
            }
            std::fill(storage_.begin(), storage_.end(), 0xff);
            return 0;
        }
        errno = ENOTTY;
        return -1;
    }

private:
    FuzzedDataProvider& provider_;
    mutable std::vector<uint8_t> storage_;
    mutable size_t offset_ = 0;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    FuzzedDataProvider provider(data, size);
    boost::asio::io_context io;
    // Use production rate limit (500ms) so failed collectHothLogs() calls do
    // not infinitely re-enqueue collectHothLogsAsync() inside io_context.
    // The first call is always allowed (RateLimiter starts 24h in the past),
    // and rapid follow-ups cover the rate-limited branch.
    RateLimiter rate_limiter(kRateLimiterMilliSeconds);
    LogCollectorUtil log_collector(rate_limiter, /*asyncWaitTime=*/1);
    FuzzerMessageIntf msg(provider);
    bool allow_legacy_verify = provider.ConsumeBool();
    std::string device_name = provider.ConsumeRandomLengthString(16);

    // Keep max_retries=0 so HostCommandImpl never sleeps during fuzzing.
    HostCommandImpl host_cmd(&msg, &io, &log_collector, device_name,
                             /*max_retries=*/0, allow_legacy_verify,
                             /*uartChannelId=*/0);
    ConsoleDeltaTracker tracker(provider.ConsumeIntegralInRange<size_t>(0, 32));

    size_t actions = 0;
    while (provider.remaining_bytes() > 0 && actions < 24) {
        ++actions;
        uint8_t action = provider.ConsumeIntegralInRange<uint8_t>(0, 10);
        try {
            switch (action) {
                case 0: {
                    // Fuzz isCommandLongRunning on completely unconstrained bytes.
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 64);
                    auto raw = provider.ConsumeBytes<uint8_t>(len);
                    (void)HostCommandImpl::isCommandLongRunning(raw, allow_legacy_verify);
                    break;
                }
                case 1: {
                    // Fuzz HostCommandImpl::sendCommand(cmd, ver, req, size) + recvAndValidate.
                    uint16_t cmd = provider.ConsumeIntegral<uint16_t>();
                    uint8_t ver = provider.ConsumeIntegral<uint8_t>();
                    size_t req_len = provider.ConsumeIntegralInRange<size_t>(0, 256);
                    auto payload = provider.ConsumeBytes<uint8_t>(req_len);
                    const void* ptr = payload.empty() ? nullptr : payload.data();
                    if (provider.ConsumeBool()) {
                        (void)host_cmd.sendCommand(cmd, ver, ptr, payload.size());
                    } else {
                        (void)host_cmd.sendCommand(cmd, ver, ptr, payload.size(),
                                                   std::chrono::milliseconds(10));
                    }
                    break;
                }
                case 2: {
                    // Fuzz raw HostCommandImpl::sendCommand(vector<uint8_t>) with both
                    // unconstrained raw frames and checksum-valid structured frames.
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 128);
                    auto raw = provider.ConsumeBytes<uint8_t>(len);
                    if (raw.size() >= sizeof(ReqHeader) && provider.ConsumeBool()) {
                        ReqHeader hdr = {};
                        std::memcpy(&hdr, raw.data(), sizeof(hdr));
                        size_t max_payload = raw.size() - sizeof(ReqHeader);
                        hdr.struct_version = SUPPORTED_STRUCT_VERSION;
                        hdr.checksum = 0;
                        hdr.data_len = static_cast<uint16_t>(
                            std::min<size_t>(hdr.data_len, max_payload));
                        std::memcpy(raw.data(), &hdr, sizeof(hdr));
                        std::span<const uint8_t> framed(raw.data(),
                                                        sizeof(ReqHeader) + hdr.data_len);
                        raw[offsetof(ReqHeader, checksum)] =
                            static_cast<uint8_t>(0U - calculateChecksum(framed));
                    }
                    if (provider.ConsumeBool()) {
                        (void)host_cmd.sendCommand(raw);
                    } else {
                        (void)host_cmd.sendCommand(raw, std::chrono::milliseconds(10));
                    }
                    (void)host_cmd.communicationFailure();
                    break;
                }
                case 3: {
                    // Fuzz message_util helpers directly.
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 128);
                    auto buf = provider.ConsumeBytes<uint8_t>(len);
                    try { (void)reqLen(buf); } catch (...) {}
                    try { (void)rspLen(buf); } catch (...) {}
                    ReqHeader hdr = {};
                    populateReqHeader(provider.ConsumeIntegral<uint16_t>(),
                                      provider.ConsumeIntegral<uint8_t>(),
                                      buf.empty() ? nullptr : buf.data(),
                                      buf.size(), &hdr);
                    (void)generateErrorResponse(provider.ConsumeIntegral<uint8_t>());
                    break;
                }
                case 4: {
                    // Fuzz stateful ConsoleDeltaTracker across sequential snapshots
                    // and publishConsoleDelta into an in-memory stream.
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 512);
                    auto snap = provider.ConsumeBytes<uint8_t>(len);
                    auto lines = tracker.extractDelta(snap);
                    std::ostringstream sink;
                    LogCollectorUtil::publishConsoleDelta(device_name, lines, sink);
                    break;
                }
                case 5: {
                    // Fuzz HostCommandImpl::pollConsoleOnce() end-to-end.
                    (void)host_cmd.pollConsoleOnce();
                    break;
                }
                case 6: {
                    // Fuzz async Hoth log collection via boost::asio::io_context.
                    bool cleanup = provider.ConsumeBool();
                    auto req_id = host_cmd.collectHothLogsAsync(cleanup);
                    io.restart();
                    io.poll();
                    if (!cleanup && req_id.has_value()) {
                        host_cmd.waitOnLogCollectorPromise(*req_id);
                    }
                    break;
                }
                case 7: {
                    // Fuzz LogCollectorUtil request builders and response validation.
                    (void)LogCollectorUtil::generateSnapshotRequest();
                    (void)LogCollectorUtil::generateGrabSnapshotRequest();
                    (void)LogCollectorUtil::generateGetChannelWriteOffsetRequest(
                        provider.ConsumeIntegral<uint32_t>());
                    (void)LogCollectorUtil::generateCollectUartLogsRequest(
                        provider.ConsumeIntegral<uint32_t>(),
                        provider.ConsumeIntegral<uint32_t>());
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 128);
                    auto rsp = provider.ConsumeBytes<uint8_t>(len);
                    (void)LogCollectorUtil::isResponseValid(rsp);
                    (void)log_collector.generateRequestId();
                    (void)log_collector.getAsyncWaitTime();
                    break;
                }
                case 8: {
                    // Fuzz MessageFile::send and MessageFile::recv over in-memory Sys.
                    size_t cap = provider.ConsumeIntegralInRange<size_t>(16, 1024);
                    InMemorySys mem_sys(provider, cap);
                    MessageFile mf("/dev/hoth_fuzz", &mem_sys);
                    size_t write_len = provider.ConsumeIntegralInRange<size_t>(0, 256);
                    auto tx = provider.ConsumeBytes<uint8_t>(write_len);
                    size_t seek = provider.ConsumeIntegralInRange<size_t>(0, cap);
                    if (!tx.empty()) {
                        mf.send(tx.data(), tx.size(), seek);
                    }
                    size_t read_len = provider.ConsumeIntegralInRange<size_t>(0, 256);
                    std::vector<uint8_t> rx(read_len);
                    if (!rx.empty()) {
                        mf.recv(rx.data(), rx.size(), seek);
                    }
                    break;
                }
                case 9: {
                    // Fuzz MtdImpl::flashCopy over an in-memory MTD Sys mock.
                    size_t cap = provider.ConsumeIntegralInRange<size_t>(0, 8192);
                    InMemorySys mem_sys(provider, cap);
                    size_t img_len = provider.ConsumeIntegralInRange<size_t>(0, 8192);
                    auto img = provider.ConsumeBytes<uint8_t>(img_len);
                    MtdImpl mtd;
                    mtd.flashCopy(&mem_sys, img, "/dev/mtd_fuzz");
                    break;
                }
                case 10: {
                    // Fuzz trivial stub/state methods for completeness.
                    (void)host_cmd.sendCommandAsync({});
                    (void)host_cmd.getResponse(provider.ConsumeIntegral<uint64_t>());
                    host_cmd.stopUartLogs();
                    host_cmd.stopConsoleLogs();
                    break;
                }
            }
        } catch (...) {
            // Expected protocol/transport/validation exceptions.
        }
    }

    return 0;
}
