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

// Fuzzes hothd's D-Bus control layer (Hoth command filtering & TPM locality
// enforcement), EC command response parsers (EcUtilImpl), chip asset/OpenTitan
// device ID decoding (Asset), HothState metric parsing, Version queries, and
// SPI/MTD firmware updaters (FirmwareSpiUpdater, FirmwareMtdUpdater).
//
// Rationale: Hoth::sendHostCommand enforces the security boundary blocking
// privileged Crypta commands (LoadTokens, CBK Slot 2) and enforcing TPM
// locality 0 for untrusted host callers. EcUtilImpl, Asset, HothState, Version,
// and FirmwareSpiUpdater parse structured binary responses from Hoth hardware.

#include <mtd/mtd-user.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <fuzzer/FuzzedDataProvider.h>
#include <sdbusplus/bus.hpp>
#include <xyz/openbmc_project/Control/Hoth/error.hpp>

#include "asset.hpp"
#include "ec_util.hpp"
#include "firmware_mtd_updater.hpp"
#include "firmware_spi_updater.hpp"
#include "google3/ec_commands.h"
#include "google3/host_commands.h"
#include "host_command_interface.hpp"
#include "hoth.hpp"
#include "hoth_state.hpp"
#include "message_util.hpp"
#include "mtd_util.hpp"
#include "payload_update_interface.hpp"
#include "sys.hpp"
#include "version.hpp"

namespace {

using google::hoth::Asset;
using google::hoth::get_hoth_chip_asset_info;
using google::hoth::Hoth;
using google::hoth::HothState;
using google::hoth::PayloadVersion;
using google::hoth::RoVersion;
using google::hoth::RwVersion;
using google::hoth::internal::EC_RES_SUCCESS;
using google::hoth::internal::EcSpiOperationHeader;
using google::hoth::internal::EcUtilImpl;
using google::hoth::internal::FirmwareMtdUpdater;
using google::hoth::internal::FirmwareSpiUpdater;
using google::hoth::internal::HostCommand;
using google::hoth::internal::HothUpdateRegionResponse;
using google::hoth::internal::Mtd;
using google::hoth::internal::PayloadUpdate;
using google::hoth::internal::Persistence;
using google::hoth::internal::ResetMode;
using google::hoth::internal::RspHeader;
using google::hoth::internal::Side;
using google::hoth::internal::SUPPORTED_STRUCT_VERSION;
using google::hoth::internal::Sys;
using sdbusplus::error::xyz::openbmc_project::control::hoth::ResponseFailure;

// Fuzzer-driven HostCommand mock serving structured and raw responses to
// exercise EcUtilImpl, Asset, HothState, Version, Hoth, and FirmwareSpiUpdater.
class FuzzerHostCommand : public HostCommand {
public:
    explicit FuzzerHostCommand(FuzzedDataProvider& provider) : provider_(provider) {}

    std::vector<uint8_t> sendCommand(const std::vector<uint8_t>& /*command*/) override {
        size_t len = provider_.ConsumeIntegralInRange<size_t>(0, 64);
        return provider_.ConsumeBytes<uint8_t>(len);
    }

    std::vector<uint8_t> sendCommand(const std::vector<uint8_t>& command,
                                     std::chrono::milliseconds /*timeout*/) override {
        return sendCommand(command);
    }

    std::vector<uint8_t> sendCommand(uint16_t command, uint8_t /*commandVersion*/,
                                     const void* request, size_t requestSize) override {
        uint8_t mode = provider_.ConsumeIntegralInRange<uint8_t>(0, 9);
        if (mode == 9) {
            throw ResponseFailure();
        }
        if (mode == 8) {
            size_t len = provider_.ConsumeIntegralInRange<size_t>(0, 64);
            return provider_.ConsumeBytes<uint8_t>(len);
        }

        uint16_t result = (mode <= 6) ? EC_RES_SUCCESS
                                      : provider_.ConsumeIntegral<uint16_t>();
        size_t body_len = chooseBodyLength(command, request, requestSize, mode, result);
        std::vector<uint8_t> rsp(sizeof(RspHeader) + body_len, 0);
        auto* hdr = reinterpret_cast<RspHeader*>(rsp.data());
        hdr->struct_version = SUPPORTED_STRUCT_VERSION;
        hdr->result = result;
        hdr->data_len = static_cast<uint16_t>(body_len);
        if (body_len > 0) {
            auto bytes = provider_.ConsumeBytes<uint8_t>(body_len);
            std::memcpy(rsp.data() + sizeof(RspHeader), bytes.data(), bytes.size());
        }

        // For SPI fast-read verification, optionally echo back expected bytes so
        // verifyData covers both matching and mismatching multi-chunk paths.
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE | EC_PRV_CMD_HOTH_SPI_OPERATION) &&
            result == EC_RES_SUCCESS && request != nullptr &&
            requestSize >= sizeof(EcSpiOperationHeader) + 1 && !spi_mirror_.empty()) {
            const uint8_t opcode = static_cast<const uint8_t*>(request)[sizeof(EcSpiOperationHeader)];
            if (opcode == 0x0B && mode <= 3) {
                EcSpiOperationHeader spi_hdr = {};
                std::memcpy(&spi_hdr, request, sizeof(spi_hdr));
                uint16_t miso = spi_hdr.misoLen;
                uint16_t padding = static_cast<uint16_t>(spi_hdr.mosiLen + 1);
                if (miso > padding && body_len >= miso) {
                    size_t copy_len = std::min<size_t>(miso - padding, spi_mirror_.size());
                    std::memcpy(rsp.data() + sizeof(RspHeader) + padding,
                                spi_mirror_.data(), copy_len);
                }
            }
        }
        return rsp;
    }

    std::vector<uint8_t> sendCommand(uint16_t command, uint8_t commandVersion,
                                     const void* request, size_t requestSize,
                                     std::chrono::milliseconds /*timeout*/) override {
        return sendCommand(command, commandVersion, request, requestSize);
    }

    uint64_t sendCommandAsync(const std::vector<uint8_t>& /*command*/) override {
        return 1;
    }

    std::vector<uint8_t> getResponse(uint64_t /*callToken*/) override {
        return {};
    }

    bool communicationFailure() const override { return false; }

    std::optional<int> collectHothLogsAsync(bool /*cleanup*/) override { return 0; }
    void collectUartLogsAsync() override {}
    void stopUartLogs() override {}

    void setSpiMirror(std::vector<uint8_t> data) { spi_mirror_ = std::move(data); }

private:
    size_t chooseBodyLength(uint16_t command, const void* request,
                            size_t requestSize, uint8_t mode,
                            uint16_t result) {
        if (result != EC_RES_SUCCESS) {
            return 0;
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE | EC_PRV_CMD_HOTH_SPI_OPERATION) &&
            request != nullptr && requestSize >= sizeof(EcSpiOperationHeader)) {
            if (mode <= 4) {
                EcSpiOperationHeader spi_hdr = {};
                std::memcpy(&spi_hdr, request, sizeof(spi_hdr));
                return std::min<size_t>(spi_hdr.misoLen, 2048);
            }
            return provider_.ConsumeIntegralInRange<size_t>(0, 2048);
        }
        if (command == EC_CMD_GET_VERSION) {
            return (mode <= 5) ? sizeof(ec_response_get_version)
                               : provider_.ConsumeIntegralInRange<size_t>(0, sizeof(ec_response_get_version));
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_IS_HOST_COMMAND_SUPPORTED)) {
            return sizeof(ec_response_is_host_command_supported);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_GET_STATISTICS)) {
            return (mode <= 5) ? sizeof(ec_response_statistics)
                               : provider_.ConsumeIntegralInRange<size_t>(0, sizeof(ec_response_statistics));
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_CHIP_INFO)) {
            if (mode <= 2) return sizeof(ec_response_chip_info);
            if (mode <= 5) return kOtDeviceIdLenInBytes;
            return provider_.ConsumeIntegralInRange<size_t>(0, 48);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_PERSISTENT_PANIC_INFO)) {
            return (mode <= 5) ? HOTH_PERSISTENT_PANIC_INFO_CHUNK_SIZE
                               : provider_.ConsumeIntegralInRange<size_t>(0, 160);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_GET_AUTHZ_RECORD)) {
            return sizeof(ec_authz_record_get_response);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_KEY_ROTATION_OP)) {
            return sizeof(ec_response_key_rotation_status);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_GET_SECURE_BOOT_ENFORCEMENT)) {
            return sizeof(secure_boot_enforcement_state);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_MAUV)) {
            return sizeof(haven_mauv);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_PAYLOAD_STATUS)) {
            if (mode <= 4) return sizeof(payload_status_response);
            return provider_.ConsumeIntegralInRange<size_t>(0, sizeof(payload_status_response) + 16);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE + EC_PRV_CMD_HOTH_TPM_CONTROL)) {
            if (request != nullptr && requestSize >= sizeof(ec_request_tpm_control)) {
                ec_request_tpm_control req = {};
                std::memcpy(&req, request, sizeof(req));
                if (req.operation == TPM_CONTROL_SET_LOCALITY) {
                    return (mode <= 5) ? 0 : 4;
                }
                return (mode <= 5) ? sizeof(ec_response_tpm_control) : 2;
            }
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE | EC_PRV_CMD_HOTH_GET_REGION_FROM_IMG_DESC)) {
            return (mode <= 5) ? sizeof(HothUpdateRegionResponse)
                               : provider_.ConsumeIntegralInRange<size_t>(0, 16);
        }
        if (command == (EC_CMD_BOARD_SPECIFIC_BASE | EC_PRV_CMD_HOTH_GET_SPS_PASSTHROUGH_STATUS)) {
            return sizeof(google::hoth::internal::SpsPassthroughStatusResponse);
        }
        return provider_.ConsumeIntegralInRange<size_t>(0, 32);
    }

    FuzzedDataProvider& provider_;
    std::vector<uint8_t> spi_mirror_;
};

class FuzzerPayloadUpdate : public PayloadUpdate {
public:
    explicit FuzzerPayloadUpdate(FuzzedDataProvider& provider, uint32_t flash_size) :
        provider_(provider), flash_size_(flash_size) {}

    void initiate() const override {}
    void erase(uint32_t, uint32_t) const override {}
    void eraseAndSendStaticWP(const std::string&) const override {}
    void read(uint32_t offset, std::span<uint8_t> data) const override {
        if (offset >= flash_size_) {
            throw ResponseFailure();
        }
        std::fill(data.begin(), data.end(), 0);
    }
    void verify() const override {}
    payload_update_status getStatus() const override {
        payload_update_status st = {};
        auto bytes = provider_.ConsumeBytes<uint8_t>(sizeof(st));
        std::memcpy(&st, bytes.data(), bytes.size());
        return st;
    }
    void activate(Side, Persistence) const override {}
    void send(const std::string&) const override {}
    std::optional<payload_update_confirm_response> confirm(
        enum payload_update_confirm_option, uint32_t, uint64_t) const override {
        return std::nullopt;
    }
    bool findDescriptor(const std::string&, uint32_t*) const override { return false; }
    void eraseAndSendStaticWPRegions(const std::string&, uint32_t) const override {}

private:
    FuzzedDataProvider& provider_;
    uint32_t flash_size_;
};

class MockMtd : public Mtd {
public:
    explicit MockMtd(FuzzedDataProvider& provider) : provider_(provider) {}
    std::string findPartition(const std::string&) override {
        if (provider_.ConsumeBool()) {
            throw std::runtime_error("no partition");
        }
        return "/dev/mtd_fuzz";
    }
    void flashCopy(const Sys*, const std::vector<uint8_t>&, const std::string&) override {}

private:
    FuzzedDataProvider& provider_;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    FuzzedDataProvider provider(data, size);
    sdbusplus::bus::bus bus;
    boost::asio::io_context io;

    FuzzerHostCommand host_cmd(provider);
    EcUtilImpl ec_util(&host_cmd);
    uint32_t mock_flash_size = provider.ConsumeIntegralInRange<uint32_t>(0, 1u << 22);
    FuzzerPayloadUpdate payload_update(provider, mock_flash_size);

    uint8_t addr_size = provider.ConsumeBool() ? 4 : 3;
    ResetMode reset_mode = provider.PickValueInArray({
        ResetMode::needed,
        ResetMode::never,
        ResetMode::ignore,
        ResetMode::needed_active,
    });
    bool ignore_addr_mode = provider.ConsumeBool();
    FirmwareSpiUpdater spi_updater(&host_cmd, addr_size, reset_mode, ignore_addr_mode);

    Hoth hoth(bus, "/xyz/openbmc_project/control/hoth0", &host_cmd,
              &payload_update, &ec_util, &spi_updater);

    size_t actions = 0;
    while (provider.remaining_bytes() > 0 && actions < 20) {
        ++actions;
        uint8_t action = provider.ConsumeIntegralInRange<uint8_t>(0, 14);
        try {
            switch (action) {
                case 0: {
                    // Fuzz Hoth::sendHostCommand (Crypta filtering + TPM locality 0).
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 128);
                    auto cmd = provider.ConsumeBytes<uint8_t>(len);
                    (void)hoth.sendHostCommand(std::move(cmd));
                    break;
                }
                case 1: {
                    // Fuzz Hoth::sendTrustedHostCommand (TPM locality 1).
                    size_t len = provider.ConsumeIntegralInRange<size_t>(0, 128);
                    auto cmd = provider.ConsumeBytes<uint8_t>(len);
                    (void)hoth.sendTrustedHostCommand(std::move(cmd));
                    break;
                }
                case 2: {
                    // Fuzz HothState constructor + updateMetrics (all EC telemetry).
                    HothState state(bus, io, "/xyz/openbmc_project/control/hoth0",
                                    &host_cmd, &ec_util, "SPI");
                    state.updateMetrics();
                    break;
                }
                case 3: {
                    // Fuzz Asset constructor + OpenTitan/H1 chip info parsing.
                    Asset asset(bus, "/xyz/openbmc_project/inventory/hoth0",
                                "/xyz/openbmc_project/inventory/board0", &ec_util);
                    (void)get_hoth_chip_asset_info(ec_util);
                    break;
                }
                case 4: {
                    // Fuzz RoVersion, RwVersion, and PayloadVersion.
                    RoVersion ro(bus, "/ro", &host_cmd);
                    RwVersion rw(bus, "/rw", &host_cmd);
                    PayloadVersion pv(bus, "/payload", &ec_util);
                    try { (void)ro.version(); } catch (...) {}
                    try { (void)rw.version(); } catch (...) {}
                    try { (void)pv.version(); } catch (...) {}
                    break;
                }
                case 5: {
                    // Fuzz FirmwareSpiUpdater::update (region check + erase + write + verify).
                    size_t fw_len = provider.ConsumeIntegralInRange<size_t>(0, 2048);
                    auto fw = provider.ConsumeBytes<uint8_t>(fw_len);
                    host_cmd.setSpiMirror(fw);
                    spi_updater.update(std::move(fw));
                    break;
                }
                case 6: {
                    // Fuzz FirmwareSpiUpdater::spiWrite with arbitrary flash addresses.
                    uint32_t addr = provider.ConsumeIntegral<uint32_t>();
                    size_t fw_len = provider.ConsumeIntegralInRange<size_t>(0, 2048);
                    auto fw = provider.ConsumeBytes<uint8_t>(fw_len);
                    host_cmd.setSpiMirror(fw);
                    spi_updater.spiWrite(addr, std::move(fw));
                    break;
                }
                case 7: {
                    // Fuzz FirmwareMtdUpdater (null and mocked MTD).
                    MockMtd mock_mtd(provider);
                    FirmwareMtdUpdater mtd_upd(provider.ConsumeBool() ? &mock_mtd : nullptr, nullptr);
                    if (provider.ConsumeBool()) {
                        mtd_upd.update(provider.ConsumeBytes<uint8_t>(
                            provider.ConsumeIntegralInRange<size_t>(0, 64)));
                    } else {
                        mtd_upd.spiWrite(0, {});
                    }
                    break;
                }
                case 8: {
                    // Fuzz Hoth boot/update/mirroring/validation timing queries.
                    try { (void)hoth.getTotalBootTime(); } catch (...) {}
                    try { (void)hoth.getFirmwareUpdateTime(); } catch (...) {}
                    try { (void)hoth.getFirmwareMirroringTime(); } catch (...) {}
                    try { (void)hoth.getPayloadValidationTime(); } catch (...) {}
                    break;
                }
                case 9: {
                    // Fuzz Hoth payload management synchronous entry points.
                    hoth.erasePayload(provider.ConsumeIntegral<uint32_t>(),
                                      provider.ConsumeIntegral<uint32_t>());
                    break;
                }
                case 10: {
                    hoth.activatePayload(provider.ConsumeBool());
                    hoth.deactivatePayload();
                    hoth.confirm();
                    break;
                }
                case 11: {
                    (void)hoth.getPayloadSize();
                    break;
                }
                case 12: {
                    // Fuzz EcUtilImpl TPM locality & status methods directly.
                    try { (void)ec_util.getTpmLocality(); } catch (...) {}
                    try { ec_util.setTpmLocality(provider.ConsumeIntegral<uint8_t>()); } catch (...) {}
                    try { (void)ec_util.getPayloadStatus(); } catch (...) {}
                    try { (void)ec_util.checkHothPersistentPanicInfo(); } catch (...) {}
                    break;
                }
                case 13: {
                    // Fuzz remaining Hoth synchronous/status getters.
                    (void)hoth.sendHostCommandAsync({});
                    (void)hoth.getHostCommandResponse(0);
                    (void)hoth.getFirmwareUpdateStatus();
                    (void)hoth.getInitiatePayloadStatus();
                    (void)hoth.getSendPayloadStatus();
                    (void)hoth.getVerifyPayloadStatus();
                    hoth.collectHothLogs();
                    hoth.collectUartLogs();
                    hoth.stopUartLogs();
                    break;
                }
                case 14: {
                    // Fuzz invalid addressSize constructor error path.
                    uint8_t bad_addr = provider.ConsumeIntegral<uint8_t>();
                    FirmwareSpiUpdater bad(&host_cmd, bad_addr, reset_mode, ignore_addr_mode);
                    (void)bad;
                    break;
                }
            }
        } catch (...) {
            // Expected protocol/validation exceptions.
        }
    }

    return 0;
}
