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

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sdbusplus::xyz::openbmc_project::Control::server {

class Hoth {
public:
    enum class FirmwareUpdateStatus {
        None,
        InProgress,
        Error,
        Done,
    };

    virtual ~Hoth() = default;
    virtual std::vector<uint8_t> sendHostCommand(std::vector<uint8_t>) = 0;
    virtual std::vector<uint8_t> sendTrustedHostCommand(std::vector<uint8_t>) = 0;
    virtual uint64_t sendHostCommandAsync(std::vector<uint8_t>) = 0;
    virtual std::vector<uint8_t> getHostCommandResponse(uint64_t) = 0;
    virtual void updateFirmware(std::vector<uint8_t>) = 0;
    virtual void spiWrite(uint32_t, std::vector<uint8_t>) = 0;
    virtual FirmwareUpdateStatus getFirmwareUpdateStatus() = 0;
    virtual void initiatePayload() = 0;
    virtual FirmwareUpdateStatus getInitiatePayloadStatus() = 0;
    virtual void sendPayload(std::string) = 0;
    virtual FirmwareUpdateStatus getSendPayloadStatus() = 0;
    virtual void erasePayload(uint32_t, uint32_t) = 0;
    virtual void eraseAndSendStaticWPPayload(std::string) = 0;
    virtual void verifyPayload() = 0;
    virtual FirmwareUpdateStatus getVerifyPayloadStatus() = 0;
    virtual void activatePayload(bool) = 0;
    virtual void deactivatePayload() = 0;
    virtual uint32_t getPayloadSize() = 0;
    virtual void confirm() = 0;
    virtual uint32_t getTotalBootTime() = 0;
    virtual uint32_t getFirmwareUpdateTime() = 0;
    virtual uint32_t getFirmwareMirroringTime() = 0;
    virtual uint32_t getPayloadValidationTime() = 0;
    virtual void collectHothLogs() = 0;
    virtual void collectUartLogs() = 0;
    virtual void stopUartLogs() = 0;
};

} // namespace sdbusplus::xyz::openbmc_project::Control::server
