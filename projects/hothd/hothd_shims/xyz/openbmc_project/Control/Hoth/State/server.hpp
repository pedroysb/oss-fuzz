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

namespace sdbusplus::xyz::openbmc_project::Control::Hoth::server {

class State {
public:
    virtual ~State() = default;
    uint32_t resetFlags(uint32_t v) { return v; }
    uint64_t upTime(uint64_t v) { return v; }
    uint32_t roInfoStrikes(uint32_t v) { return v; }
    uint32_t rwInfoStrikes(uint32_t v) { return v; }
    uint16_t payloadUpdateFailureCode(uint16_t v) { return v; }
    uint32_t payloadConfirmFailureCode(uint32_t v) { return v; }
    uint16_t firmwareUpdateFailureCode(uint16_t v) { return v; }
    uint32_t firmwareUpdateFailedMinor(uint32_t v) { return v; }
    uint32_t bootloaderUpdateFailureCode(uint32_t v) { return v; }
    std::string chipPartNumber(std::string v) { return v; }
    std::string chipRevision(std::string v) { return v; }
    std::string chipManufacturer(std::string v) { return v; }
    std::string chipSerialNumber(std::string v) { return v; }
    bool hasPersistentPanicInfo(bool v) { return v; }
    bool hasValidAuthRecord(bool v) { return v; }
    uint64_t authRecordCapabilities(uint64_t v) { return v; }
    uint16_t keyRotationVersion(uint16_t v) { return v; }
    uint32_t keyRotationImageFamily(uint32_t v) { return v; }
    uint32_t keyRotationImageFamilyVariant(uint32_t v) { return v; }
    uint32_t keyRotationValidationMethod(uint32_t v) { return v; }
    uint32_t keyRotationValidationKeyData(uint32_t v) { return v; }
    uint32_t keyRotationValidationHashData(uint32_t v) { return v; }
    bool secureBootEnforced(bool v) { return v; }
    uint32_t firmwareMauvVersion(uint32_t v) { return v; }
    std::string effectiveFirmwareMauv(std::string v) { return v; }
    uint8_t payloadLockdownState(uint8_t v) { return v; }
    uint8_t payloadActivePartition(uint8_t v) { return v; }
    uint8_t payloadValidationStateA(uint8_t v) { return v; }
    uint32_t payloadValidationFailureReasonA(uint32_t v) { return v; }
    uint8_t payloadImageTypeA(uint8_t v) { return v; }
    uint32_t payloadKeyIndexA(uint32_t v) { return v; }
    uint32_t payloadImageFamilyA(uint32_t v) { return v; }
    std::string payloadVersionA(std::string v) { return v; }
    uint8_t payloadValidationStateB(uint8_t v) { return v; }
    uint32_t payloadValidationFailureReasonB(uint32_t v) { return v; }
    uint8_t payloadImageTypeB(uint8_t v) { return v; }
    uint32_t payloadKeyIndexB(uint32_t v) { return v; }
    uint32_t payloadImageFamilyB(uint32_t v) { return v; }
    std::string payloadVersionB(std::string v) { return v; }
    std::string transportType(std::string v) { return v; }
};

} // namespace sdbusplus::xyz::openbmc_project::Control::Hoth::server
