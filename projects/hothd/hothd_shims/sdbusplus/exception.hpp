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

#include <exception>
#include <string>

namespace sdbusplus::exception {

class SdBusError : public std::exception {
public:
    SdBusError(int err, const char* prefix) :
        err_(err), msg_(prefix ? prefix : "SdBusError") {}

    const char* what() const noexcept override { return msg_.c_str(); }
    int get_errno() const noexcept { return err_; }

private:
    int err_;
    std::string msg_;
};

} // namespace sdbusplus::exception
