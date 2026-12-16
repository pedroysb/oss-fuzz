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

namespace sdbusplus {

namespace bus {
class bus {};
} // namespace bus

namespace server::object {

template <typename... Args>
class object : public Args... {
public:
    enum class action {
        emit_object_added,
        defer_emit,
    };

    object(bus::bus&, const char*, action = action::emit_object_added) {}
    virtual ~object() = default;
    void emit_object_added() {}
};

} // namespace server::object

} // namespace sdbusplus
