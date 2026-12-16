# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

RUN apt-get update && apt-get install -y libboost-dev libabsl-dev

# Install modern header-only fmt (11.1.4, providing fmt::println required by
# hothd) into /usr/local/include so third-party headers are not counted under
# /src in coverage reports.
RUN git clone --depth 1 --branch 11.1.4 https://github.com/fmtlib/fmt /tmp/fmt \
    && cp -r /tmp/fmt/include/fmt /usr/local/include/fmt \
    && rm -rf /tmp/fmt

RUN git clone --depth 1 https://gbmc.googlesource.com/hothd hothd
RUN git clone --depth 1 https://github.com/openbmc/stdplus stdplus

COPY build.sh $SRC/
COPY hothd_payload_fuzzer.cc $SRC/
COPY hothd_host_command_fuzzer.cc $SRC/
COPY hothd_control_fuzzer.cc $SRC/
COPY hothd_payload_fuzzer.dict $SRC/
COPY hothd_control_fuzzer.dict $SRC/
COPY hothd_shims $SRC/hothd_shims

WORKDIR $SRC
