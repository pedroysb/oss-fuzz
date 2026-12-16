#!/bin/bash -eu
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

COMMON_FLAGS=(
    -std=c++23
    -pthread
    -DFMT_HEADER_ONLY
    -DOMIT_VARIABLE_ARRAYS
    -I$SRC/stdplus/include
    -I$SRC/hothd_shims
    -I$SRC/hothd
    -I$SRC/hothd/google3
)

STDPLUS_SRCS=(
    $SRC/stdplus/src/exception.cpp
    $SRC/stdplus/src/print.cpp
    $SRC/stdplus/src/raw.cpp
)

# Build shared stdplus and hothd objects once to keep builds fast.
OBJ_DIR=$WORK/hothd_objs
mkdir -p "$OBJ_DIR"

compile_obj() {
    local src="$1"
    local name="$2"
    $CXX $CXXFLAGS "${COMMON_FLAGS[@]}" -c "$src" -o "$OBJ_DIR/${name}.o"
}

for src in "${STDPLUS_SRCS[@]}"; do
    compile_obj "$src" "stdplus_$(basename "$src" .cpp)"
done

for f in \
    asset \
    ec_util \
    firmware_mtd_updater \
    firmware_spi_updater \
    fs \
    host_command \
    hoth \
    hoth_state \
    log_collector_util \
    message_file \
    message_util \
    mtd_util \
    payload_update \
    sys \
    version; do
    compile_obj "$SRC/hothd/${f}.cpp" "hothd_${f}"
done

STDPLUS_OBJS=(
    "$OBJ_DIR/stdplus_exception.o"
    "$OBJ_DIR/stdplus_print.o"
    "$OBJ_DIR/stdplus_raw.o"
)

# 1. Payload update fuzzer (existing target, updated for std::optional<int> API)
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    $SRC/hothd_payload_fuzzer.cc \
    "$OBJ_DIR/hothd_payload_update.o" \
    "${STDPLUS_OBJS[@]}" \
    -o $OUT/hothd_payload_fuzzer \
    $LIB_FUZZING_ENGINE

# 2. HostCommand, message framing, console/log collector, MessageFile, MTD fuzzer
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    $SRC/hothd_host_command_fuzzer.cc \
    "$OBJ_DIR/hothd_host_command.o" \
    "$OBJ_DIR/hothd_message_util.o" \
    "$OBJ_DIR/hothd_log_collector_util.o" \
    "$OBJ_DIR/hothd_message_file.o" \
    "$OBJ_DIR/hothd_mtd_util.o" \
    "$OBJ_DIR/hothd_fs.o" \
    "$OBJ_DIR/hothd_sys.o" \
    "${STDPLUS_OBJS[@]}" \
    -o $OUT/hothd_host_command_fuzzer \
    $LIB_FUZZING_ENGINE

# 3. Hoth D-Bus control, EcUtil, Asset/OpenTitan ID, HothState, Version, SPI/MTD updater fuzzer
$CXX $CXXFLAGS "${COMMON_FLAGS[@]}" \
    $SRC/hothd_control_fuzzer.cc \
    "$OBJ_DIR/hothd_hoth.o" \
    "$OBJ_DIR/hothd_ec_util.o" \
    "$OBJ_DIR/hothd_asset.o" \
    "$OBJ_DIR/hothd_hoth_state.o" \
    "$OBJ_DIR/hothd_version.o" \
    "$OBJ_DIR/hothd_firmware_spi_updater.o" \
    "$OBJ_DIR/hothd_firmware_mtd_updater.o" \
    "$OBJ_DIR/hothd_message_util.o" \
    "$OBJ_DIR/hothd_mtd_util.o" \
    "$OBJ_DIR/hothd_fs.o" \
    "$OBJ_DIR/hothd_sys.o" \
    "${STDPLUS_OBJS[@]}" \
    -o $OUT/hothd_control_fuzzer \
    $LIB_FUZZING_ENGINE

cp $SRC/hothd_payload_fuzzer.dict $OUT/
cp $SRC/hothd_control_fuzzer.dict $OUT/
