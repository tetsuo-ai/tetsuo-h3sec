cmake_minimum_required(VERSION 3.10)
project(h3sec VERSION 0.1.0 LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Werror -D_GNU_SOURCE -pthread -fPIC")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-comment -Wno-ignored-qualifiers")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-delete-null-pointer-checks -fno-strict-aliasing")

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-nonnull-compare")
endif()

set(CMAKE_C_FLAGS_DEBUG "-g -Og")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

# Sanitizers
option(ENABLE_SANITIZERS "Enable ASan + UBSan" OFF)
if(ENABLE_SANITIZERS)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
endif()

# tetsuo-pulse paths
set(TETSUO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../tetsuo-pulse)
set(TETSUO_BUILD_DIR ${CMAKE_CURRENT_BINARY_DIR}/tetsuo-pulse-build)

# Find pre-built tetsuo-pulse static library
# User must build tetsuo-pulse first:
#   cmake -S tetsuo-pulse -B tetsuo-pulse/build && cmake --build tetsuo-pulse/build
find_library(SOCKET_LIB socket PATHS ${TETSUO_DIR}/build NO_DEFAULT_PATH)

if(NOT SOCKET_LIB)
    message(STATUS "Pre-built libsocket not found, building tetsuo-pulse...")

    # Build tetsuo-pulse as external project at configure time
    set(TETSUO_CMAKE_ARGS
        -S ${TETSUO_DIR}
        -B ${TETSUO_BUILD_DIR}
        -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
        -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
        -DENABLE_TLS=ON
        -DENABLE_SANITIZERS=${ENABLE_SANITIZERS}
    )
    if(OPENSSL_ROOT_DIR)
        list(APPEND TETSUO_CMAKE_ARGS -DOPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR})
    endif()
    if(CMAKE_C_FLAGS)
        list(APPEND TETSUO_CMAKE_ARGS "-DCMAKE_C_FLAGS=${CMAKE_C_FLAGS}")
    endif()
    execute_process(
        COMMAND ${CMAKE_COMMAND} ${TETSUO_CMAKE_ARGS}
        RESULT_VARIABLE TETSUO_CONFIG_RESULT
    )
    if(NOT TETSUO_CONFIG_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to configure tetsuo-pulse")
    endif()

    execute_process(
        COMMAND ${CMAKE_COMMAND} --build ${TETSUO_BUILD_DIR} -j --target socket_static
        RESULT_VARIABLE TETSUO_BUILD_RESULT
    )
    if(NOT TETSUO_BUILD_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to build tetsuo-pulse")
    endif()

    find_library(SOCKET_LIB socket PATHS ${TETSUO_BUILD_DIR} NO_DEFAULT_PATH)
    if(NOT SOCKET_LIB)
        message(FATAL_ERROR "libsocket.a not found after build")
    endif()
endif()

message(STATUS "Using tetsuo-pulse library: ${SOCKET_LIB}")

# Auto-detect quictls submodule
if(NOT OPENSSL_ROOT_DIR)
    set(_QUICTLS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/quictls/install")
    if(EXISTS "${_QUICTLS_DIR}/include/openssl/ssl.h")
        set(OPENSSL_ROOT_DIR "${_QUICTLS_DIR}")
        list(APPEND CMAKE_PREFIX_PATH "${_QUICTLS_DIR}")
        set(OPENSSL_USE_STATIC_LIBS TRUE)
    endif()
endif()

# Find OpenSSL (required by tetsuo-pulse)
find_package(OpenSSL REQUIRED)

# Find liburing if available
find_library(LIBURING_LIB uring)

# Scanner sources
set(H3SEC_SOURCES
    src/main.c
    src/target.c
    src/scenario_registry.c
    src/scenario_qpack.c
    src/scenario_framing.c
    src/scenario_smuggling.c
    src/detect.c
    src/report.c
    src/qpack_builder.c
    src/h3_builder.c
)

add_executable(h3sec ${H3SEC_SOURCES})

target_include_directories(h3sec PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${TETSUO_DIR}/include
)

# QUIC/TLS types require this define
target_compile_definitions(h3sec PRIVATE SOCKET_HAS_TLS=1)

# Link against tetsuo-pulse and its transitive dependencies
target_link_libraries(h3sec ${SOCKET_LIB} OpenSSL::SSL OpenSSL::Crypto pthread m dl)

if(LIBURING_LIB)
    target_link_libraries(h3sec ${LIBURING_LIB})
endif()
