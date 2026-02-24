# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Tetsuo AI

cmake_minimum_required(VERSION 3.10)
project(tetsuo-pulse VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

# Options
option(ENABLE_TLS "Enable TLS support (requires OpenSSL/quictls)" ON)
option(ENABLE_SANITIZERS "Enable ASan + UBSan" OFF)

# Compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Werror")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-unused-function -Wno-unused-variable")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-comment -Wno-implicit-int -Wno-ignored-qualifiers")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-return-type -Wno-error=return-type -Wno-implicit-fallthrough")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-delete-null-pointer-checks -D_GNU_SOURCE -pthread")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-strict-aliasing -fPIC")

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-nonnull-compare")
endif()

set(CMAKE_C_FLAGS_DEBUG "-g -Og")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

if(ENABLE_SANITIZERS)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
endif()

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(POLL_BACKEND "epoll")
elseif(CMAKE_SYSTEM_NAME MATCHES "Darwin|FreeBSD|OpenBSD|NetBSD")
    set(POLL_BACKEND "kqueue")
else()
    set(POLL_BACKEND "poll")
endif()

find_library(LIBURING_LIB uring)
if(LIBURING_LIB)
    set(HAS_IO_URING 1)
else()
    set(HAS_IO_URING 0)
endif()

# Auto-detect quictls submodule
if(ENABLE_TLS AND NOT OPENSSL_ROOT_DIR)
    set(_QUICTLS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/quictls/install")
    if(EXISTS "${_QUICTLS_DIR}/include/openssl/ssl.h")
        set(OPENSSL_ROOT_DIR "${_QUICTLS_DIR}")
        list(APPEND CMAKE_PREFIX_PATH "${_QUICTLS_DIR}")
        set(OPENSSL_USE_STATIC_LIBS TRUE)
    endif()
endif()

if(ENABLE_TLS)
    find_package(OpenSSL REQUIRED)
endif()

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

set(CORE_SOURCES
    src/core/Arena.c
    src/core/Except.c
    src/core/HashTable.c
    src/core/SocketCrypto.c
    src/core/SocketError.c
    src/core/SocketEvent.c
    src/core/SocketLog.c
    src/core/SocketMetrics.c
    src/core/SocketRateLimit.c
    src/core/SocketSecurity.c
    src/core/SocketTimer.c
    src/core/SocketUTF8.c
    src/core/SocketUtil.c
    src/core/TimeWindow.c
)

set(SOCKET_SOURCES
    src/socket/Socket.c
    src/socket/Socket-connect.c
    src/socket/Socket-fd.c
    src/socket/Socket-options.c
    src/socket/SocketAsync.c
    src/socket/SocketBuf.c
    src/socket/SocketCommon.c
    src/socket/SocketDgram.c
    src/socket/SocketIO.c
)

set(DNS_SOURCES
    src/dns/SocketDNS.c
    src/dns/SocketDNSConfig.c
    src/dns/SocketDNSCookie.c
    src/dns/SocketDNSDeadServer.c
    src/dns/SocketDNSError.c
    src/dns/SocketDNSNegCache.c
    src/dns/SocketDNSResolver.c
    src/dns/SocketDNSSEC.c
    src/dns/SocketDNSServfailCache.c
    src/dns/SocketDNSTransport.c
    src/dns/SocketDNSWire.c
)

set(POLL_SOURCES src/poll/SocketPoll.c)
if(POLL_BACKEND STREQUAL "epoll")
    list(APPEND POLL_SOURCES src/poll/SocketPoll_epoll.c)
elseif(POLL_BACKEND STREQUAL "kqueue")
    list(APPEND POLL_SOURCES src/poll/SocketPoll_kqueue.c)
else()
    list(APPEND POLL_SOURCES src/poll/SocketPoll_poll.c)
endif()

set(TLS_SOURCES
    src/tls/SocketTLS.c
    src/tls/SocketTLSConfig.c
    src/tls/SocketTLSContext-alpn.c
    src/tls/SocketTLSContext-certs.c
    src/tls/SocketTLSContext-core.c
    src/tls/SocketTLSContext-crl.c
    src/tls/SocketTLSContext-ct.c
    src/tls/SocketTLSContext-pinning.c
    src/tls/SocketTLSContext-session.c
    src/tls/SocketTLSContext-verify.c
    src/tls/SocketTLS-ktls.c
    src/tls/SocketTLS-performance.c
    src/tls/SocketDTLS.c
    src/tls/SocketDTLS-cookie.c
    src/tls/SocketDTLSContext.c
)

set(HTTP_SOURCES
    src/http/SocketHTTP-core.c
    src/http/SocketHTTP-headers.c
    src/http/SocketHTTP3-constants.c
    src/http/h3/SocketHTTP3-connection.c
    src/http/h3/SocketHTTP3-frame.c
    src/http/h3/SocketHTTP3-request.c
    src/http/h3/SocketHTTP3-stream.c
    src/http/h3/SocketHTTP3-validate.c
    src/http/hpack/SocketHPACK.c
    src/http/hpack/SocketHPACK-huffman.c
    src/http/hpack/SocketHPACK-table.c
    src/http/qpack/SocketQPACK-base.c
    src/http/qpack/SocketQPACK-blocked.c
    src/http/qpack/SocketQPACK-capacity.c
    src/http/qpack/SocketQPACK-config.c
    src/http/qpack/SocketQPACK-decoder-stream.c
    src/http/qpack/SocketQPACK-encoder.c
    src/http/qpack/SocketQPACK-encoder-stream.c
    src/http/qpack/SocketQPACK-field-literal.c
    src/http/qpack/SocketQPACK-index.c
    src/http/qpack/SocketQPACK-indexed.c
    src/http/qpack/SocketQPACK-literal-name-ref.c
    src/http/qpack/SocketQPACK-literal-postbase.c
    src/http/qpack/SocketQPACK-prefix.c
    src/http/qpack/SocketQPACK-representation.c
)

set(QUIC_SOURCES
    src/quic/SocketQUICAck.c
    src/quic/SocketQUICAddrValidation.c
    src/quic/SocketQUICCongestion.c
    src/quic/SocketQUICConnection-demux.c
    src/quic/SocketQUICConnection-termination.c
    src/quic/SocketQUICConnectionID.c
    src/quic/SocketQUICConnectionID-pool.c
    src/quic/SocketQUICCrypto.c
    src/quic/SocketQUICError.c
    src/quic/SocketQUICError-handling.c
    src/quic/SocketQUICFlow.c
    src/quic/SocketQUICFrame.c
    src/quic/SocketQUICFrame-close.c
    src/quic/SocketQUICFrame-connid.c
    src/quic/SocketQUICFrame-crypto.c
    src/quic/SocketQUICFrame-flow.c
    src/quic/SocketQUICFrame-handshake.c
    src/quic/SocketQUICFrame-path.c
    src/quic/SocketQUICFrame-stream.c
    src/quic/SocketQUICFrame-token.c
    src/quic/SocketQUICHandshake.c
    src/quic/SocketQUICLoss.c
    src/quic/SocketQUICMigration.c
    src/quic/SocketQUICPacket.c
    src/quic/SocketQUICPacket-initial.c
    src/quic/SocketQUICPacket-receive.c
    src/quic/SocketQUICPMTU.c
    src/quic/SocketQUICStream.c
    src/quic/SocketQUICStream-state.c
    src/quic/SocketQUICTLS.c
    src/quic/SocketQUICTransport.c
    src/quic/SocketQUICTransportParams.c
    src/quic/SocketQUICVarInt.c
    src/quic/SocketQUICVersion.c
    src/quic/SocketQUICWire.c
)

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

set(ALL_SOURCES
    ${CORE_SOURCES}
    ${SOCKET_SOURCES}
    ${DNS_SOURCES}
    ${POLL_SOURCES}
    ${HTTP_SOURCES}
    ${QUIC_SOURCES}
)

if(ENABLE_TLS)
    list(APPEND ALL_SOURCES ${TLS_SOURCES})
endif()

add_library(socket_objects OBJECT ${ALL_SOURCES})

target_include_directories(socket_objects PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(ENABLE_TLS)
    target_include_directories(socket_objects PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()

target_compile_definitions(socket_objects PRIVATE
    SOCKET_HAS_HTTP=1
    SOCKETHTTP1_HAS_COMPRESSION=0
    SOCKET_HAS_WEBSOCKET=0
    SOCKET_HAS_IO_URING=${HAS_IO_URING}
)

if(ENABLE_TLS)
    target_compile_definitions(socket_objects PRIVATE SOCKET_HAS_TLS=1)
endif()

if(POLL_BACKEND STREQUAL "epoll")
    target_compile_definitions(socket_objects PRIVATE SOCKET_POLL_EPOLL=1)
elseif(POLL_BACKEND STREQUAL "kqueue")
    target_compile_definitions(socket_objects PRIVATE SOCKET_POLL_KQUEUE=1)
endif()

# Static library
add_library(socket STATIC $<TARGET_OBJECTS:socket_objects>)

# Explicit target for external builds (cmake --build . --target socket_static)
add_library(socket_static STATIC $<TARGET_OBJECTS:socket_objects>)
set_target_properties(socket_static PROPERTIES OUTPUT_NAME socket)

target_include_directories(socket PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
