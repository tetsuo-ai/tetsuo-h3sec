/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICFrame.h"

size_t
SocketQUICFrame_encode_handshake_done (uint8_t *out, size_t out_size)
{
  if (!out || out_size < 1)
    return 0;


  out[0] = QUIC_FRAME_HANDSHAKE_DONE;

  return 1;
}
