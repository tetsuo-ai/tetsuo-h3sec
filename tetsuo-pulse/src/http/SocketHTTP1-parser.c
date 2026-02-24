/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "http/SocketHTTP-private.h"
#include "http/SocketHTTP1-private.h"
#include "http/SocketHTTP1.h"

#include <assert.h>
#include <string.h>


#define HTTP1_DECIMAL_BASE 10


#define STATUS_CODE_ROW                                                    \
  {                                                                        \
    __, S3, __, CR, __, __, __, __, SC, __, __, __, __, __, __, __, __, __ \
  }
#define SP_AFTER_STAT_ROW                                                  \
  {                                                                        \
    __, RE, RE, CR, HS, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, __ \
  }
#define REASON_ROW                                                         \
  {                                                                        \
    __, RE, RE, CR, HS, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, RE, __ \
  }
#define VERSION_H_ROW                                                      \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, V1, __, __, __, __, __ \
  }
#define VERSION_T1_ROW                                                     \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, V2, __, __, __, __, __ \
  }
#define VERSION_T2_ROW                                                     \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, __, VP, __, __, __, __ \
  }
#define VERSION_P_ROW                                                      \
  {                                                                        \
    __, __, __, __, __, __, VS, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define VERSION_SLASH_ROW                                                  \
  {                                                                        \
    __, __, __, __, __, __, __, __, VM, __, __, __, __, __, __, __, __, __ \
  }
#define VERSION_MAJOR_ROW                                                  \
  {                                                                        \
    __, __, __, __, __, __, __, VD, VM, __, __, __, __, __, __, __, __, __ \
  }
#define VERSION_DOT_ROW                                                    \
  {                                                                        \
    __, __, __, __, __, __, __, __, Vm, __, __, __, __, __, __, __, __, __ \
  }
#define LINE_CR_ROW                                                        \
  {                                                                        \
    __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define LINE_LF_ROW                                                        \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define HEADER_START_ROW                                                   \
  {                                                                        \
    __, __, __, HL, _C, __, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ \
  }
#define HEADER_NAME_ROW                                                    \
  {                                                                        \
    __, __, __, __, __, HC, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ \
  }
#define HEADER_COLON_ROW                                                   \
  {                                                                        \
    __, HC, HC, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ \
  }
#define HEADER_VALUE_ROW                                                   \
  {                                                                        \
    __, HV, HV, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ \
  }
#define HEADER_V_OWS_ROW                                                   \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define HEADER_CR_ROW                                                      \
  {                                                                        \
    __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define HEADER_LF_ROW                                                      \
  {                                                                        \
    __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }
#define HEADERS_END_ROW                                                    \
  {                                                                        \
    __, __, __, __, _C, __, __, __, __, __, __, __, __, __, __, __, __, __ \
  }


#define STATUS_CODE_ACT_ROW                                                \
  {                                                                        \
    _E, _N, _E, _N, _E, _E, _E, _E, SD, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define SP_AFTER_STAT_ACT_ROW                                              \
  {                                                                        \
    _E, _N, _N, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E \
  }
#define REASON_ACT_ROW                                                     \
  {                                                                        \
    _E, _R, _R, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E \
  }
#define VERSION_H_ACT_ROW                                                  \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E \
  }
#define VERSION_T1_ACT_ROW                                                 \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E \
  }
#define VERSION_T2_ACT_ROW                                                 \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E \
  }
#define VERSION_P_ACT_ROW                                                  \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define VERSION_SLASH_ACT_ROW                                              \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define VERSION_MAJOR_ACT_ROW                                              \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _N, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define VERSION_DOT_ACT_ROW                                                \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, Mn, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define LINE_CR_ACT_ROW                                                    \
  {                                                                        \
    _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define LINE_LF_ACT_ROW                                                    \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define HEADER_START_ACT_ROW                                               \
  {                                                                        \
    _E, _E, _E, _N, HD, _E, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E \
  }
#define HEADER_NAME_ACT_ROW                                                \
  {                                                                        \
    _E, _E, _E, _E, _E, _N, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E \
  }
#define HEADER_COLON_ACT_ROW                                               \
  {                                                                        \
    _E, _N, _N, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E \
  }
#define HEADER_VALUE_ACT_ROW                                               \
  {                                                                        \
    _E, _v, _v, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E \
  }
#define HEADER_V_OWS_ACT_ROW                                               \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define HEADER_CR_ACT_ROW                                                  \
  {                                                                        \
    _E, _E, _E, _E, HE, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define HEADER_LF_ACT_ROW                                                  \
  {                                                                        \
    _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }
#define HEADERS_END_ACT_ROW                                                \
  {                                                                        \
    _E, _E, _E, _E, HD, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E \
  }


const uint8_t http1_char_class[256] = {


  17, 0,  0,  0,  0,  0,  0,  0,

  0,  2,  4,  0,  0,  3,  0,  0,


  0,  0,  0,  0,  0,  0,  0,  0,

  0,  0,  0,  0,  0,  0,  0,  0,


  1,  14, 15, 14, 14, 14, 14, 14,

  15, 15, 14, 14, 15, 14, 7,  6,


  8,  8,  8,  8,  8,  8,  8,  8,

  8,  8,  5,  15, 15, 15, 15, 15,


  15, 9,  9,  9,  9,  9,  9,  10,

  11, 10, 10, 10, 10, 10, 10, 10,


  13, 10, 10, 10, 12, 10, 10, 10,

  10, 10, 10, 15, 15, 15, 14, 14,


  14, 9,  9,  9,  9,  9,  9,  10,

  11, 10, 10, 10, 10, 10, 10, 10,


  13, 10, 10, 10, 12, 10, 10, 10,

  10, 10, 10, 15, 14, 15, 14, 17,


  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
  16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
};


#define __ HTTP1_PS_ERROR
#define _C HTTP1_PS_COMPLETE


#define ST HTTP1_PS_START
#define ME HTTP1_PS_METHOD
#define S1 HTTP1_PS_SP_AFTER_METHOD
#define UR HTTP1_PS_URI
#define S2 HTTP1_PS_SP_AFTER_URI
#define SC HTTP1_PS_STATUS_CODE
#define S3 HTTP1_PS_SP_AFTER_STATUS
#define RE HTTP1_PS_REASON
#define VH HTTP1_PS_VERSION_H
#define V1 HTTP1_PS_VERSION_T1
#define V2 HTTP1_PS_VERSION_T2
#define VP HTTP1_PS_VERSION_P
#define VS HTTP1_PS_VERSION_SLASH
#define VM HTTP1_PS_VERSION_MAJOR
#define VD HTTP1_PS_VERSION_DOT
#define Vm HTTP1_PS_VERSION_MINOR
#define CR HTTP1_PS_LINE_CR
#define LF HTTP1_PS_LINE_LF
#define HS HTTP1_PS_HEADER_START
#define HN HTTP1_PS_HEADER_NAME
#define HC HTTP1_PS_HEADER_COLON
#define HV HTTP1_PS_HEADER_VALUE
#define HR HTTP1_PS_HEADER_CR
#define HL HTTP1_PS_HEADERS_END_LF


const uint8_t http1_req_state[HTTP1_NUM_STATES][HTTP1_NUM_CLASSES] = {

  { __, __, __, __, __, __, __, __, __, ME, ME, ME, ME, ME, ME, __, __, __ },
  { __, S1, __, __, __, __, __, __, ME, ME, ME, ME, ME, ME, ME, __, __, __ },
  { __, __, __, __, __, UR, UR, UR, UR, UR, UR, UR, UR, UR, UR, UR, __, __ },
  { __, S2, __, CR, HS, UR, UR, UR, UR, UR, UR, UR, UR, UR, UR, UR, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, VH, __, __, __, __, __, __ },
  STATUS_CODE_ROW,
  SP_AFTER_STAT_ROW,
  REASON_ROW,
  VERSION_H_ROW,
  { __, __, __, __, __, __, __, __, __, __, __, __, V2, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, VP, __, __, __, __ },
  { __, __, __, __, __, __, VS, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, VM, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, VD, VM, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, Vm, __, __, __, __, __, __, __, __, __ },
  { __, __, __, CR, HS, __, __, __, Vm, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, HL, _C, __, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ },
  { __, __, __, __, __, HC, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ },
  { __, HC, HC, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ },
  { __, HV, HV, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, _C, __, __, __, __, __, __, __, __, __, __, __, __, __ },

};


const uint8_t http1_resp_state[HTTP1_NUM_STATES][HTTP1_NUM_CLASSES] = {

  { __, __, __, __, __, __, __, __, __, __, __, VH, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  STATUS_CODE_ROW,
  SP_AFTER_STAT_ROW,
  REASON_ROW,
  VERSION_H_ROW,
  { __, __, __, __, __, __, __, __, __, __, __, __, V2, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, VP, __, __, __, __ },
  { __, __, __, __, __, __, VS, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, VM, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, VD, VM, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, Vm, __, __, __, __, __, __, __, __, __ },
  { __, SC, __, __, __, __, __, __, Vm, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, HL, _C, __, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ },
  { __, __, __, __, __, HC, __, HN, HN, HN, HN, HN, HN, HN, HN, __, __, __ },
  { __, HC, HC, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ },
  { __, HV, HV, HR, HS, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, HV, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, HS, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __, __ },
  { __, __, __, __, _C, __, __, __, __, __, __, __, __, __, __, __, __, __ },
};


#define _N HTTP1_ACT_NONE
#define _M HTTP1_ACT_STORE_METHOD
#define _U HTTP1_ACT_STORE_URI
#define _R HTTP1_ACT_STORE_REASON
#define _h HTTP1_ACT_STORE_NAME
#define _v HTTP1_ACT_STORE_VALUE
#define ME_ HTTP1_ACT_METHOD_END
#define UE_ HTTP1_ACT_URI_END
#define MJ HTTP1_ACT_VERSION_MAJ
#define Mn HTTP1_ACT_VERSION_MIN
#define SD HTTP1_ACT_STATUS_DIGIT
#define HE HTTP1_ACT_HEADER_END
#define HD HTTP1_ACT_HEADERS_DONE
#define _E HTTP1_ACT_ERROR


const uint8_t http1_req_action[HTTP1_NUM_STATES][HTTP1_NUM_CLASSES] = {

  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _M, _M, _M, _M, _M, _M, _E, _E, _E },
  { _E, ME_, _E, _E, _E, _E, _E, _E, _M, _M, _M, _M, _M, _M, _M, _E, _E, _E },
  { _E, _E, _E, _E, _E, _U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _E, _E },
  { _E, UE_, _E, _N, _N, _U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E },
  STATUS_CODE_ACT_ROW,
  { _E, _N, _N, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E },
  { _E, _R, _R, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _N, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, Mn, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _N, _N, _E, _E, _E, Mn, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _N, HD, _E, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E },
  { _E, _E, _E, _E, _E, _N, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E },
  { _E, _N, _N, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E },
  { _E, _v, _v, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, HE, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, HD, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
};


const uint8_t http1_resp_action[HTTP1_NUM_STATES][HTTP1_NUM_CLASSES] = {

  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  STATUS_CODE_ACT_ROW,
  { _E, _N, _N, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E },
  { _E, _R, _R, _N, _N, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _R, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _N, MJ, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, Mn, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _N, _E, _E, _E, _E, _E, _E, Mn, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _N, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _N, HD, _E, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E },
  { _E, _E, _E, _E, _E, _N, _E, _h, _h, _h, _h, _h, _h, _h, _h, _E, _E, _E },
  { _E, _N, _N, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E },
  { _E, _v, _v, _N, HE, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _v, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, HE, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
  { _E, _E, _E, _E, HD, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E, _E },
};


#undef __
#undef _C
#undef ST
#undef ME
#undef S1
#undef UR
#undef S2
#undef SC
#undef S3
#undef RE
#undef VH
#undef V1
#undef V2
#undef VP
#undef VS
#undef VM
#undef VD
#undef Vm
#undef CR
#undef LF
#undef HS
#undef HN
#undef HC
#undef HV
#undef HR
#undef HL
#undef _N
#undef _M
#undef _U
#undef _R
#undef _h
#undef _v
#undef ME_
#undef UE_
#undef MJ
#undef Mn
#undef SD
#undef HE
#undef HD
#undef _E

const Except_T SocketHTTP1_ParseError
    = { &SocketHTTP1_ParseError, "HTTP/1.1 parse error" };


SOCKET_DECLARE_MODULE_EXCEPTION (SocketHTTP1);

#define RAISE_MODULE_ERROR(e) SOCKET_RAISE_MODULE_ERROR (SocketHTTP1, e)


#define HTTP1_MAX_VERSION_DIGIT 9


#define HTTP1_MAX_STATUS_CODE 999


#define HTTP1_HEADER_OVERHEAD 4

static const char *result_strings[] = {
  [HTTP1_OK] = "OK",
  [HTTP1_INCOMPLETE] = "Incomplete - need more data",
  [HTTP1_ERROR] = "Parse error",
  [HTTP1_ERROR_LINE_TOO_LONG] = "Request/status line too long",
  [HTTP1_ERROR_INVALID_METHOD] = "Invalid HTTP method",
  [HTTP1_ERROR_INVALID_URI] = "Invalid request target",
  [HTTP1_ERROR_INVALID_VERSION] = "Invalid HTTP version",
  [HTTP1_ERROR_INVALID_STATUS] = "Invalid status code",
  [HTTP1_ERROR_INVALID_HEADER_NAME] = "Invalid header name",
  [HTTP1_ERROR_INVALID_HEADER_VALUE] = "Invalid header value",
  [HTTP1_ERROR_HEADER_TOO_LARGE] = "Header too large",
  [HTTP1_ERROR_TOO_MANY_HEADERS] = "Too many headers",
  [HTTP1_ERROR_INVALID_CONTENT_LENGTH] = "Invalid Content-Length",
  [HTTP1_ERROR_INVALID_CHUNK_SIZE] = "Invalid chunk size",
  [HTTP1_ERROR_CHUNK_TOO_LARGE] = "Chunk too large",
  [HTTP1_ERROR_BODY_TOO_LARGE] = "Body too large",
  [HTTP1_ERROR_INVALID_TRAILER] = "Invalid trailer",
  [HTTP1_ERROR_UNSUPPORTED_TRANSFER_CODING] = "Unsupported transfer coding",
  [HTTP1_ERROR_UNEXPECTED_EOF] = "Unexpected end of input",
  [HTTP1_ERROR_SMUGGLING_DETECTED] = "Request smuggling attempt detected"
};

const char *
SocketHTTP1_result_string (SocketHTTP1_Result result)
{
  size_t max_result = sizeof (result_strings) / sizeof (result_strings[0]);

  if (result >= 0 && (size_t)result < max_result && result_strings[result])
    return result_strings[result];

  return "Unknown error";
}

void
SocketHTTP1_config_defaults (SocketHTTP1_Config *config)
{
  assert (config);

  config->max_request_line = SOCKETHTTP1_MAX_REQUEST_LINE;
  config->max_header_name = SOCKETHTTP1_MAX_HEADER_NAME;
  config->max_header_value = SOCKETHTTP1_MAX_HEADER_VALUE;
  config->max_decompressed_size = SOCKET_SECURITY_MAX_BODY_SIZE;
  config->max_headers = SOCKETHTTP1_MAX_HEADERS;
  config->max_header_size = SOCKETHTTP1_MAX_HEADER_SIZE;
  config->max_chunk_size = SOCKETHTTP1_MAX_CHUNK_SIZE;
  config->max_chunk_ext = SOCKETHTTP1_MAX_CHUNK_EXT;
  config->max_trailer_size = SOCKETHTTP1_MAX_TRAILER_SIZE;
  config->max_header_line = SOCKETHTTP1_MAX_HEADER_LINE;
  config->trailer_entry_overhead = SOCKETHTTP1_TRAILER_ENTRY_OVERHEAD;
  config->allow_obs_fold = 0;
  config->strict_mode = 1;
}

static int
init_token_buffers (SocketHTTP1_Parser_T parser)
{
  if (http1_tokenbuf_init (
          &parser->method_buf, parser->arena, HTTP1_DEFAULT_METHOD_BUF_SIZE)
          < 0
      || http1_tokenbuf_init (
             &parser->uri_buf, parser->arena, HTTP1_DEFAULT_URI_BUF_SIZE)
             < 0
      || http1_tokenbuf_init (
             &parser->reason_buf, parser->arena, HTTP1_DEFAULT_REASON_BUF_SIZE)
             < 0
      || http1_tokenbuf_init (&parser->name_buf,
                              parser->arena,
                              HTTP1_DEFAULT_HEADER_NAME_BUF_SIZE)
             < 0
      || http1_tokenbuf_init (&parser->value_buf,
                              parser->arena,
                              HTTP1_DEFAULT_HEADER_VALUE_BUF_SIZE)
             < 0)
    {
      return -1;
    }
  return 0;
}

static void
reset_token_buffers (SocketHTTP1_Parser_T parser)
{
  http1_tokenbuf_reset (&parser->method_buf);
  http1_tokenbuf_reset (&parser->uri_buf);
  http1_tokenbuf_reset (&parser->reason_buf);
  http1_tokenbuf_reset (&parser->name_buf);
  http1_tokenbuf_reset (&parser->value_buf);
}

static void
reset_body_tracking (SocketHTTP1_Parser_T parser)
{
  parser->body_mode = HTTP1_BODY_NONE;
  parser->content_length = -1;
  parser->body_remaining = -1;
  parser->body_complete = 0;
  parser->body_read = 0;
  parser->chunk_size = 0;
  parser->chunk_remaining = 0;
}

SocketHTTP1_Parser_T
SocketHTTP1_Parser_new (SocketHTTP1_ParseMode mode,
                        const SocketHTTP1_Config *config,
                        Arena_T arena)
{
  SocketHTTP1_Parser_T parser;

  assert (arena);

  parser = CALLOC (arena, 1, sizeof (*parser));
  if (!parser)
    {
      SOCKET_ERROR_MSG ("Cannot allocate HTTP/1.1 parser");
      RAISE_MODULE_ERROR (SocketHTTP1_ParseError);
    }

  parser->mode = mode;
  parser->arena = arena;


  if (config)
    parser->config = *config;
  else
    SocketHTTP1_config_defaults (&parser->config);


  parser->state = HTTP1_STATE_START;
  parser->internal_state = HTTP1_PS_START;
  parser->error = HTTP1_OK;


  parser->headers = SocketHTTP_Headers_new (arena);
  if (!parser->headers)
    {
      SOCKET_ERROR_MSG ("Cannot allocate headers collection");
      RAISE_MODULE_ERROR (SocketHTTP1_ParseError);
    }


  if (init_token_buffers (parser) < 0)
    {
      SOCKET_ERROR_MSG ("Cannot allocate token buffers");
      RAISE_MODULE_ERROR (SocketHTTP1_ParseError);
    }

  reset_body_tracking (parser);

  return parser;
}

void
SocketHTTP1_Parser_free (SocketHTTP1_Parser_T *parser)
{
  if (parser && *parser)
    {
      *parser = NULL;
    }
}

void
SocketHTTP1_Parser_reset (SocketHTTP1_Parser_T parser)
{
  assert (parser);


  parser->state = HTTP1_STATE_START;
  parser->internal_state = HTTP1_PS_START;
  parser->error = HTTP1_OK;


  SocketHTTP_Headers_clear (parser->headers);
  if (parser->trailers)
    SocketHTTP_Headers_clear (parser->trailers);


  reset_token_buffers (parser);


  parser->header_count = 0;
  parser->total_header_size = 0;
  parser->trailer_count = 0;
  parser->total_trailer_size = 0;
  parser->line_length = 0;
  parser->header_line_length = 0;


  reset_body_tracking (parser);


  parser->version_major = 0;
  parser->version_minor = 0;
  parser->status_code = 0;


  parser->keepalive = 0;
  parser->is_upgrade = 0;
  parser->upgrade_protocol = NULL;
  parser->expects_continue = 0;


  memset (&parser->message, 0, sizeof (parser->message));
}

static int64_t
parse_cl_value (const char *str, size_t len)
{
  const char *p = str;
  size_t i = 0;
  int64_t value = 0;

  if (len == 0)
    len = strlen (str);
  if (len == 0)
    return -1;


  while (i < len && http1_is_ows (p[i]))
    i++;
  if (i == len)
    return -1;


  while (i < len && http1_is_digit (p[i]))
    {
      int digit = p[i] - '0';
      if (value > (INT64_MAX - digit) / HTTP1_DECIMAL_BASE)
        return -1;
      value = value * HTTP1_DECIMAL_BASE + digit;
      i++;
    }


  while (i < len && http1_is_ows (p[i]))
    i++;
  if (i < len)
    return -1;

  return value;
}

static int
cl_validator (const char *name,
              size_t name_len,
              const char *value,
              size_t value_len,
              void *userdata)
{
  int64_t *expected = (int64_t *)userdata;

  if (!sockethttp_name_equal (name, name_len, "Content-Length", 14))
    return 0;

  int64_t this_val = parse_cl_value (value, value_len);
  if (this_val < 0 || this_val != *expected)
    return -1;

  return 0;
}


static int64_t
parse_content_length (SocketHTTP_Headers_T headers)
{
  if (!headers)
    return -1;

  const char *first_cl = SocketHTTP_Headers_get_n (
      headers, "Content-Length", STRLEN_LIT ("Content-Length"));
  if (!first_cl)
    return -2;

  size_t first_len = strlen (first_cl);
  int64_t cl_val = parse_cl_value (first_cl, first_len);
  if (cl_val < 0)
    return -1;


  int err = SocketHTTP_Headers_iterate (headers, cl_validator, &cl_val);
  if (err != 0)
    return -1;

  return cl_val;
}


static inline int
http1_is_token_delimiter (char c)
{
  return c == ' ' || c == '\t' || c == ',';
}

static const char *
http1_skip_token_delimiters (const char *p)
{
  while (http1_is_token_delimiter (*p))
    p++;
  return p;
}

static size_t
http1_extract_token_bounds (const char *start, const char **end)
{
  const char *p = start;
  while (*p && !http1_is_token_delimiter (*p))
    p++;
  *end = p;
  return (size_t)(p - start);
}

static int
http1_contains_token (const char *value, const char *token)
{
  size_t tlen = strlen (token);
  if (tlen == 0)
    return 0;

  const char *p = value;
  while (*p)
    {
      p = http1_skip_token_delimiters (p);
      if (*p == '\0')
        break;

      const char *tok_end;
      size_t tok_len = http1_extract_token_bounds (p, &tok_end);

      if (sockethttp_name_equal (p, tok_len, token, tlen))
        return 1;

      p = tok_end;
    }

  return 0;
}


static int
te_chunked_is_last (const char *te_value)
{
  const char *p = te_value;
  const char *last_token = NULL;


  while (*p)
    {
      while (*p == ' ' || *p == '\t' || *p == ',')
        p++;
      if (*p == '\0')
        break;

      last_token = p;


      while (*p && *p != ',')
        p++;
    }

  if (!last_token)
    return 1;


  const char *end = last_token;
  while (*end && *end != ',' && *end != ' ' && *end != '\t')
    end++;
  size_t token_len = (size_t)(end - last_token);


  if (token_len == STRLEN_LIT ("chunked")
      && strncasecmp (last_token, "chunked", STRLEN_LIT ("chunked")) == 0)
    return 1;

  return 0;
}

static int
has_chunked_encoding (SocketHTTP_Headers_T headers)
{
  if (!headers)
    return 0;

  const char *te_values[SOCKETHTTP_MAX_HEADERS];
  size_t count = SocketHTTP_Headers_get_all_n (headers,
                                               "Transfer-Encoding",
                                               STRLEN_LIT ("Transfer-Encoding"),
                                               te_values,
                                               SOCKETHTTP_MAX_HEADERS);

  for (size_t i = 0; i < count; i++)
    {
      if (http1_contains_token (te_values[i], "chunked"))
        return 1;
    }

  return 0;
}


static int
contains_unsupported_coding (const char *te_value)
{
  static const char *unsupported[]
      = { "gzip", "x-gzip", "compress", "deflate", "identity", NULL };

  for (const char **u = unsupported; *u; u++)
    {
      if (http1_contains_token (te_value, *u))
        return 1;
    }

  return 0;
}


static int
has_other_transfer_coding (SocketHTTP_Headers_T headers)
{
  if (!headers)
    return 0;

  const char *te_values[SOCKETHTTP_MAX_HEADERS];
  size_t count = SocketHTTP_Headers_get_all_n (headers,
                                               "Transfer-Encoding",
                                               STRLEN_LIT ("Transfer-Encoding"),
                                               te_values,
                                               SOCKETHTTP_MAX_HEADERS);

  for (size_t i = 0; i < count; i++)
    {
      if (contains_unsupported_coding (te_values[i]))
        return 1;
    }

  return 0;
}


static int
validate_chunked_is_last (SocketHTTP_Headers_T headers)
{
  const char *te_values[SOCKETHTTP_MAX_HEADERS];
  size_t count = SocketHTTP_Headers_get_all_n (headers,
                                               "Transfer-Encoding",
                                               STRLEN_LIT ("Transfer-Encoding"),
                                               te_values,
                                               SOCKETHTTP_MAX_HEADERS);

  if (count == 0)
    return 1;


  return te_chunked_is_last (te_values[count - 1]);
}

static void
set_body_mode_chunked (SocketHTTP1_Parser_T parser)
{
  parser->body_mode = HTTP1_BODY_CHUNKED;
  parser->content_length = -1;
  parser->body_remaining = -1;
}

static void
set_body_mode_until_close (SocketHTTP1_Parser_T parser)
{
  parser->body_mode = HTTP1_BODY_UNTIL_CLOSE;
  parser->content_length = -1;
  parser->body_remaining = -1;
}

static void
set_body_mode_content_length (SocketHTTP1_Parser_T parser, int64_t length)
{
  parser->body_mode = HTTP1_BODY_CONTENT_LENGTH;
  parser->content_length = length;
  parser->body_remaining = length;

  if (length == 0)
    parser->body_complete = 1;
}

static void
set_body_mode_none (SocketHTTP1_Parser_T parser)
{
  parser->body_mode = HTTP1_BODY_NONE;
  parser->content_length = -1;
  parser->body_remaining = 0;
  parser->body_complete = 1;
}

static SocketHTTP1_Result
determine_body_mode (SocketHTTP1_Parser_T parser)
{
  int has_te;
  int64_t cl_value;
  int has_cl;

  has_te = SocketHTTP_Headers_has_n (
      parser->headers, "Transfer-Encoding", STRLEN_LIT ("Transfer-Encoding"));
  cl_value = parse_content_length (parser->headers);
  has_cl = (cl_value >= -1);


  if (has_cl && cl_value >= 0 && has_te)
    return HTTP1_ERROR_SMUGGLING_DETECTED;

  if (has_cl && cl_value == -1)
    return HTTP1_ERROR_INVALID_CONTENT_LENGTH;


  if (has_te)
    {
      if (!has_chunked_encoding (parser->headers))
        return HTTP1_ERROR_UNSUPPORTED_TRANSFER_CODING;


      if (parser->config.strict_mode
          && has_other_transfer_coding (parser->headers))
        return HTTP1_ERROR_UNSUPPORTED_TRANSFER_CODING;


      if (!validate_chunked_is_last (parser->headers))
        return HTTP1_ERROR_UNSUPPORTED_TRANSFER_CODING;

      set_body_mode_chunked (parser);
      return HTTP1_OK;
    }


  if (cl_value >= 0)
    {
      set_body_mode_content_length (parser, cl_value);
      return HTTP1_OK;
    }


  set_body_mode_none (parser);
  return HTTP1_OK;
}

static SocketHTTP_Version
map_http_version (int major, int minor)
{
  if (major == 1 && minor == 1)
    return HTTP_VERSION_1_1;
  if (major == 1 && minor == 0)
    return HTTP_VERSION_1_0;
  if (major == 0 && minor == 9)
    return HTTP_VERSION_0_9;
  if (major == 2 && minor == 0)
    return HTTP_VERSION_2;

  return HTTP_VERSION_1_1;
}

static int
determine_keepalive (SocketHTTP_Version version,
                     const SocketHTTP_Headers_T headers)
{
  if (version == HTTP_VERSION_1_1)
    {
      return !SocketHTTP_Headers_contains_n (headers,
                                             "Connection",
                                             STRLEN_LIT ("Connection"),
                                             "close",
                                             STRLEN_LIT ("close"));
    }


  return SocketHTTP_Headers_contains_n (headers,
                                        "Connection",
                                        STRLEN_LIT ("Connection"),
                                        "keep-alive",
                                        STRLEN_LIT ("keep-alive"));
}

static void
check_upgrade (SocketHTTP1_Parser_T parser)
{
  if (SocketHTTP_Headers_has_n (
          parser->headers, "Upgrade", STRLEN_LIT ("Upgrade")))
    {
      parser->is_upgrade = 1;
      parser->upgrade_protocol = SocketHTTP_Headers_get_n (
          parser->headers, "Upgrade", STRLEN_LIT ("Upgrade"));
    }
}

static SocketHTTP1_Result
finalize_common (SocketHTTP1_Parser_T parser, SocketHTTP_Version version)
{
  SocketHTTP1_Result result;

  result = determine_body_mode (parser);
  if (result != HTTP1_OK)
    return result;

  parser->keepalive = determine_keepalive (version, parser->headers);
  check_upgrade (parser);

  return HTTP1_OK;
}

static SocketHTTP1_Result
finalize_request (SocketHTTP1_Parser_T parser)
{
  SocketHTTP_Request *req = &parser->message.request;
  SocketHTTP1_Result result;
  SocketHTTP_Version version;


  req->method = SocketHTTP_method_parse (parser->method_buf.data,
                                         parser->method_buf.len);


  version = map_http_version (parser->version_major, parser->version_minor);
  req->version = version;


  if (!http1_tokenbuf_terminate (
          &parser->uri_buf, parser->arena, parser->config.max_request_line))
    return HTTP1_ERROR_LINE_TOO_LONG;


  req->path = parser->uri_buf.data;


  SocketHTTP_URI uri_temp;
  SocketHTTP_URIResult uri_res = SocketHTTP_URI_parse (
      req->path, parser->uri_buf.len, &uri_temp, parser->arena);
  if (uri_res != URI_PARSE_OK)
    return HTTP1_ERROR_INVALID_URI;


  req->authority
      = SocketHTTP_Headers_get_n (parser->headers, "Host", STRLEN_LIT ("Host"));


  req->headers = parser->headers;

  result = finalize_common (parser, version);
  if (result != HTTP1_OK)
    return result;

  req->has_body = (parser->body_mode != HTTP1_BODY_NONE);
  req->content_length = parser->content_length;


  if (SocketHTTP_Headers_contains_n (parser->headers,
                                     "Expect",
                                     STRLEN_LIT ("Expect"),
                                     "100-continue",
                                     STRLEN_LIT ("100-continue")))
    parser->expects_continue = 1;

  return HTTP1_OK;
}

static SocketHTTP1_Result
finalize_response (SocketHTTP1_Parser_T parser)
{
  SocketHTTP_Response *resp = &parser->message.response;
  SocketHTTP1_Result result;
  SocketHTTP_Version version;


  version = map_http_version (parser->version_major, parser->version_minor);
  resp->version = version;


  if (!http1_tokenbuf_terminate (
          &parser->reason_buf, parser->arena, parser->config.max_request_line))
    return HTTP1_ERROR_LINE_TOO_LONG;


  resp->status_code = parser->status_code;
  resp->reason_phrase = parser->reason_buf.data;


  resp->headers = parser->headers;


  if ((parser->status_code >= 100 && parser->status_code < 200)
      || parser->status_code == HTTP_STATUS_NO_CONTENT
      || parser->status_code == HTTP_STATUS_NOT_MODIFIED)
    {
      parser->body_mode = HTTP1_BODY_NONE;
      parser->body_complete = 1;
      resp->has_body = 0;
      resp->content_length = 0;
      return HTTP1_OK;
    }

  result = finalize_common (parser, version);
  if (result != HTTP1_OK)
    return result;

  resp->has_body = (parser->body_mode != HTTP1_BODY_NONE);
  resp->content_length = parser->content_length;

  return HTTP1_OK;
}

static void
set_error (SocketHTTP1_Parser_T parser, SocketHTTP1_Result error)
{
  parser->state = HTTP1_STATE_ERROR;
  parser->internal_state = HTTP1_PS_ERROR;
  parser->error = error;
}

#define RETURN_PARSE_ERROR(parser, err, p, data, consumed) \
  do                                                       \
    {                                                      \
      set_error ((parser), (err));                         \
      *(consumed) = (size_t)((p) - (data));                \
      return (parser)->error;                              \
    }                                                      \
  while (0)

static SocketHTTP1_Result
add_current_header (SocketHTTP1_Parser_T parser)
{
  char *name;
  char *value;
  size_t name_len;
  size_t value_len;


  name_len = parser->name_buf.len;
  value_len = parser->value_buf.len;

  name = http1_tokenbuf_terminate (
      &parser->name_buf, parser->arena, parser->config.max_header_name);
  value = http1_tokenbuf_terminate (
      &parser->value_buf, parser->arena, parser->config.max_header_value);

  if (!name || !value)
    return HTTP1_ERROR_HEADER_TOO_LARGE;

  if (parser->header_count >= parser->config.max_headers)
    return HTTP1_ERROR_TOO_MANY_HEADERS;

  size_t delta_temp;
  size_t delta;
  size_t new_total;
  if (!SocketSecurity_check_add (name_len, value_len, &delta_temp)
      || !SocketSecurity_check_add (
          delta_temp, (size_t)HTTP1_HEADER_OVERHEAD, &delta)
      || !SocketSecurity_check_add (
          parser->total_header_size, delta, &new_total))
    return HTTP1_ERROR_HEADER_TOO_LARGE;

  parser->total_header_size = new_total;
  if (parser->total_header_size > parser->config.max_header_size)
    return HTTP1_ERROR_HEADER_TOO_LARGE;


  if (SocketHTTP_Headers_add_ref (
          parser->headers, name, name_len, value, value_len)
      < 0)
    return HTTP1_ERROR_INVALID_HEADER_VALUE;

  parser->header_count++;


  http1_tokenbuf_release (&parser->name_buf);
  http1_tokenbuf_release (&parser->value_buf);

  return HTTP1_OK;
}

static SocketHTTP1_Result
state_to_error (HTTP1_InternalState state)
{
  switch (state)
    {
    case HTTP1_PS_START:
    case HTTP1_PS_METHOD:
      return HTTP1_ERROR_INVALID_METHOD;

    case HTTP1_PS_URI:
    case HTTP1_PS_SP_AFTER_METHOD:
      return HTTP1_ERROR_INVALID_URI;

    case HTTP1_PS_VERSION_H:
    case HTTP1_PS_VERSION_T1:
    case HTTP1_PS_VERSION_T2:
    case HTTP1_PS_VERSION_P:
    case HTTP1_PS_VERSION_SLASH:
    case HTTP1_PS_VERSION_MAJOR:
    case HTTP1_PS_VERSION_DOT:
    case HTTP1_PS_VERSION_MINOR:
    case HTTP1_PS_SP_AFTER_URI:
      return HTTP1_ERROR_INVALID_VERSION;

    case HTTP1_PS_STATUS_CODE:
    case HTTP1_PS_SP_AFTER_STATUS:
    case HTTP1_PS_REASON:
      return HTTP1_ERROR_INVALID_STATUS;

    case HTTP1_PS_HEADER_START:
    case HTTP1_PS_HEADER_NAME:
      return HTTP1_ERROR_INVALID_HEADER_NAME;

    case HTTP1_PS_HEADER_COLON:
    case HTTP1_PS_HEADER_VALUE:
    case HTTP1_PS_HEADER_CR:
      return HTTP1_ERROR_INVALID_HEADER_VALUE;

    default:
      return HTTP1_ERROR;
    }
}

static SocketHTTP1_Result
handle_store_action (SocketHTTP1_Parser_T parser,
                     uint8_t action,
                     char c,
                     const char *p,
                     const char *data,
                     size_t *consumed)
{
  int ret;

  switch (action)
    {
    case HTTP1_ACT_STORE_METHOD:
      ret = http1_tokenbuf_append (
          &parser->method_buf, parser->arena, c, SOCKETHTTP1_MAX_METHOD_LEN);
      if (ret < 0)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_INVALID_METHOD, p, data, consumed);
      break;

    case HTTP1_ACT_STORE_URI:
      ret = http1_tokenbuf_append (
          &parser->uri_buf, parser->arena, c, parser->config.max_request_line);
      if (ret < 0)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_LINE_TOO_LONG, p, data, consumed);
      break;

    case HTTP1_ACT_STORE_REASON:
      ret = http1_tokenbuf_append (&parser->reason_buf,
                                   parser->arena,
                                   c,
                                   parser->config.max_request_line);
      if (ret < 0)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_LINE_TOO_LONG, p, data, consumed);
      break;

    case HTTP1_ACT_STORE_NAME:
      ret = http1_tokenbuf_append (
          &parser->name_buf, parser->arena, c, parser->config.max_header_name);
      if (ret < 0)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_INVALID_HEADER_NAME, p, data, consumed);
      break;

    case HTTP1_ACT_STORE_VALUE:
      ret = http1_tokenbuf_append (&parser->value_buf,
                                   parser->arena,
                                   c,
                                   parser->config.max_header_value);
      if (ret < 0)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_HEADER_TOO_LARGE, p, data, consumed);
      break;

    default:
      break;
    }

  return HTTP1_OK;
}

static SocketHTTP1_Result
handle_method_end (SocketHTTP1_Parser_T parser,
                   const char *p,
                   const char *data,
                   size_t *consumed)
{
  if (parser->method_buf.len == 0)
    RETURN_PARSE_ERROR (parser, HTTP1_ERROR_INVALID_METHOD, p, data, consumed);

  if (!http1_tokenbuf_terminate (
          &parser->method_buf, parser->arena, parser->config.max_request_line))
    RETURN_PARSE_ERROR (parser, HTTP1_ERROR_LINE_TOO_LONG, p, data, consumed);

  return HTTP1_OK;
}

static SocketHTTP1_Result
handle_uri_end (SocketHTTP1_Parser_T parser,
                const char *p,
                const char *data,
                size_t *consumed)
{
  if (!http1_tokenbuf_terminate (
          &parser->uri_buf, parser->arena, parser->config.max_request_line))
    RETURN_PARSE_ERROR (parser, HTTP1_ERROR_LINE_TOO_LONG, p, data, consumed);

  return HTTP1_OK;
}

static SocketHTTP1_Result
handle_version_digit (SocketHTTP1_Parser_T parser,
                      uint8_t action,
                      char c,
                      const char *p,
                      const char *data,
                      size_t *consumed)
{
  if (action == HTTP1_ACT_VERSION_MAJ)
    {
      parser->version_major = parser->version_major * 10 + (c - '0');
      if (parser->version_major > HTTP1_MAX_VERSION_DIGIT)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_INVALID_VERSION, p, data, consumed);
    }
  else
    {
      parser->version_minor = parser->version_minor * 10 + (c - '0');
      if (parser->version_minor > HTTP1_MAX_VERSION_DIGIT)
        RETURN_PARSE_ERROR (
            parser, HTTP1_ERROR_INVALID_VERSION, p, data, consumed);
    }

  return HTTP1_OK;
}

static SocketHTTP1_Result
handle_status_digit (SocketHTTP1_Parser_T parser,
                     char c,
                     const char *p,
                     const char *data,
                     size_t *consumed)
{
  parser->status_code = parser->status_code * 10 + (c - '0');

  if (parser->status_code > HTTP1_MAX_STATUS_CODE)
    RETURN_PARSE_ERROR (parser, HTTP1_ERROR_INVALID_STATUS, p, data, consumed);

  return HTTP1_OK;
}

static void
calculate_next_body_state (SocketHTTP1_Parser_T parser,
                           HTTP1_InternalState *next_state)
{
  if (parser->body_complete)
    {
      parser->state = HTTP1_STATE_COMPLETE;
      *next_state = HTTP1_PS_COMPLETE;
    }
  else if (parser->body_mode == HTTP1_BODY_CHUNKED)
    {
      parser->state = HTTP1_STATE_CHUNK_SIZE;
      *next_state = HTTP1_PS_CHUNK_SIZE;
    }
  else
    {
      parser->state = HTTP1_STATE_BODY;
      *next_state = HTTP1_PS_BODY_IDENTITY;
    }
}

static inline int
in_header_state (HTTP1_InternalState state)
{
  return state >= HTTP1_PS_HEADER_START && state <= HTTP1_PS_HEADERS_END_LF;
}

static inline SocketHTTP1_Result
handle_body_state_exit (SocketHTTP1_Parser_T parser,
                        HTTP1_InternalState state,
                        size_t consumed_bytes,
                        size_t *consumed)
{
  parser->internal_state = state;
  *consumed = consumed_bytes;
  if (state == HTTP1_PS_COMPLETE)
    return HTTP1_OK;
  if (state == HTTP1_PS_ERROR)
    return parser->error;

  return HTTP1_OK;
}

static SocketHTTP1_Result
handle_dfa_action (SocketHTTP1_Parser_T parser,
                   uint8_t action,
                   uint8_t c,
                   const char *p,
                   const char *data,
                   size_t *consumed,
                   HTTP1_InternalState current_state,
                   HTTP1_InternalState *next_state)
{
  SocketHTTP1_Result result;

  switch (action)
    {
    case HTTP1_ACT_NONE:

      return HTTP1_OK;

    case HTTP1_ACT_STORE_METHOD:
    case HTTP1_ACT_STORE_URI:
    case HTTP1_ACT_STORE_REASON:
    case HTTP1_ACT_STORE_NAME:
    case HTTP1_ACT_STORE_VALUE:
      result = handle_store_action (parser, action, (char)c, p, data, consumed);
      return result;

    case HTTP1_ACT_METHOD_END:
      result = handle_method_end (parser, p, data, consumed);
      return result;

    case HTTP1_ACT_URI_END:
      result = handle_uri_end (parser, p, data, consumed);
      return result;

    case HTTP1_ACT_VERSION_MAJ:
    case HTTP1_ACT_VERSION_MIN:
      result
          = handle_version_digit (parser, action, (char)c, p, data, consumed);
      return result;

    case HTTP1_ACT_STATUS_DIGIT:
      result = handle_status_digit (parser, (char)c, p, data, consumed);
      return result;

    case HTTP1_ACT_HEADER_END:
      result = add_current_header (parser);
      if (result != HTTP1_OK)
        {
          set_error (parser, result);
          *consumed = (size_t)(p - data);
          return result;
        }
      return HTTP1_OK;

    case HTTP1_ACT_HEADERS_DONE:

      if (parser->mode == HTTP1_PARSE_REQUEST)
        result = finalize_request (parser);
      else
        result = finalize_response (parser);

      if (result != HTTP1_OK)
        {
          set_error (parser, result);
          *consumed = (size_t)(p - data) + 1;
          return result;
        }

      calculate_next_body_state (parser, next_state);
      parser->internal_state = *next_state;
      *consumed = (size_t)(p - data) + 1;
      return HTTP1_OK;

    case HTTP1_ACT_ERROR:
    default:
      set_error (parser, state_to_error (current_state));
      *consumed = (size_t)(p - data);
      return parser->error;
    }
}


static inline bool
is_valid_field_content_byte (unsigned char c)
{
  if (c < 0x20 && c != 0x09)
    return false;


  if (c == 0x7F)
    return false;

  return true;
}


static inline const char *
find_invalid_field_byte (const char *start, const char *end)
{
  for (const char *v = start; v < end; v++)
    {
      if (!is_valid_field_content_byte ((unsigned char)*v))
        return v;
    }
  return NULL;
}


static inline const char *
scan_header_value (const char *p, const char *end)
{
  const char *cr = memchr (p, '\r', (size_t)(end - p));


  const char *validate_end = cr ? cr : end;


  const char *invalid = find_invalid_field_byte (p, validate_end);
  if (invalid)
    return invalid;


  return validate_end;
}


static inline const char *
scan_header_name (const char *p, const char *end)
{
  while (p < end)
    {
      unsigned char c = (unsigned char)*p;
      if (c == ':')
        return p;

      if (!SOCKETHTTP_IS_TCHAR (c))
        return p;
      p++;
    }
  return end;
}


static inline int
process_header_value_chunk (SocketHTTP1_Parser_T parser,
                            const char *chunk,
                            size_t chunk_len)
{
  if (parser->header_line_length + chunk_len > parser->config.max_header_line)
    {
      set_error (parser, HTTP1_ERROR_HEADER_TOO_LARGE);
      return -1;
    }


  if (http1_tokenbuf_append_block (&parser->value_buf,
                                   parser->arena,
                                   chunk,
                                   chunk_len,
                                   parser->config.max_header_value)
      < 0)
    {
      set_error (parser, HTTP1_ERROR_HEADER_TOO_LARGE);
      return -1;
    }


  parser->line_length += chunk_len;
  parser->header_line_length += chunk_len;
  return 0;
}


static inline int
process_header_name_chunk (SocketHTTP1_Parser_T parser,
                           const char *chunk,
                           size_t chunk_len)
{
  if (parser->header_line_length + chunk_len > parser->config.max_header_line)
    {
      set_error (parser, HTTP1_ERROR_HEADER_TOO_LARGE);
      return -1;
    }


  if (http1_tokenbuf_append_block (&parser->name_buf,
                                   parser->arena,
                                   chunk,
                                   chunk_len,
                                   parser->config.max_header_name)
      < 0)
    {
      set_error (parser, HTTP1_ERROR_INVALID_HEADER_NAME);
      return -1;
    }


  parser->line_length += chunk_len;
  parser->header_line_length += chunk_len;
  return 0;
}

static inline SocketHTTP1_Result
execute_byte_action (SocketHTTP1_Parser_T parser,
                     uint8_t action,
                     uint8_t c,
                     const char *p,
                     const char *data,
                     size_t *consumed,
                     HTTP1_InternalState state,
                     HTTP1_InternalState *next_state)
{
  if (action == HTTP1_ACT_NONE)
    return HTTP1_OK;

  if (action == HTTP1_ACT_STORE_VALUE)
    {
      if (http1_tokenbuf_append (&parser->value_buf,
                                 parser->arena,
                                 (char)c,
                                 parser->config.max_header_value)
          < 0)
        {
          set_error (parser, HTTP1_ERROR_HEADER_TOO_LARGE);
          *consumed = (size_t)(p - data);
          return parser->error;
        }
      return HTTP1_OK;
    }

  if (action == HTTP1_ACT_STORE_NAME)
    {
      if (http1_tokenbuf_append (&parser->name_buf,
                                 parser->arena,
                                 (char)c,
                                 parser->config.max_header_name)
          < 0)
        {
          set_error (parser, HTTP1_ERROR_INVALID_HEADER_NAME);
          *consumed = (size_t)(p - data);
          return parser->error;
        }
      return HTTP1_OK;
    }

  return handle_dfa_action (
      parser, action, c, p, data, consumed, state, next_state);
}

static inline SocketHTTP1_Result
apply_state_transition (SocketHTTP1_Parser_T parser,
                        HTTP1_InternalState prev_state,
                        HTTP1_InternalState next_state,
                        const char *p,
                        const char *data,
                        size_t *consumed)
{
  if (next_state == HTTP1_PS_ERROR)
    {
      set_error (parser, state_to_error (prev_state));
      *consumed = (size_t)(p - data);
      return parser->error;
    }

  parser->line_length++;
  if (in_header_state (next_state))
    parser->header_line_length++;

  if (in_header_state (next_state)
      && parser->header_line_length > parser->config.max_header_line)
    {
      set_error (parser, HTTP1_ERROR_HEADER_TOO_LARGE);
      *consumed = (size_t)(p - data);
      return parser->error;
    }
  if (next_state <= HTTP1_PS_LINE_CR
      && parser->line_length > parser->config.max_request_line)
    {
      set_error (parser, HTTP1_ERROR_LINE_TOO_LONG);
      *consumed = (size_t)(p - data);
      return parser->error;
    }

  if (next_state == HTTP1_PS_HEADER_START)
    {
      parser->line_length = 0;
      parser->header_line_length = 0;
      parser->state = HTTP1_STATE_HEADERS;
    }

  return HTTP1_OK;
}

static SocketHTTP1_Result
parse_headers_loop (SocketHTTP1_Parser_T parser,
                    const char *data,
                    size_t len,
                    size_t *consumed,
                    const uint8_t (*state_table)[HTTP1_NUM_CLASSES],
                    const uint8_t (*action_table)[HTTP1_NUM_CLASSES])
{
  const char *p;
  const char *end;
  HTTP1_InternalState state;
  SocketHTTP1_Result result;

  *consumed = 0;

  p = data;
  end = data + len;
  state = parser->internal_state;

  while (p < end)
    {
      if (state >= HTTP1_PS_BODY_IDENTITY)
        return handle_body_state_exit (
            parser, state, (size_t)(p - data), consumed);

      if (state == HTTP1_PS_HEADER_VALUE)
        {
          const char *value_end = scan_header_value (p, end);
          size_t chunk_len = (size_t)(value_end - p);

          if (chunk_len > 0)
            {
              if (process_header_value_chunk (parser, p, chunk_len) < 0)
                {
                  *consumed = (size_t)(p - data);
                  return parser->error;
                }

              p = value_end;
              continue;
            }
        }

      if (state == HTTP1_PS_HEADER_NAME)
        {
          const char *name_end = scan_header_name (p, end);
          size_t chunk_len = (size_t)(name_end - p);

          if (chunk_len > 0)
            {
              if (process_header_name_chunk (parser, p, chunk_len) < 0)
                {
                  *consumed = (size_t)(p - data);
                  return parser->error;
                }

              p = name_end;
              continue;
            }
        }

      {
        uint8_t c = (uint8_t)*p;
        uint8_t cc = http1_char_class[c];
        HTTP1_InternalState next_state
            = (HTTP1_InternalState)state_table[state][cc];
        uint8_t action = action_table[state][cc];

        result = execute_byte_action (
            parser, action, c, p, data, consumed, state, &next_state);
        if (result != HTTP1_OK)
          return result;

        result = apply_state_transition (
            parser, state, next_state, p, data, consumed);
        if (result != HTTP1_OK)
          return result;

        state = next_state;
        p++;

        if (state >= HTTP1_PS_BODY_IDENTITY)
          return handle_body_state_exit (
              parser, state, (size_t)(p - data), consumed);
      }
    }

  parser->internal_state = state;
  *consumed = len;
  return HTTP1_INCOMPLETE;
}

SocketHTTP1_Result
SocketHTTP1_Parser_execute (SocketHTTP1_Parser_T parser,
                            const char *data,
                            size_t len,
                            size_t *consumed)
{
  const uint8_t (*state_table)[HTTP1_NUM_CLASSES];
  const uint8_t (*action_table)[HTTP1_NUM_CLASSES];

  assert (parser);
  assert (data || len == 0);
  assert (consumed);

  *consumed = 0;

  if (parser->state == HTTP1_STATE_ERROR)
    return parser->error;

  if (parser->state == HTTP1_STATE_COMPLETE)
    return HTTP1_OK;


  if (parser->mode == HTTP1_PARSE_REQUEST)
    {
      state_table = http1_req_state;
      action_table = http1_req_action;
    }
  else
    {
      state_table = http1_resp_state;
      action_table = http1_resp_action;
    }

  return parse_headers_loop (
      parser, data, len, consumed, state_table, action_table);
}


#undef RETURN_PARSE_ERROR

SocketHTTP1_State
SocketHTTP1_Parser_state (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->state;
}

const SocketHTTP_Request *
SocketHTTP1_Parser_get_request (SocketHTTP1_Parser_T parser)
{
  assert (parser);

  if (parser->mode != HTTP1_PARSE_REQUEST)
    return NULL;

  if (parser->state < HTTP1_STATE_BODY)
    return NULL;

  return &parser->message.request;
}

const SocketHTTP_Response *
SocketHTTP1_Parser_get_response (SocketHTTP1_Parser_T parser)
{
  assert (parser);

  if (parser->mode != HTTP1_PARSE_RESPONSE)
    return NULL;

  if (parser->state < HTTP1_STATE_BODY)
    return NULL;

  return &parser->message.response;
}

SocketHTTP1_BodyMode
SocketHTTP1_Parser_body_mode (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->body_mode;
}

int64_t
SocketHTTP1_Parser_content_length (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->content_length;
}

int64_t
SocketHTTP1_Parser_body_remaining (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->body_remaining;
}

int
SocketHTTP1_Parser_body_complete (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->body_complete;
}

SocketHTTP_Headers_T
SocketHTTP1_Parser_get_trailers (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->trailers;
}

int
SocketHTTP1_Parser_should_keepalive (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->keepalive;
}

int
SocketHTTP1_Parser_is_upgrade (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->is_upgrade;
}

const char *
SocketHTTP1_Parser_upgrade_protocol (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->upgrade_protocol;
}

int
SocketHTTP1_Parser_expects_continue (SocketHTTP1_Parser_T parser)
{
  assert (parser);
  return parser->expects_continue;
}
