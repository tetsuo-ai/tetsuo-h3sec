"""Configurable HTTP/3 server for h3sec scanner testing."""

import argparse
import asyncio
import logging
import os
from dataclasses import dataclass
from typing import Dict, Optional

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived, PushPromiseReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
    StreamDataReceived,
)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(name)s %(levelname)s: %(message)s",
)
logger = logging.getLogger("h3sec-target")

DEFAULT_BIND = "0.0.0.0"
DEFAULT_PORT = 4433
DEFAULT_MAX_DATAGRAM = 65536
DEFAULT_CERT_PATH = "server.crt"
DEFAULT_KEY_PATH = "server.key"
DEFAULT_ALPN = "h3"
DEFAULT_STATUS = 200
DEFAULT_RESPONSE_BODY = "OK"


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise SystemExit(f"Invalid integer for {name}: {raw}") from exc


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Minimal HTTP/3 target for h3sec")
    parser.add_argument("--bind", default=os.getenv("H3SEC_BIND", DEFAULT_BIND))
    parser.add_argument("--port", type=int, default=env_int("H3SEC_PORT", DEFAULT_PORT))
    parser.add_argument(
        "--max-datagram",
        type=int,
        default=env_int("H3SEC_MAX_DATAGRAM", DEFAULT_MAX_DATAGRAM),
    )
    parser.add_argument("--cert", default=os.getenv("H3SEC_CERT", DEFAULT_CERT_PATH))
    parser.add_argument("--key", default=os.getenv("H3SEC_KEY", DEFAULT_KEY_PATH))
    parser.add_argument("--alpn", default=os.getenv("H3SEC_ALPN", DEFAULT_ALPN))
    parser.add_argument("--status", type=int, default=env_int("H3SEC_STATUS", DEFAULT_STATUS))
    parser.add_argument(
        "--response-body",
        default=os.getenv("H3SEC_RESPONSE_BODY", DEFAULT_RESPONSE_BODY),
    )
    args = parser.parse_args()

    if args.port <= 0 or args.port > 65535:
        raise SystemExit("--port must be between 1 and 65535")
    if args.max_datagram <= 0:
        raise SystemExit("--max-datagram must be greater than 0")
    if args.status < 100 or args.status > 999:
        raise SystemExit("--status must be in range 100-999")
    if not args.alpn:
        raise SystemExit("--alpn must be non-empty")

    return args


@dataclass
class StreamState:
    responded: bool = False
    received_bytes: int = 0


class H3Handler:
    def __init__(self, connection: H3Connection, status: int, response_body: bytes):
        self._connection = connection
        self._status = status
        self._response_body = response_body
        self._streams: Dict[int, StreamState] = {}

    def _stream_state(self, stream_id: int) -> StreamState:
        state = self._streams.get(stream_id)
        if state is None:
            state = StreamState()
            self._streams[stream_id] = state
        return state

    def _send_response(self, stream_id: int) -> bool:
        state = self._stream_state(stream_id)
        if state.responded:
            return False

        self._connection.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", str(self._status).encode("ascii")),
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(self._response_body)).encode("ascii")),
            ],
        )
        self._connection.send_data(
            stream_id=stream_id,
            data=self._response_body,
            end_stream=True,
        )
        state.responded = True
        logger.info(
            "Responded on stream %d (status=%d, received_bytes=%d)",
            stream_id,
            self._status,
            state.received_bytes,
        )
        return True

    def handle_event(self, event: H3Event) -> bool:
        if isinstance(event, HeadersReceived):
            logger.info("Headers received on stream %d", event.stream_id)
            self._stream_state(event.stream_id)
            if event.stream_ended:
                return self._send_response(event.stream_id)
            return False

        if isinstance(event, DataReceived):
            logger.debug(
                "Data received on stream %d (%d bytes, ended=%s)",
                event.stream_id,
                len(event.data),
                event.stream_ended,
            )
            state = self._stream_state(event.stream_id)
            state.received_bytes += len(event.data)
            if event.stream_ended:
                return self._send_response(event.stream_id)
            return False

        if isinstance(event, PushPromiseReceived):
            logger.warning("Ignoring PUSH_PROMISE on stream %d", event.stream_id)
            return False

        return False

    def handle_quic_event(self, event: QuicEvent) -> bool:
        should_transmit = False
        for h3_event in self._connection.handle_event(event):
            if self.handle_event(h3_event):
                should_transmit = True
        return should_transmit


class H3ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, status: int, response_body: bytes, **kwargs):
        super().__init__(*args, **kwargs)
        self._handler: Optional[H3Handler] = None
        self._status = status
        self._response_body = response_body

    def _ensure_handler(self) -> H3Handler:
        if self._handler is None:
            self._handler = H3Handler(
                H3Connection(self._quic, enable_webtransport=False),
                self._status,
                self._response_body,
            )
        return self._handler

    def quic_event_received(self, event: QuicEvent) -> None:
        logger.debug("QUIC event: %s", type(event).__name__)
        if isinstance(event, HandshakeCompleted):
            logger.info("Handshake completed, ALPN: %s", event.alpn_protocol)
            return

        if isinstance(event, ConnectionTerminated):
            logger.info("Connection terminated, reason: %s", event.reason_phrase)
            return

        if isinstance(event, StreamDataReceived):
            handler = self._ensure_handler()
            if handler.handle_quic_event(event):
                self.transmit()


async def main() -> None:
    args = parse_args()
    response_body = args.response_body.encode("utf-8")

    configuration = QuicConfiguration(
        is_client=False,
        max_datagram_frame_size=args.max_datagram,
        alpn_protocols=[args.alpn],
    )

    try:
        configuration.load_cert_chain(args.cert, args.key)
    except OSError as exc:
        logger.error("Failed to load TLS cert/key (%s, %s): %s", args.cert, args.key, exc)
        raise SystemExit(1) from exc

    configuration.quic_logger = None

    logger.info(
        "Starting HTTP/3 server on %s:%d (alpn=%s, cert=%s, key=%s)",
        args.bind,
        args.port,
        args.alpn,
        args.cert,
        args.key,
    )

    try:
        await serve(
            args.bind,
            args.port,
            configuration=configuration,
            create_protocol=lambda *p_args, **p_kwargs: H3ServerProtocol(
                *p_args,
                status=args.status,
                response_body=response_body,
                **p_kwargs,
            ),
        )
    except OSError as exc:
        logger.error(
            "Failed to bind HTTP/3 server on %s:%d: %s",
            args.bind,
            args.port,
            exc,
        )
        raise SystemExit(1) from exc
    except RuntimeError as exc:
        logger.error("Failed to initialize QUIC server runtime: %s", exc)
        raise SystemExit(1) from exc

    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
