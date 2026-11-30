"""Public contract tests for the Modbus/TCP guard."""

from __future__ import annotations

from modbusguard import (
    encode_response,
    format_decision,
    guard_frame,
    new_state,
    parse_frame,
    parse_policy,
    run_session,
)

POLICY = parse_policy(
    """
# plant guard policy
max_quantity 16
unit 0 write 0..9
unit 1 read 0..999
unit 1 write 400..499
unit 2 read 0..49
unit 3 read 100..109
"""
)


def mbap(transaction, unit, pdu, protocol=0):
    body = bytes([unit]) + pdu
    return (
        transaction.to_bytes(2, "big")
        + protocol.to_bytes(2, "big")
        + len(body).to_bytes(2, "big")
        + body
    )


def read_request(function, start, quantity):
    return bytes([function]) + start.to_bytes(2, "big") + quantity.to_bytes(2, "big")


def write_single(function, start, value):
    return bytes([function]) + start.to_bytes(2, "big") + value.to_bytes(2, "big")


def test_frame_header_and_request_are_decoded() -> None:
    frame = mbap(1, 1, read_request(0x03, 10, 4))
    parsed = parse_frame(frame)
    assert (parsed.mbap.transaction, parsed.mbap.unit, parsed.mbap.length) == (1, 1, 6)
    assert (parsed.request.function, parsed.request.start, parsed.request.quantity) == (3, 10, 4)
    assert run_session([frame], POLICY)[0].action == "forward"


def test_range_that_crosses_the_end_is_rejected() -> None:
    frame = mbap(2, 1, read_request(0x03, 990, 20))
    decision = run_session([frame], POLICY)[0]
    assert (decision.action, decision.exception) == ("reject", 0x02)


def test_units_without_rules_are_denied_by_default() -> None:
    frame = mbap(3, 7, read_request(0x03, 0, 1))
    decision = run_session([frame], POLICY)[0]
    assert (decision.action, decision.exception) == ("reject", 0x01)


def test_exception_response_carries_the_flagged_function_code() -> None:
    frame = mbap(4, 7, read_request(0x03, 0, 1))
    decision = run_session([frame], POLICY)[0]
    response = encode_response(decision)
    assert len(response) == 9
    assert response[4:6] == b"\x00\x03"
    assert response[7] == 0x83
    assert response[8] == 0x01
    assert format_decision([decision]).startswith("reject unit=7 tx=4 fn=0x03")


def test_invalid_coil_value_is_an_illegal_data_value() -> None:
    frame = mbap(5, 1, write_single(0x05, 400, 0x1234))
    decision = guard_frame(frame, POLICY, new_state())
    assert (decision.action, decision.exception) == ("reject", 0x03)