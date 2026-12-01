"""Modbus/TCP frame validation and guard policy for an ICS firewall.

The guard parses the MBAP header, decodes the PDU of the supported function
codes, keeps per-unit transaction state, evaluates the allow lists of the
policy and finally produces a decision: forward, reject with an exception
response, or drop without any reply.

Work order #4471 fixes the pipeline in a fixed order: parse the frame, then
record session state, then evaluate the policy, then emit the decision.
Frames dropped while parsing never consume a transaction identifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field

READS = (0x01, 0x02, 0x03, 0x04)
SINGLE_WRITES = (0x05, 0x06)
MULTI_WRITES = (0x0F, 0x10)
WRITES = SINGLE_WRITES + MULTI_WRITES
MAX_READ = 2000
MAX_WRITE_COILS = 1968
MAX_WRITE_REGISTERS = 123
MBAP_SIZE = 7
MODBUS_PROTOCOL = 0
BROADCAST_UNIT = 0


class FrameError(ValueError):
    """Raised for frames that cannot be validated."""


class MbapError(FrameError):
    """Raised when the MBAP header is unusable."""


class PduError(FrameError):
    """Raised when the PDU is malformed; carries a Modbus exception code."""

    def __init__(self, message, code=0x03):
        super().__init__(message)
        self.code = code


class PolicyError(ValueError):
    """Raised when a policy document is invalid."""


@dataclass(frozen=True)
class Mbap:
    transaction: int
    protocol: int
    length: int
    unit: int


@dataclass(frozen=True)
class Request:
    function: int
    start: int
    quantity: int
    values: tuple = ()


@dataclass(frozen=True)
class Frame:
    mbap: Mbap
    request: Request


@dataclass(frozen=True)
class Decision:
    action: str
    transaction: int
    unit: int
    function: int
    exception: int | None = None
    reply: bool = True
    reason: str = ""


@dataclass
class GuardState:
    seen: set = field(default_factory=set)
    forwarded: int = 0
    rejected: int = 0
    dropped: int = 0


@dataclass(frozen=True)
class Policy:
    rules: dict
    max_quantity: int | None = None


def _as_bytes(frame):
    if isinstance(frame, (bytes, bytearray)):
        return bytes(frame)
    raise MbapError("frame must be bytes")


def parse_mbap(frame):
    """Decode the seven byte MBAP header and enforce protocol and length.

    The length field counts everything after it: the unit identifier and the
    whole PDU, i.e. the total frame size minus six. A mismatch means the frame
    is dropped without a reply.
    """
    raw = _as_bytes(frame)
    if len(raw) < MBAP_SIZE + 1:
        raise MbapError("frame shorter than one PDU")
    transaction = int.from_bytes(raw[0:2], "big")
    protocol = int.from_bytes(raw[2:4], "big")
    length = int.from_bytes(raw[4:6], "big")
    unit = raw[6]
    if protocol != MODBUS_PROTOCOL:
        raise MbapError("protocol identifier must be zero")
    if length != len(raw) - 6:
        raise MbapError("length field does not match frame size")
    return Mbap(transaction=transaction, protocol=protocol, length=length, unit=unit)


def parse_pdu(pdu):
    """Decode the PDU of one supported function code.

    PDU size, quantity and byte count must be mutually consistent. Read
    quantities range from 1 to 2000, coil writes from 1 to 1968 and register
    writes from 1 to 123; a single coil write only carries 0x0000/0xFF00.
    """
    if not isinstance(pdu, (bytes, bytearray)):
        raise PduError("pdu must be bytes")
    raw = bytes(pdu)
    if not raw:
        raise PduError("empty pdu")
    function = raw[0]
    if function in READS:
        if len(raw) != 5:
            raise PduError("read pdu must be five bytes")
        start = int.from_bytes(raw[1:3], "big")
        quantity = int.from_bytes(raw[3:5], "big")
        if not 1 <= quantity <= MAX_READ:
            raise PduError("read quantity must be between 1 and 2000")
        return Request(function=function, start=start, quantity=quantity)
    if function in SINGLE_WRITES:
        if len(raw) != 5:
            raise PduError("single write pdu must be five bytes")
        start = int.from_bytes(raw[1:3], "big")
        value = int.from_bytes(raw[3:5], "big")
        if function == 0x05 and value not in (0x0000, 0xFF00):
            raise PduError("single coil value must be 0x0000 or 0xFF00")
        return Request(function=function, start=start, quantity=1, values=(value,))
    if function in MULTI_WRITES:
        if len(raw) < 6:
            raise PduError("multiple write pdu is too short")
        start = int.from_bytes(raw[1:3], "big")
        quantity = int.from_bytes(raw[3:5], "big")
        byte_count = raw[5]
        if quantity < 1:
            raise PduError("quantity must be positive")
        if function == 0x0F:
            if quantity > MAX_WRITE_COILS:
                raise PduError("quantity above the coil write limit")
            expected_bytes = (quantity + 7) // 8
        else:
            if quantity > MAX_WRITE_REGISTERS:
                raise PduError("quantity above the register write limit")
            expected_bytes = quantity * 2
        if byte_count != expected_bytes:
            raise PduError("byte count does not match quantity")
        if len(raw) != 6 + byte_count:
            raise PduError("pdu size does not match byte count")
        return Request(
            function=function, start=start, quantity=quantity, values=tuple(raw[6:])
        )
    raise PduError("unsupported function code", code=0x01)


def parse_frame(frame):
    """Decode a complete Modbus/TCP frame."""
    raw = _as_bytes(frame)
    mbap = parse_mbap(raw)
    request = parse_pdu(raw[7:])
    return Frame(mbap=mbap, request=request)


def parse_policy(text):
    """Parse a guard policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    rules = {}
    max_quantity = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] == "max_quantity":
            if len(parts) != 2:
                raise PolicyError("max_quantity takes one value")
            if max_quantity is not None:
                raise PolicyError("duplicate max_quantity")
            try:
                max_quantity = int(parts[1])
            except ValueError:
                raise PolicyError("max_quantity must be an integer")
            if max_quantity < 1:
                raise PolicyError("max_quantity must be positive")
            continue
        if parts[0] != "unit":
            raise PolicyError("unknown policy line: %s" % line)
        if len(parts) != 4:
            raise PolicyError("unit rule needs four words")
        try:
            unit = int(parts[1])
        except ValueError:
            raise PolicyError("unit id must be an integer")
        if not 0 <= unit <= 247:
            raise PolicyError("unit id out of range")
        kind = parts[2]
        if kind not in ("read", "write"):
            raise PolicyError("unit rule must be read or write")
        low, sep, high = parts[3].partition("..")
        if not sep:
            raise PolicyError("range must be low..high")
        try:
            low = int(low)
            high = int(high)
        except ValueError:
            raise PolicyError("range endpoints must be integers")
        if not 0 <= low <= high <= 0xFFFF:
            raise PolicyError("range out of bounds")
        spec = rules.setdefault(unit, {"read": [], "write": []})
        spec[kind].append((low, high))
    return Policy(
        rules={
            unit: {"read": tuple(spec["read"]), "write": tuple(spec["write"])}
            for unit, spec in rules.items()
        },
        max_quantity=max_quantity,
    )


def new_state():
    """Return a fresh guard state."""
    return GuardState()


def _covered(ranges, start, last):
    """True only when the whole closed span [start, last] sits in one range."""
    for low, high in ranges:
        if low <= start and last <= high:
            return True
    return False


def _reject(mbap, function, code, reason):
    return Decision(
        action="reject",
        transaction=mbap.transaction,
        unit=mbap.unit,
        function=function,
        exception=code,
        reply=mbap.unit != BROADCAST_UNIT,
        reason=reason,
    )


def guard_frame(frame, policy, state):
    """Run one frame through validation, session state and policy.

    The order is fixed: parse the frame, record session state, evaluate the
    policy, then produce the decision. Frames dropped during parsing never
    enter the session state and therefore never consume a transaction id.
    """
    if not isinstance(policy, Policy):
        raise PolicyError("guard_frame needs a policy")
    if not isinstance(state, GuardState):
        raise PolicyError("guard_frame needs a state")

    # Step 1: parse the frame.
    try:
        parsed = parse_frame(frame)
    except MbapError as error:
        state.dropped += 1
        return Decision(
            action="drop",
            transaction=0,
            unit=0,
            function=0,
            reply=False,
            reason=str(error),
        )
    except PduError as error:
        # The MBAP header is valid here, so it can be parsed again safely.
        mbap = parse_mbap(frame)
        raw = bytes(frame)
        function = raw[7] if len(raw) > 7 else 0
        state.rejected += 1
        return _reject(mbap, function, error.code, str(error))

    mbap = parsed.mbap
    request = parsed.request

    # Step 2: record session state, with transaction ids tracked per unit.
    key = (mbap.unit, mbap.transaction)
    if key in state.seen:
        state.dropped += 1
        return Decision(
            action="drop",
            transaction=mbap.transaction,
            unit=mbap.unit,
            function=request.function,
            reply=False,
            reason="duplicate transaction identifier",
        )
    state.seen.add(key)

    # Step 3: policy evaluation.
    spec = policy.rules.get(mbap.unit)
    if spec is None:
        state.rejected += 1
        return _reject(mbap, request.function, 0x01, "unit is not permitted")
    if mbap.unit == BROADCAST_UNIT and request.function not in WRITES:
        state.rejected += 1
        return _reject(
            mbap, request.function, 0x01, "broadcast only accepts write functions"
        )
    kind = "read" if request.function in READS else "write"
    ranges = spec[kind]
    if not ranges:
        state.rejected += 1
        return _reject(
            mbap, request.function, 0x01, "function class is not permitted"
        )
    last = request.start + request.quantity - 1
    if not _covered(ranges, request.start, last):
        state.rejected += 1
        return _reject(
            mbap, request.function, 0x02, "address outside the permitted range"
        )
    if policy.max_quantity is not None and request.quantity > policy.max_quantity:
        state.rejected += 1
        return _reject(
            mbap, request.function, 0x03, "quantity above the policy limit"
        )

    # Step 4: emit the decision. Broadcasts are forwarded but never answered.
    state.forwarded += 1
    return Decision(
        action="forward",
        transaction=mbap.transaction,
        unit=mbap.unit,
        function=request.function,
        reply=mbap.unit != BROADCAST_UNIT,
        reason="permitted",
    )


def run_session(frames, policy):
    """Guard a whole session of frames with a fresh state."""
    state = new_state()
    return [guard_frame(frame, policy, state) for frame in frames]


def encode_response(decision):
    """Encode the exception response of a rejected frame; empty otherwise.

    An exception response is the function code with its high bit set, followed
    by the exception code. Its MBAP length field is always three: one unit
    identifier byte plus the two byte exception PDU.
    """
    if not isinstance(decision, Decision):
        raise PolicyError("encode_response needs a decision")
    if decision.action != "reject":
        return b""
    code = 0 if decision.exception is None else decision.exception
    pdu = bytes([decision.function | 0x80, code & 0xFF])
    length = 1 + len(pdu)
    return (
        decision.transaction.to_bytes(2, "big")
        + b"\x00\x00"
        + length.to_bytes(2, "big")
        + bytes([decision.unit])
        + pdu
    )


def format_decision(decisions):
    """Render decisions as one stable line each."""
    lines = []
    for decision in decisions:
        tail = "" if decision.exception is None else " exception=0x%02x" % decision.exception
        lines.append(
            "%s unit=%d tx=%d fn=0x%02x reply=%s%s"
            % (
                decision.action,
                decision.unit,
                decision.transaction,
                decision.function,
                "yes" if decision.reply else "no",
                tail,
            )
        )
    return "\n".join(lines)
