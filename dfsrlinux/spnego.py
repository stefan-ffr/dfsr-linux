"""Acceptor side of SPNEGO (RFC 4178) around a Kerberos context.

MIT Kerberos ignores the mechListMIC that Windows sends with the last token of
a DCE-style exchange. The MIC uses up a sequence number, so the first message
after it would be refused as a gap. Here the MIC is verified instead.
"""

SPNEGO = bytes.fromhex("06062b0601050502")
KERBEROS = (bytes.fromhex("06092a864886f712010202"),   # RFC 4121
            bytes.fromhex("06092a864882f712010202"))   # Microsoft's typo
ACCEPT_COMPLETED, ACCEPT_INCOMPLETE = 0, 1


class SpnegoError(ValueError):
    pass


def _tlv(data, tag=None):
    """Split off the first element: (complete element, content, rest)."""
    if len(data) < 2 or (tag is not None and data[0] != tag):
        raise SpnegoError("unexpected SPNEGO element")
    size, start = data[1], 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 3 or len(data) < 2 + count:
            raise SpnegoError("invalid SPNEGO length")
        size, start = int.from_bytes(data[2:2 + count], "big"), 2 + count
    if len(data) < start + size:
        raise SpnegoError("SPNEGO token too short")
    end = start + size
    return data[:end], data[start:end], data[end:]


def _wrap(tag, content):
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def _fields(sequence):
    """{context tag number: content} of a SEQUENCE."""
    _, rest, trailing = _tlv(sequence, 0x30)
    if trailing:
        raise SpnegoError("data after the SPNEGO token")
    fields = {}
    while rest:
        element, content, rest = _tlv(rest)
        fields[element[0] - 0xA0] = content
    return fields


def parse_init(token):
    """Return (mechTypes as sent, its first entry, mechToken)."""
    _, content, rest = _tlv(token, 0x60)
    if rest or not content.startswith(SPNEGO):
        raise SpnegoError("not a SPNEGO token")
    fields = _fields(_tlv(content[len(SPNEGO):], 0xA0)[1])
    if 0 not in fields or 2 not in fields:
        raise SpnegoError("client did not send a mechanism token")
    mechanisms, content, _ = _tlv(fields[0], 0x30)
    return mechanisms, _tlv(content, 0x06)[0], _tlv(fields[2], 0x04)[1]


def parse_response(token):
    """Return (responseToken, mechListMIC), b'' if absent."""
    fields = _fields(_tlv(token, 0xA1)[1])
    return tuple(_tlv(fields[n], 0x04)[1] if n in fields else b""
                 for n in (2, 3))


def build_response(state, mechanism=b"", token=b"", mic=b""):
    body = _wrap(0xA0, _wrap(0x0A, bytes([state])))
    if mechanism:
        body += _wrap(0xA1, mechanism)
    if token:
        body += _wrap(0xA2, _wrap(0x04, token))
    if mic:
        body += _wrap(0xA3, _wrap(0x04, mic))
    return _wrap(0xA1, _wrap(0x30, body))


class Acceptor:
    """step() like a security context; the Kerberos context does the work."""

    def __init__(self, context):
        self._context = context
        self._mechanisms = None

    def step(self, token):
        if self._mechanisms is None:
            mechanisms, first, inner = parse_init(token)
            if first not in KERBEROS:
                raise SpnegoError("client does not prefer Kerberos")
            answer = self._context.step(inner) or b""
            self._mechanisms = mechanisms
            state = (ACCEPT_COMPLETED if self._context.complete
                     else ACCEPT_INCOMPLETE)
            return build_response(state, first, answer)
        inner, mic = parse_response(token)
        if self._context.complete == bool(inner):
            raise SpnegoError("unexpected SPNEGO token")
        answer = self._context.step(inner) or b"" if inner else b""
        own = b""
        if mic:
            self._context.verify_signature(self._mechanisms, mic)
            own = self._context.get_signature(self._mechanisms)
        return build_response(ACCEPT_COMPLETED, token=answer, mic=own)
