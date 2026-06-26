"""Adversarial tests for the streaming detokenizer.

These target the failure modes that make naive implementations wrong:
boundary splits, single-character chunking, adjacent placeholders, the
prefix-ambiguity case (HOST_1 vs HOST_12), and false-start prefixes that must
be flushed as literal text.
"""
import random

from privacy_proxy.detok import StreamingDetokenizer, detokenize_text


MAP = {
    "\u27e6HOST_1\u27e7": "dc01.corp.example",
    "\u27e6HOST_12\u27e7": "srv12.corp.example",
    "\u27e6USER_1\u27e7": "CORP\\jdoe",
    "\u27e6IP_1\u27e7": "10.20.30.40",
}


def stream(text, chunk_sizes):
    """Yield text in chunks of the given sizes (cycled)."""
    i = 0
    k = 0
    while i < len(text):
        size = chunk_sizes[k % len(chunk_sizes)]
        yield text[i:i + size]
        i += size
        k += 1


def run(text, chunk_sizes):
    d = StreamingDetokenizer(MAP)
    out = []
    for ch in stream(text, chunk_sizes):
        out.append(d.feed(ch))
    out.append(d.flush())
    return "".join(out)


def expected(text):
    # ground truth via longest-match non-streaming replace
    return detokenize_text(MAP, text)


def test_whole_string():
    t = "ping \u27e6HOST_1\u27e7 from \u27e6IP_1\u27e7 ok"
    assert detokenize_text(MAP, t) == "ping dc01.corp.example from 10.20.30.40 ok"


def test_single_char_chunks():
    t = "a \u27e6HOST_1\u27e7 b \u27e6USER_1\u27e7 c"
    assert run(t, [1]) == expected(t)
    assert run(t, [1]) == "a dc01.corp.example b CORP\\jdoe c"


def test_prefix_ambiguity_short():
    # HOST_1 must NOT be greedily emitted when the stream continues into HOST_12
    t = "x \u27e6HOST_12\u27e7 y"
    for sizes in ([1], [2], [3], [5], [7]):
        assert run(t, sizes) == "x srv12.corp.example y", sizes


def test_prefix_ambiguity_resolves_to_short():
    t = "x \u27e6HOST_1\u27e7 y"   # this is the short one, not HOST_12
    for sizes in ([1], [2], [4], [6]):
        assert run(t, sizes) == "x dc01.corp.example y", sizes


def test_adjacent_placeholders():
    t = "\u27e6HOST_1\u27e7\u27e6USER_1\u27e7\u27e6IP_1\u27e7"
    for sizes in ([1], [2], [3], [4]):
        assert run(t, sizes) == "dc01.corp.exampleCORP\\jdoe10.20.30.40", sizes


def test_false_start_prefix_is_literal():
    # text that looks like the start of a placeholder but never completes
    t = "value \u27e6HOST_ not a token"
    assert run(t, [1]) == t
    assert run(t, [3]) == t


def test_split_inside_bracket():
    t = "\u27e6HOST_1\u27e7"
    # force splits at every position
    for cut in range(1, len(t)):
        d = StreamingDetokenizer(MAP)
        got = d.feed(t[:cut]) + d.feed(t[cut:]) + d.flush()
        assert got == "dc01.corp.example", cut


def test_fuzz_random_chunking():
    base = ("log \u27e6HOST_1\u27e7 \u27e6HOST_12\u27e7 user \u27e6USER_1\u27e7 "
            "addr \u27e6IP_1\u27e7 tail \u27e6HOST_ partial end")
    exp = expected(base)
    rng = random.Random(1337)
    for _ in range(500):
        sizes = [rng.randint(1, 6) for _ in range(rng.randint(1, 8))]
        assert run(base, sizes) == exp


def test_holdback_is_bounded():
    d = StreamingDetokenizer(MAP)
    # feed a long run that ends in a placeholder prefix; buffer must stay small
    d.feed("z" * 10000 + "\u27e6HOST_")
    assert len(d._buf) <= d.max_len
