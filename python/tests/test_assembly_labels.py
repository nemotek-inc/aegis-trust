"""Assembly labels on the flat wire: ``fragment_tags`` / ``compartment`` /
``session_id`` on ``check_boundary`` / ``acheck_boundary`` / ``check_access`` /
``acheck_access``.

What is pinned here:

- The three names are EXPLICIT keyword-only parameters (no ``**kwargs``):
  integrators decide whether a client can carry the labels by reading
  ``inspect.signature(client.check_boundary).parameters``.
- Unset (or explicit ``None``) leaves the request bytes identical to an SDK
  without the fields.
- Set values go out verbatim as top-level fields.
- Shapes the server refuses are refused locally, before the wire, with a coded
  ``AegisValidationError`` (a ``ValueError``) that does not echo the value.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from typing import Any

import httpx
import pytest

from aegis_trust.client import FRAGMENT_TAGS_MAX, AegisClient
from aegis_trust.errors import AegisValidationError

BASE = "https://localhost:8443/api/v1"
NAMES = ("fragment_tags", "compartment", "session_id")
CODE = "aegis.boundary.assemblyFieldInvalid"

_VIEW_BODY = {
    "source": "CORE",
    "outcome": "PROTECTED",
    "purpose_label": "p",
    "allowed_fields": ["name"],
    "withheld_fields": [],
    "reason_code": "minimum_disclosure",
    "reason_label": "Minimum disclosure",
    "evidence_available": True,
    "evidence": None,
}


class _Recorder:
    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body
        self.contents: list[bytes] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.contents.append(request.content)
        return httpx.Response(200, json=self.body)

    @property
    def last(self) -> dict[str, Any]:
        return json.loads(self.contents[-1])


def _sync_client(rec: _Recorder) -> AegisClient:
    c = AegisClient(base_url=BASE, verify_ssl=False)
    c._httpx = httpx.Client(
        base_url=c._base_url,
        transport=httpx.MockTransport(rec),
        headers={},
        timeout=httpx.Timeout(10.0),
    )
    return c


def _async_client(rec: _Recorder) -> AegisClient:
    c = AegisClient(base_url=BASE, verify_ssl=False)
    c._async_httpx = httpx.AsyncClient(
        base_url=c._base_url,
        transport=httpx.MockTransport(rec),
        headers={},
        timeout=httpx.Timeout(10.0),
    )
    return c


# ── the signature integrators read ──────────────────────────────────────────


@pytest.mark.parametrize(
    "method", ["check_boundary", "acheck_boundary", "check_access", "acheck_access"]
)
def test_labels_are_explicit_keyword_only_parameters(method):
    bound = getattr(AegisClient(base_url=BASE), method)
    params = inspect.signature(bound).parameters
    for name in NAMES:
        assert name in params, f"{method} lacks an explicit {name!r} parameter"
        assert params[name].kind is inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None
    # A **kwargs catch-all would make an integrator's signature check pass for
    # any name; the parameters must be declared, not absorbed.
    assert not any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


# ── unset = byte-identical ──────────────────────────────────────────────────


def test_check_boundary_without_labels_sends_the_previous_bytes():
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    c.check_boundary("p", ["name"], destination="https://x.example/a", action="read")
    c.check_boundary(
        "p",
        ["name"],
        destination="https://x.example/a",
        action="read",
        fragment_tags=None,
        compartment=None,
        session_id=None,
    )
    golden = (
        b'{"purpose":"p","scope":["name"],'
        b'"destination":"https://x.example/a","action":"read"}'
    )
    assert rec.contents == [golden, golden]


def test_check_access_without_labels_sends_the_previous_bytes():
    rec = _Recorder({"allowed": True})
    c = _sync_client(rec)
    c.check_access("p", ["name"])
    c.check_access("p", ["name"], fragment_tags=None, compartment=None, session_id=None)
    golden = b'{"purpose":"p","tool_name":"shielded_call","scope":"name"}'
    assert rec.contents == [golden, golden]


def test_body_builders_without_labels_have_no_label_keys():
    b = AegisClient._check_boundary_body("p", ["name"], origin=BASE)
    a = AegisClient._check_access_body("p", ["name"])
    for name in NAMES:
        assert name not in b
        assert name not in a


# ── set = verbatim, top-level ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "labels",
    [
        # the four request shapes of the server-side acceptance cases
        {
            "fragment_tags": ["comp:acc_A", "tier:T2"],
            "compartment": "acc_A",
            "session_id": "S1",
        },
        {"fragment_tags": ["tier:T0"], "compartment": "public", "session_id": "S2"},
        {"compartment": "acc_B", "session_id": "S1"},
        {"fragment_tags": ["tier:T2"], "session_id": "S3"},
        # the rest of the vocabulary and the edges of the shapes
        {"fragment_tags": ["sensitive:pii", "brain:local_model", "x_y:A.b-9_"]},
        {"fragment_tags": []},
        {"session_id": "job:2026-11-29.acc_7f3a-01"},
        {"fragment_tags": ["comp:" + "a" * 64], "session_id": "s" * 128},
    ],
)
def test_check_boundary_sends_labels_verbatim(labels):
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    c.check_boundary("p", ["name"], **labels)
    sent = rec.last
    for name in NAMES:
        if name in labels:
            assert sent[name] == labels[name]
        else:
            assert name not in sent
    assert sent["purpose"] == "p"
    assert sent["scope"] == ["name"]


def test_check_access_sends_labels_verbatim():
    rec = _Recorder({"allowed": True})
    c = _sync_client(rec)
    c.check_access(
        "p",
        ["name"],
        fragment_tags=["comp:acc_A", "tier:T2"],
        compartment="acc_A",
        session_id="S1",
    )
    assert rec.last == {
        "purpose": "p",
        "tool_name": "shielded_call",
        "scope": "name",
        "fragment_tags": ["comp:acc_A", "tier:T2"],
        "compartment": "acc_A",
        "session_id": "S1",
    }


def test_tuple_tags_go_out_as_a_list_in_order():
    body = AegisClient._check_boundary_body(
        "p", [], origin=BASE, fragment_tags=("tier:T1", "comp:acc_A", "tier:T1")
    )
    # Order and duplicates are the caller's; the server takes the union.
    assert body["fragment_tags"] == ["tier:T1", "comp:acc_A", "tier:T1"]


def test_exactly_the_maximum_number_of_tags_is_accepted():
    tags = [f"comp:acc_{i}" for i in range(FRAGMENT_TAGS_MAX)]
    body = AegisClient._check_boundary_body("p", [], origin=BASE, fragment_tags=tags)
    assert body["fragment_tags"] == tags


def test_acheck_boundary_sends_labels():
    rec = _Recorder(_VIEW_BODY)
    c = _async_client(rec)
    view = asyncio.run(
        c.acheck_boundary(
            "p",
            ["name"],
            fragment_tags=["tier:T0"],
            compartment="public",
            session_id="S2",
        )
    )
    assert view.outcome == "PROTECTED"
    assert rec.last["fragment_tags"] == ["tier:T0"]
    assert rec.last["compartment"] == "public"
    assert rec.last["session_id"] == "S2"


def test_acheck_access_sends_labels():
    rec = _Recorder({"allowed": True})
    c = _async_client(rec)
    asyncio.run(c.acheck_access("p", [], fragment_tags=["tier:T3"], session_id="S9"))
    assert rec.last == {
        "purpose": "p",
        "tool_name": "shielded_call",
        "fragment_tags": ["tier:T3"],
        "session_id": "S9",
    }


# ── refused locally, nothing sent ───────────────────────────────────────────

_BAD_TAGS = [
    "comp",  # no colon
    ":acc_A",  # empty prefix
    "comp:",  # empty value
    "Comp:acc_A",  # upper-case prefix
    "tier-x:T2",  # '-' not allowed in the prefix
    "comp:acc A",  # space in the value
    "comp:acc:A",  # second colon in the value
    "comp:acc/A",
    "comp:" + "a" * 65,  # value longer than 64
    "comp:acc_A\n",  # trailing newline must not slip past an anchored match
    "comp:\u00e4cc",  # non-ASCII value
    "held:anything",  # reserved prefix
    "advisory:anything",  # reserved prefix
    "",
    1,
    None,
    b"comp:acc_A",
]


@pytest.mark.parametrize("bad", _BAD_TAGS, ids=repr)
def test_malformed_tag_is_refused_before_the_wire(bad):
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    with pytest.raises(ValueError) as ei:
        c.check_boundary("p", ["name"], fragment_tags=["tier:T1", bad])
    assert isinstance(ei.value, AegisValidationError)
    assert ei.value.code == CODE
    assert "fragment_tags[1]" in str(ei.value)
    assert rec.contents == []


@pytest.mark.parametrize(
    "bad",
    ["comp:acc_A", {"comp:acc_A"}, {"comp": "acc_A"}, iter(["comp:acc_A"])],
    ids=["str", "set", "dict", "iterator"],
)
def test_tags_must_be_a_list_or_tuple(bad):
    # A bare string would otherwise be iterated character by character.
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], fragment_tags=bad)
    assert ei.value.code == CODE
    assert rec.contents == []


def test_more_than_the_maximum_number_of_tags_is_refused():
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    tags = [f"comp:acc_{i}" for i in range(FRAGMENT_TAGS_MAX + 1)]
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], fragment_tags=tags)
    assert ei.value.code == CODE
    assert str(FRAGMENT_TAGS_MAX + 1) in str(ei.value)
    assert rec.contents == []


def test_compartment_without_session_id_is_refused():
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], fragment_tags=["comp:acc_A"], compartment="acc_A")
    assert ei.value.code == CODE
    assert "session_id" in str(ei.value)
    assert rec.contents == []


@pytest.mark.parametrize(
    "bad",
    ["", "acc A", "comp:acc_A", "acc/A", "a" * 65, "acc_A\n", "\u00e4cc", 7],
    ids=repr,
)
def test_malformed_compartment_is_refused(bad):
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], compartment=bad, session_id="S1")
    assert ei.value.code == CODE
    assert rec.contents == []


@pytest.mark.parametrize(
    "bad", ["", "s" * 129, "s/1", "s 1", "s1\n", "s\u00e41", 1], ids=repr
)
def test_malformed_session_id_is_refused(bad):
    rec = _Recorder(_VIEW_BODY)
    c = _sync_client(rec)
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], session_id=bad)
    assert ei.value.code == CODE
    assert rec.contents == []


def test_the_refusal_does_not_echo_the_value():
    # Tags are value-free labels; a malformed one may be exactly the value
    # that should not reach a log.
    c = _sync_client(_Recorder(_VIEW_BODY))
    secret = "comp:Some Customer Name"
    with pytest.raises(AegisValidationError) as ei:
        c.check_boundary("p", [], fragment_tags=[secret])
    rendered = " ".join([str(ei.value), ei.value.remediation, repr(ei.value)])
    assert "Some Customer Name" not in rendered


def test_check_access_refuses_like_check_boundary():
    rec = _Recorder({"allowed": True})
    c = _sync_client(rec)
    with pytest.raises(AegisValidationError) as ei:
        c.check_access("p", [], fragment_tags=["held:x"])
    assert ei.value.code == CODE
    assert str(ei.value).startswith("check-access:")
    with pytest.raises(AegisValidationError):
        c.check_access("p", [], compartment="public")
    assert rec.contents == []


def test_acheck_boundary_refuses_at_call_time():
    # Raised when called, before a coroutine exists (the same call-time
    # contract as the delegation checks), so nothing is ever awaited or sent.
    rec = _Recorder(_VIEW_BODY)
    c = _async_client(rec)
    with pytest.raises(AegisValidationError):
        c.acheck_boundary("p", [], compartment="acc_A")
    assert rec.contents == []


def test_acheck_access_refuses_before_the_wire():
    rec = _Recorder({"allowed": True})
    c = _async_client(rec)
    with pytest.raises(AegisValidationError):
        asyncio.run(c.acheck_access("p", [], fragment_tags=["advisory:x"]))
    assert rec.contents == []
