"""The core's own exception types."""

from __future__ import annotations

import pytest

from rpc_opnum_range_gap.core.errors import ParseError, RpcOpnumError


def test_parse_error_is_an_rpc_error_and_a_value_error():
    assert issubclass(ParseError, RpcOpnumError)
    assert issubclass(ParseError, ValueError)


def test_parse_error_without_a_field():
    exc = ParseError("bad input")
    assert str(exc) == "bad input" and exc.reason == "bad input" and exc.field is None


def test_parse_error_with_a_field():
    exc = ParseError("must be an integer", field="opnum_count")
    assert str(exc) == "opnum_count: must be an integer"
    assert exc.reason == "must be an integer" and exc.field == "opnum_count"


def test_parse_error_can_be_raised_and_caught_as_value_error():
    with pytest.raises(ValueError):
        raise ParseError("x")
