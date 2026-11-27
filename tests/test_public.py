"""Public tests for the forwarded-chain helpers."""

from __future__ import annotations

from xffchain import (
    check_address,
    check_length,
    parse_chain,
    resolve_client,
    xff_batch,
)

POLICY = {"max_hops": 8}


def test_public_parse_chain_normalizes_addresses():
    assert parse_chain("198.51.100.7:443, 203.0.113.9") == [
        "198.51.100.7",
        "203.0.113.9",
    ]


def test_public_check_address_rejects_out_of_range_octet():
    assert check_address("203.0.113.9") is True
    assert check_address("256.0.0.1") is False


def test_public_check_length_rejects_chain_over_policy():
    chain = ["198.51.100.%d" % index for index in range(1, 7)]
    assert check_length(chain, {"max_hops": 3}) is False


def test_public_resolve_client_uses_rightmost_untrusted_address():
    assert (
        resolve_client(
            ["198.51.100.7", "203.0.113.9"],
            "172.16.0.9",
            {"172.16.0.9"},
            POLICY,
        )
        == "203.0.113.9"
    )


def test_public_xff_batch_keeps_requests_independent():
    requests = [
        {"id": "first", "chain": ["203.0.113.9"], "peer": "172.16.0.9"},
        {"id": "second", "chain": ["198.51.100.7"], "peer": "172.16.0.9"},
    ]
    results = xff_batch(requests, {"172.16.0.9"})
    assert results == {
        "first": "203.0.113.9",
        "second": "198.51.100.7",
    }