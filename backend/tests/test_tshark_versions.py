"""tshark 4.0/4.2 (Debian/Ubuntu packages, the Docker image) print some tables
and errors differently from recent releases; the agent tools must read both."""
from __future__ import annotations

import json

from app.agent.stats_parse import parse_dns_tree, parse_endpoints
from app.agent.tshark_run import _caret_target
from tests.test_agent_privacy import ctx, needs_tshark  # noqa: F401  (fixture)


def test_parse_endpoints_without_units():
    text = """================================================================================
IPv4 Endpoints
Filter:<No Filter>
                       |  Packets  | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |
10.0.0.1                      53         14636         37           13508          16            1128   
================================================================================
"""
    assert parse_endpoints(text) == [{
        "address": "10.0.0.1", "packets": 53, "bytes": 14636, "tx_packets": 37, "tx_bytes": 13508,
        "rx_packets": 16, "rx_bytes": 1128,
    }]


_DNS_42 = """=========================================================================
DNS:
Topic / Item                   Count         Average       Min Val       Max Val       Rate (ms)
-------------------------------------------------------------------------
Total Packets                  13                                                      0.0013
 rcode                         13                                                      0.0013
  No error                     9                                                       0.0009
  No such name                 3                                                       0.0003
 opcodes                       13                                                      0.0013
  Standard query               13                                                      0.0013
Payload size                   13            36.92         34            50            0.0013
"""

_DNS_NEW = """=========================================================================
DNS:
Topic / Item                   Count         Average       Min Val       Max Val       Rate (ms)
-------------------------------------------------------------------------
rcode                          13                                                      0.0013
 No error                      9                                                       0.0009
 No such name                  3                                                       0.0003
opcodes                        13                                                      0.0013
 Standard query                13                                                      0.0013
"""


def test_parse_dns_tree_nested_and_flat():
    for text in (_DNS_42, _DNS_NEW):
        tree = parse_dns_tree(text)
        assert tree["rcode"] == {"_total": 13, "No error": 9, "No such name": 3}
        assert tree["opcodes"]["Standard query"] == 13
    assert parse_dns_tree(_DNS_42)["Payload size"] == {"_total": 13}


def test_caret_target_names_the_bad_part():
    stderr = ["tshark: Constant expression is invalid.", "    foo.bar == 1", "    ^~~~~~~"]
    assert _caret_target(stderr) == "foo.bar"
    assert _caret_target(["tshark: some error"]) is None


@needs_tshark
def test_expert_statistics_hide_url_queries_without_the_switch(ctx):  # noqa: F811
    from app.agent.tools import statistics
    text = json.dumps(statistics(ctx, "expert").content)
    assert "tok-9f8e7d" not in text
    ctx.session.content_allowed = True
    allowed = statistics(ctx, "expert").content
    # tshark up to 4.4 flags the HTTP request line as an expert "chat" (with
    # the full URL); 4.6 no longer does, so there is nothing to show there.
    if any(row["protocol"] == "HTTP" for row in allowed["rows"]):
        assert "tok-9f8e7d" in json.dumps(allowed)
