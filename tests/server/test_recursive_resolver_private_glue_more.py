"""Brief: Additional coverage pinning the documented recursive next-hop
destination policy (audit finding #75).

Inputs:
  - None (synthetic DNSRecord referrals; no sockets).

Outputs:
  - None (assertions on the documented split-horizon default, the disabled
    policy, and the config-model security guidance).
"""

from __future__ import annotations

import inspect

from dnslib import NS, QTYPE, RR, A, DNSHeader, DNSRecord

from foghorn.config.models.server import ServerResolverConfig
from foghorn.servers.recursive_resolver import RecursiveResolver


def _referral_with_private_and_public_glue() -> DNSRecord:
    """Brief: Build a synthetic NS referral carrying private and global glue.

    Inputs:
      - None.

    Outputs:
      - DNSRecord: referral for www.example.com with ns.example.com glue at
        10.1.2.3 (private) and 1.2.3.4 (global).
    """

    req = DNSRecord.question("www.example.com", "A")
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1, aa=0, ra=0), q=req.q)
    resp.add_auth(RR("example.com", QTYPE.NS, rdata=NS("ns.example.com."), ttl=60))
    resp.add_ar(RR("ns.example.com", QTYPE.A, rdata=A("10.1.2.3"), ttl=60))
    resp.add_ar(RR("ns.example.com", QTYPE.A, rdata=A("1.2.3.4"), ttl=60))
    return resp


def test_recursive_resolver_default_keeps_private_glue() -> None:
    """Brief: The documented default (True) preserves split-horizon glue.

    Inputs:
      - Synthetic referral with private and public glue.

    Outputs:
      - None; asserts private IPs are allowed destinations and both private
        and global glue survive extraction by default.
    """

    resolver = RecursiveResolver(cache=None, stats=None)

    assert resolver._destination_allowed("10.1.2.3") is True
    assert resolver._destination_allowed("192.168.4.1") is True
    assert resolver._destination_allowed("8.8.8.8") is True

    resolver._stage_qname_context = "www.example.com."
    resp = _referral_with_private_and_public_glue()
    hosts = {s.host for s in resolver._extract_next_servers(resp)}
    # Split-horizon default: private glue is followed (documented behaviour).
    assert hosts == {"10.1.2.3", "1.2.3.4"}


def test_recursive_resolver_default_parameter_is_true() -> None:
    """Brief: The constructor default for allow_private_destinations stays True.

    Inputs:
      - None.

    Outputs:
      - None; asserts the documented split-horizon default was not changed by
        the audit remediation (finding #75 is documentation-only).
    """

    param = inspect.signature(RecursiveResolver.__init__).parameters["allow_private_destinations"]
    assert param.default is True


def test_private_glue_policy_still_skips_when_disabled() -> None:
    """Brief: Setting False still skips non-global glue (the recommendation).

    Inputs:
      - Synthetic referral with private and public glue.

    Outputs:
      - None; asserts only the global glue survives when the policy is
        disabled, so public recursive deployments can opt in cleanly.
    """

    resolver = RecursiveResolver(cache=None, stats=None, allow_private_destinations=False)
    resolver._stage_qname_context = "www.example.com."
    resp = _referral_with_private_and_public_glue()
    hosts = {s.host for s in resolver._extract_next_servers(resp)}
    assert hosts == {"1.2.3.4"}


def test_resolver_config_documents_private_glue_risk() -> None:
    """Brief: The config model warns about private glue and recommends False.

    Inputs:
      - None.

    Outputs:
      - None; asserts the default stays True and the field descriptions carry
        the security warning plus the public-deployment recommendation.
    """

    model = ServerResolverConfig()
    assert model.allow_private_destinations is True

    field = ServerResolverConfig.model_fields["allow_private_destinations"]
    description = (field.description or "").lower()
    assert "false" in description
    assert "public" in description
    assert "split-horizon" in description

    allowlist_field = ServerResolverConfig.model_fields["destination_allowlist"]
    allowlist_desc = (allowlist_field.description or "").lower()
    assert "allow_private_destinations" in allowlist_desc
