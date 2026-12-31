"""Fields of the protocols in FIELD_BY_FIELD reach the AI one by one
(allowlist): anything of theirs that is not listed needs the "allow packet
content" switch."""
import shutil
import subprocess

import pytest

from app.agent.fields import FIELD_BY_FIELD, check_fields, check_filter

# Fields that used to pass through the broad prefixes and carry content:
# payloads, the sending process, secrets, user names and free text.
CONTENT = [
    "ip.reassembled.data", "ip.fragments", "ipv6.reassembled.data", "ipv6.opt.lio.line_id",
    "tcp.proc.srcuname", "tcp.proc.srccmd", "tcp.proc.dstcmd", "tcp.options", "tcp.options.tfo.cookie",
    "tcp.options.md5.digest", "tcp.options.ao.mac", "tcp.options.mptcp.sendkey", "tcp.options.mptcp.sendhmac",
    "tcp.options.unknown.payload", "tcp.options.experimental.data", "tcp.reset_cause",
    "udp.proc.srcuname", "udp.proc.dstcmd",
    "dns.txt", "dns.spf", "dns.hinfo.cpu", "dns.hinfo.os", "dns.caa.value", "dns.naptr.regex", "dns.rp.txt_rr",
    "dns.null", "dns.data", "dns.opt.data", "dns.opt.cookie.client", "dns.opt.client.addr",
    "dns.opt.ext_error.extra_text", "dns.tsig.mac", "dns.tkey.key_data", "dns.dnskey.public_key",
    "dns.loc.latitude", "dns.gpos.latitude", "dns.extraneous.data",
    "dhcp.server", "dhcp.file", "dhcp.vendor_specific_options", "dhcp.client_id",
    "dhcp.option.vendor.arubaiap.password", "dhcp.option.vendor.avaya.snmpstring",
    "dhcp.option.vendor.cisco.serialno", "dhcp.option.vendor_class_id", "dhcp.option.message",
    "dhcp.option.user_class.text", "dhcp.option.captive_portal", "dhcp.option.private_proxy_autodiscovery",
    "dhcp.option.agent_information_option.agent_circuit_id",
    "dhcp.option.agent_information_option.agent_remote_id",
    "dhcp.option.agent_information_option.subscriber_id", "dhcp.option.dhcp_authentication.hmac_md5_hash",
    "dhcp.option.bootfile_name", "dhcp.option.value",
    "tls.handshake.extensions_srp_username", "tls.handshake.extensions.psk.identity.identity",
    "tls.handshake.identity", "tls.handshake.random", "tls.handshake.session_id", "tls.handshake.session_ticket",
    "tls.handshake.extensions.session_ticket", "tls.handshake.extensions_key_share_key_exchange",
    "tls.handshake.extensions.cookie", "tls.handshake.cert_url.url", "tls.handshake.certificate",
    "tls.handshake.extension.data", "tls.handshake.dname",
    # Padding and trailers may hold leftover memory of the sending host.
    "eth.padding", "eth.trailer",
    # Bytes copied from the packet or free to use by any extension.
    "icmp.unused", "icmp.reserved", "icmp.ext", "icmp.ext.data", "icmp.mpls.data", "icmp.mip.content",
    "icmp.mip.challenge", "icmpv6.data", "icmpv6.unknown_data", "icmpv6.reserved", "icmpv6.nonce",
    "icmpv6.mldr.mar.auxiliary_data", "icmpv6.opt.nonce", "icmpv6.opt.cga", "icmpv6.opt.rsa.key_hash",
    "icmpv6.opt.name_x501", "icmpv6.opt.mn.value", "icmpv6.opt.hkr.encrypted_handover_key",
    "icmpv6.opt.redirected_packet", "icmpv6.rpl.secure.key.source",
    # A captive portal URL, as in DHCP, and node names asked for by RFC 4620.
    "icmpv6.opt.captive_portal", "icmpv6.ni.reply.node_name", "icmpv6.ni.query.subject_fqdn",
    "arp.src.hw", "arp.dst.proto", "arp.src.atm_num_e164", "arp.dst.atm_subaddr",
    "http.request.line", "http.response.line", "http.request.uri.query", "http.request.uri.query.parameter",
    # Keys and identities inside certificates: the Windows SID and URIs of a
    # client certificate name a user or a device.
    "x509af.Userid", "x509af.encrypted", "x509af.subjectPublicKey", "x509af.extnValue", "x509af.subject",
    "x509af.rdnSequence", "x509af.issuerUniqueIdentifier", "x509af.subjectUniqueIdentifier",
    "x509ce.sid", "x509ce.uniformResourceIdentifier", "x509ce.directoryName", "x509ce.rfc822Name",
    "x509ce.GeneralNames", "x509ce.registeredID", "x509ce.entrustVers",
]

# Header fields the agent, its reference notes and the prompts rely on.
HEADERS = [
    "ip.src", "ip.dst", "ip.addr", "ip.ttl", "ip.flags.df", "ip.flags.mf", "ip.frag_offset", "ip.id",
    "ip.dsfield.dscp", "ip.reassembled_in", "ipv6.src", "ipv6.dst", "ipv6.hlim", "ipv6.fraghdr.more",
    "tcp.stream", "tcp.port", "tcp.srcport", "tcp.dstport", "tcp.len", "tcp.seq", "tcp.ack",
    "tcp.flags.syn", "tcp.flags.reset", "tcp.flags.str", "tcp.window_size", "tcp.window_size_value",
    "tcp.analysis.retransmission", "tcp.analysis.ack_rtt", "tcp.analysis.zero_window",
    "tcp.analysis.bytes_in_flight", "tcp.options.mss_val", "tcp.options.wscale.shift",
    "tcp.options.sack_perm.present", "tcp.options.timestamp.tsval", "tcp.time_delta", "tcp.completeness",
    "udp.stream", "udp.port", "udp.length",
    "dns.id", "dns.flags.response", "dns.flags.rcode", "dns.flags.truncated", "dns.qry.name", "dns.qry.type",
    "dns.resp.name", "dns.resp.ttl", "dns.a", "dns.aaaa", "dns.cname", "dns.time", "dns.response_in",
    "dns.retransmit_request_in", "dns.count.answers", "dns.srv.target", "dns.soa.serial_number",
    "dns.opt.ext_error.info_code", "dns.rrsig.signature_expiration",
    "dhcp.id", "dhcp.hw.mac_addr", "dhcp.ip.your", "dhcp.ip.relay", "dhcp.option.dhcp", "dhcp.option.router",
    "dhcp.option.domain_name_server", "dhcp.option.hostname", "dhcp.option.dhcp_server_id",
    "dhcp.option.ip_address_lease_time", "dhcp.option.requested_ip_address",
    "dhcp.option.agent_information_option.suboption",
    "tls.handshake.type", "tls.handshake.version", "tls.handshake.ciphersuite",
    "tls.handshake.extensions_server_name", "tls.handshake.extensions_alpn_str",
    "tls.handshake.extensions.supported_version", "tls.handshake.extension.type", "tls.handshake.ja4",
    "tls.handshake.certificate_length",
    "eth.src", "eth.dst", "eth.addr", "eth.src_resolved", "eth.src.oui_resolved", "eth.type", "eth.len",
    "eth.dst.ig", "eth.fcs.status",
    "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.hw_mac", "arp.dst.proto_ipv4",
    "arp.isgratuitous", "arp.isprobe", "arp.duplicate-address-detected", "arp.duplicate-address-frame",
    "arp.packet-storm-detected",
    "icmp.type", "icmp.code", "icmp.mtu", "icmp.redir_gw", "icmp.ident", "icmp.seq", "icmp.resp_in",
    "icmp.resptime", "icmp.no_resp", "icmp.mpls.label", "icmp.ext.length", "icmp.int_info.name",
    "icmpv6.type", "icmpv6.code", "icmpv6.mtu", "icmpv6.echo.identifier", "icmpv6.echo.sequence_number",
    "icmpv6.nd.ns.target_address", "icmpv6.nd.na.flag.s", "icmpv6.nd.ra.flag.m", "icmpv6.nd.ra.router_lifetime",
    "icmpv6.opt.type", "icmpv6.opt.mtu", "icmpv6.opt.prefix", "icmpv6.opt.prefix.length",
    "icmpv6.opt.prefix.flag.a", "icmpv6.opt.src_linkaddr", "icmpv6.opt.target_linkaddr", "icmpv6.opt.rdnss",
    "icmpv6.opt.dnssl", "icmpv6.mld.multicast_address", "icmpv6.mldr.mar.multicast_address",
    "icmpv6.resptime", "icmpv6.rpl.dio.rank",
    "http.request.method", "http.request.uri", "http.request.uri.path", "http.request.full_uri",
    "http.request.version", "http.response.code", "http.response.code.desc", "http.response.phrase",
    "tls.record.content_type", "tls.record.version", "tls.record.length", "tls.alert_message.desc",
    "wlan.fc.type_subtype", "wlan.fc.retry", "wlan.fc.protected", "wlan.fc.ds", "wlan.qbss.cu",
    "wlan.qbss.scount", "wlan_radio.signal_dbm", "wlan_radio.data_rate", "wlan_radio.channel",
    "wlan_radio.11n.mcs_index", "wlan_radio.11ac.nss", "wlan_radio.duration",
    "x509af.notBefore", "x509af.notAfter", "x509af.utcTime", "x509af.generalizedTime", "x509af.serialNumber",
    "x509af.algorithm.id", "x509af.version", "x509ce.dNSName", "x509ce.iPAddress", "x509ce.cA",
    "x509ce.KeyUsage.keyCertSign", "x509ce.KeyPurposeId", "x509ce.keyIdentifier",
    # How a SQL Server login was attempted, without who attempted it.
    "tds.type", "tds.error.number", "tds.7login.option_flags2", "tds.prelogin.option.encryption",
]

# Wi-Fi key material the agent may never read, not even with the switch: the
# 4-way handshake secrets allow an offline attack on the passphrase, and
# tshark prints the keys themselves when it could derive them.
NEVER = ["wlan_rsna_eapol.keydes.nonce", "wlan_rsna_eapol.keydes.mic", "wlan_rsna_eapol.keydes.data",
         "wlan.rsn.ie.pmkid", "wlan.analysis.pmk", "wlan.analysis.tk", "wlan.analysis.gtk"]


def test_content_fields_need_the_switch():
    assert check_fields(CONTENT, False) == CONTENT
    assert check_fields(CONTENT, True) == []


def test_header_fields_stay_readable():
    assert check_fields(HEADERS, False) == []


def test_wifi_key_material_is_refused_even_with_the_switch():
    assert check_fields(NEVER, False) == NEVER
    assert check_fields(NEVER, True) == NEVER


def test_a_field_nobody_listed_is_content():
    # What a future Wireshark adds under these protocols waits for a decision.
    new = ["dns.svcb.svcparam.ech", "tcp.proc.srcpath", "dhcp.option.new_vendor_text", "ip.opt.new_label",
           "tls.handshake.extensions_new_identity", "udp.proc.srcuname", "eth.new_text", "arp.new_text",
           "icmp.new_text", "icmpv6.opt.new_text", "http.request.new_text", "http.response.new_text",
           "tls.record.new_text", "wlan.fc.new_text", "wlan.qbss.new_text", "wlan_radio.new_text",
           "x509af.new_text", "x509ce.new_text"]
    assert check_fields(new, False) == new
    assert check_fields(new, True) == []


def test_names_that_merely_share_a_prefix_are_not_listed():
    # "dns.a" covers dns.a.ch.domain, not a field that only starts with "dns.a".
    assert check_fields(["dns.aaaa_new", "tcp.segment_data", "tcp.reassembled.data"], False) == [
        "dns.aaaa_new", "tcp.segment_data", "tcp.reassembled.data"]


def test_filters_follow_the_allowlist():
    for flt in ('dns.txt == "v=spf1"', "ip.reassembled.data", "tcp.proc.srcuname",
                "dhcp.option.vendor_class_id", "tls.handshake.extensions_srp_username",
                "eth.padding == 00:01", "icmp.ext.data", 'x509ce.sid == "S-1-5-21"',
                'x509ce.uniformResourceIdentifier == "urn:x"'):
        assert check_filter(flt, False), flt
        assert check_filter(flt, True) is None
    for flt in ("dns.flags.rcode != 0 && dns.qry.type == 1", "tcp.analysis.retransmission",
                "dhcp.option.dhcp == 6", "tls.handshake.type == 1 && ip.ttl < 5", "ipv6.fraghdr.more == 1",
                "eth.addr == 02:00:00:00:00:01 && arp.opcode == 2", "icmp.type == 3 && icmp.code == 4",
                "icmpv6.type == 134", 'http.request.method == "GET"', "http.response.code >= 500",
                "wlan.fc.retry == 1 && wlan_radio.signal_dbm < -70", "tls.record.version == 0x0301"):
        assert check_filter(flt, False) is None, flt


def test_protocols_are_listed_with_a_trailing_dot():
    assert all(p.endswith(".") for p in FIELD_BY_FIELD)


# Text and byte fields of these protocols that the allowlist lets through, as
# tshark names them. A new tshark that adds one under a listed subtree fails
# here, so somebody decides whether it is a header or content.
REVIEWED_TEXT_FIELDS = {
    # Names and addresses (the summary already gives the AI query names,
    # SNI, DHCP host names and resolved names). dns.soa.rname.name is
    # tshark 4.6's copy of the zone admin mailbox.
    "dhcp.fqdn.name", "dhcp.client_id.iaid", "dhcp.option.hostname", "dhcp.option.domain_name",
    "dhcp.option.tftp_server_name", "dhcp.option.dhcp_dns_domain_search_list_fqdn", "dhcp.option.sip_server.name",
    "dns.qry.name", "dns.srv.instance", "dns.srv.service", "dns.srv.proto", "dns.srv.name", "dns.srv.target",
    "dns.resp.name", "dns.a.ch.domain", "dns.cname", "dns.soa.mname", "dns.soa.rname", "dns.soa.rname.name",
    "dns.ptr.domain_name",
    "dns.mx.mail_exchange", "dns.svcb.targetname", "dns.svcb.svcparam.alpn", "dns.rrsig.signers_name",
    "dns.dname", "dns.nsec.next_domain_name", "dns.ns",
    "ip.dst_host", "ip.src_host", "ip.host", "ipv6.src_host", "ipv6.dst_host", "ipv6.host",
    # Address classification and GeoIP lookups (computed locally from the address).
    "ipv6.src_addr_space", "ipv6.src_special_purpose", "ipv6.dst_addr_space", "ipv6.dst_special_purpose",
    "ipv6.addr_space", "ipv6.addr_special_purpose",
    # MAC addresses with the vendor or local name Wireshark resolves for them.
    "eth.addr_resolved", "eth.addr.oui_resolved", "eth.src_resolved", "eth.src.oui_resolved",
    "eth.dst_resolved", "eth.dst.oui_resolved",
    "icmpv6.opt.linkaddr", "icmpv6.opt.src_linkaddr", "icmpv6.opt.target_linkaddr",
    # DNS search list of a router advertisement (as in DHCP) and router
    # interface names in traceroute replies.
    "icmpv6.opt.dnssl", "icmp.int_info.name", "icmp.int_ident.name",
    # HTTP request and status line (the query is hidden, see URL_FIELDS).
    "http.request.method", "http.request.uri", "http.request.uri.path", "http.request.uri.path.segment",
    "http.request.full_uri", "http.request.version", "http.response.version", "http.response.code.desc",
    "http.response.phrase",
    # Certificate dates, serials, key usage bits, key hashes, DNS names and IPs.
    "x509af.serialNumber", "x509af.utcTime", "x509ce.KeyUsage", "x509ce.SubjectKeyIdentifier",
    "x509ce.keyIdentifier", "x509ce.authorityCertSerialNumber", "x509ce.dNSName", "x509ce.iPAddress",
    # Flag summaries and handshake fingerprints.
    "tcp.completeness.str", "tcp.flags.str", "tls.handshake.extensions_alpn_str",
    "tls.handshake.extensions_server_name", "tls.handshake.ja3_full", "tls.handshake.ja3",
    "tls.handshake.ja3s_full", "tls.handshake.ja3s", "tls.handshake.ja4", "tls.handshake.ja4_r",
}
_TEXT_TYPES = {"FT_BYTES", "FT_UINT_BYTES", "FT_STRING", "FT_STRINGZ", "FT_UINT_STRING", "FT_STRINGZPAD",
               "FT_STRINGZTRUNC"}


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_every_text_field_let_through_was_reviewed():
    out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True, check=True).stdout
    passing = set()
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) < 4 or cols[0] != "F" or cols[3] not in _TEXT_TYPES:
            continue
        name = cols[2]
        if name.startswith(FIELD_BY_FIELD) and not check_fields([name], False):
            passing.add(name)
    unreviewed = {n for n in passing if n not in REVIEWED_TEXT_FIELDS and ".geoip." not in n}
    assert not unreviewed, "decide whether these are headers or content: %s" % sorted(unreviewed)


def test_sql_server_login_shows_how_but_never_who():
    """The account, the client, the database and the error text stay out, with the switch on too."""
    names = ["tds.7login.username", "tds.7login.password", "tds.7login.clientname", "tds.7login.appname",
             "tds.7login.databasename", "tds.7login.servername", "tds.7login.option_flags1",
             "tds.sspi.buffer", "tds.error.msgtext", "tds.query", "tds.7login", "tds.typeinfo"]
    assert check_fields(names, False) == names
    assert check_fields(names, True) == names
    assert check_filter("tds.7login.option_flags2 & 0x80", False) is None
    assert check_filter('tds.7login.username == "sa"', False) is not None
