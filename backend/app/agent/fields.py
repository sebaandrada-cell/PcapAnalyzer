"""Which tshark fields the agent may request.

Headers and metadata are always allowed. Fields that carry application
payload are only allowed once the user switched on "allow content" for the
session, because that data (and anything that looks like it) leaves the
machine towards the model API.
"""
from __future__ import annotations

import re
from typing import List, Tuple

from .filter_syntax import FilterRefused, read_filter

ALLOWED_PREFIXES: Tuple[str, ...] = (
    # Frame metadata, field by field: "frame." as a whole would also admit
    # every field a new Wireshark adds there (5.0 added the sending process),
    # custom block copies (frame.cb_copy) and interface descriptions.
    "frame.number", "frame.time", "frame.time_utc", "frame.time_epoch", "frame.time_delta",
    "frame.time_delta_displayed", "frame.time_relative", "frame.time_relative_capture_start",
    "frame.time_invalid", "frame.ref_time", "frame.offset_shift", "frame.len", "frame.cap_len",
    "frame.len_lt_caplen", "frame.incomplete", "frame.protocols", "frame.encap_type",
    "frame.interface_id", "frame.interface_name", "frame.interface_queue", "frame.p2p_dir",
    "frame.marked", "frame.ignored", "frame.drop_count", "frame.packet_flags",
    "frame.packet_flags_direction", "frame.packet_flags_reception_type",
    "frame.packet_flags_fcs_length", "frame.packet_flags_crc_error",
    "http.host", "http.user_agent", "http.content_type", "http.content_length",
    "tls.alert_message", "_ws.col.", "_ws.expert",
    # The protocols in FIELD_BY_FIELD, one field (or one small subtree) at a
    # time. Any other field of theirs counts as content: reassembled payloads
    # (ip.reassembled.data), the sending process (tcp.proc.*), keys, cookies,
    # PSK identities, free-text records and vendor options a new Wireshark
    # adds stay out until someone lists them here.
    # Ethernet: addresses, vendor names, type, length and checksum. Not the
    # padding or trailer: a faulty driver fills them with leftover memory.
    "eth.dst", "eth.dst_resolved", "eth.src", "eth.src_resolved", "eth.addr", "eth.addr_resolved",
    "eth.lg", "eth.ig", "eth.src_not_group", "eth.type", "eth.len", "eth.invalid_lentype", "eth.fcs",
    "eth.fcs_bad", "eth.padding_bad", "eth.stream",
    # ARP over Ethernet/IPv4 and its analysis. Not the raw or ATM addresses.
    "arp.hw.type", "arp.hw.size", "arp.proto.type", "arp.proto.size", "arp.opcode",
    "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.hw_mac", "arp.dst.proto_ipv4",
    "arp.isgratuitous", "arp.isprobe", "arp.isannouncement", "arp.duplicate-address-detected",
    "arp.duplicate-address-frame", "arp.seconds-since-duplicate-address-frame",
    "arp.packet-storm-detected",
    # ICMP: header, echo matching, MTU, redirects, router advertisements and
    # the MPLS and interface details traceroute shows. Never echo data,
    # reserved bytes, unknown extension data or Mobile IP challenges.
    "icmp.type", "icmp.code", "icmp.checksum", "icmp.checksum_bad", "icmp.ident", "icmp.ident_le",
    "icmp.seq", "icmp.seq_le", "icmp.mtu", "icmp.pointer", "icmp.redir_gw", "icmp.length",
    "icmp.num_addrs", "icmp.addr_entry_size", "icmp.lifetime", "icmp.router_address",
    "icmp.pref_level", "icmp.address_mask", "icmp.originate_timestamp", "icmp.receive_timestamp",
    "icmp.transmit_timestamp", "icmp.data_time", "icmp.data_time_relative", "icmp.resp_in",
    "icmp.resp_to", "icmp.resptime", "icmp.no_resp", "icmp.resp_not_found",
    "icmp.ext.version", "icmp.ext.length", "icmp.ext.class", "icmp.ext.ctype", "icmp.ext.checksum",
    "icmp.ext.checksum_bad", "icmp.ext.echo", "icmp.mpls.label", "icmp.mpls.exp", "icmp.mpls.s",
    "icmp.mpls.ttl", "icmp.int_info.role", "icmp.int_info.index", "icmp.int_info.afi",
    "icmp.int_info.ipv4", "icmp.int_info.ipv6", "icmp.int_info.name", "icmp.int_info.mtu",
    "icmp.int_ident.name", "icmp.int_ident.index", "icmp.int_ident.ipv4", "icmp.int_ident.ipv6",
    # ICMPv6: header, echo matching, neighbour discovery with the options a
    # router or host announces (link-layer address, prefix, MTU, DNS), MLD and
    # RPL routing. Not echo data, SEND keys and signatures, mobility options,
    # node information names, the captive portal URL or the redirected packet.
    "icmpv6.type", "icmpv6.code", "icmpv6.checksum", "icmpv6.checksum_bad", "icmpv6.length",
    "icmpv6.mtu", "icmpv6.pointer", "icmpv6.echo.identifier", "icmpv6.echo.sequence_number",
    "icmpv6.data_time", "icmpv6.data_time_relative", "icmpv6.resp_in", "icmpv6.resp_to",
    "icmpv6.resptime", "icmpv6.no_resp", "icmpv6.resp_not_found", "icmpv6.ext.echo",
    "icmpv6.nd.ra.cur_hop_limit", "icmpv6.nd.ra.flag", "icmpv6.nd.ra.router_lifetime",
    "icmpv6.nd.ra.reachable_time", "icmpv6.nd.ra.retrans_timer", "icmpv6.nd.ns.target_address",
    "icmpv6.nd.na.flag", "icmpv6.nd.na.target_address", "icmpv6.nd.rd.target_address",
    "icmpv6.rd.na.destination_address", "icmpv6.opt.type", "icmpv6.opt.length",
    "icmpv6.opt.linkaddr", "icmpv6.opt.src_linkaddr", "icmpv6.opt.target_linkaddr",
    "icmpv6.opt.linkaddr_eui64", "icmpv6.opt.src_linkaddr_eui64", "icmpv6.opt.target_linkaddr_eui64",
    "icmpv6.opt.prefix", "icmpv6.opt.mtu", "icmpv6.opt.rdnss", "icmpv6.opt.dnssl",
    "icmpv6.opt.route_info.flag", "icmpv6.opt.route_lifetime", "icmpv6.opt.efo",
    "icmpv6.opt.pref64.scaled_lifetime", "icmpv6.opt.pref64.plc", "icmpv6.opt.pref64.prefix",
    "icmpv6.opt.advertisement_interval", "icmpv6.invalid_option_length",
    "icmpv6.mld.maximum_response_delay", "icmpv6.mld.maximum_response_code",
    "icmpv6.mld.multicast_address", "icmpv6.mld.flag", "icmpv6.mld.qqi", "icmpv6.mld.nb_sources",
    "icmpv6.mld.source_address", "icmpv6.mldr.nb_mcast_records", "icmpv6.mldr.mar.record_type",
    "icmpv6.mldr.mar.aux_data_len", "icmpv6.mldr.mar.nb_sources",
    "icmpv6.mldr.mar.multicast_address", "icmpv6.mldr.mar.source_address",
    "icmpv6.rpl.dis", "icmpv6.rpl.dio", "icmpv6.rpl.dao", "icmpv6.rpl.daoack",
    # HTTP request and status line; the URL query is hidden (URL_FIELDS).
    "http.request.method", "http.request.uri", "http.request.full_uri", "http.request.version",
    "http.response.version", "http.response.code", "http.response.phrase",
    # TLS record header.
    "tls.record.content_type", "tls.record.opaque_type", "tls.record.version", "tls.record.length",
    "tls.record.is_escape", "tls.record.padding_length",
    # IPv4: header, fragments and resolved names (the AI already gets names).
    "ip.version", "ip.hdr_len", "ip.dsfield", "ip.tos", "ip.len", "ip.id", "ip.src", "ip.dst",
    "ip.addr", "ip.src_host", "ip.dst_host", "ip.host", "ip.flags", "ip.frag_offset", "ip.ttl",
    "ip.proto", "ip.checksum", "ip.checksum_calculated", "ip.opt.type", "ip.opt.len", "ip.opt.mtu",
    "ip.opt.ra", "ip.fragment", "ip.reassembled_in", "ip.reassembled.length", "ip.geoip",
    # IPv6: header, address classification, extension header lengths, fragments.
    "ipv6.version", "ipv6.tclass", "ipv6.flow", "ipv6.plen", "ipv6.nxt", "ipv6.hlim",
    "ipv6.src", "ipv6.dst", "ipv6.addr", "ipv6.src_host", "ipv6.dst_host", "ipv6.host",
    "ipv6.src_addr_space", "ipv6.dst_addr_space", "ipv6.addr_space",
    "ipv6.src_special_purpose", "ipv6.dst_special_purpose", "ipv6.addr_special_purpose",
    "ipv6.src_multicast_scope", "ipv6.dst_multicast_scope", "ipv6.multicast_scope",
    "ipv6.src_slaac_mac", "ipv6.dst_slaac_mac", "ipv6.slaac_mac",
    "ipv6.src_embed_ipv4", "ipv6.dst_embed_ipv4", "ipv6.embed_ipv4",
    "ipv6.src_6to4_gw_ipv4", "ipv6.dst_6to4_gw_ipv4", "ipv6.6to4_gw_ipv4", "ipv6.geoip",
    "ipv6.opt.type", "ipv6.opt.length", "ipv6.opt.router_alert", "ipv6.opt.jumbo", "ipv6.opt.pmtu",
    "ipv6.hopopts", "ipv6.dstopts", "ipv6.fraghdr", "ipv6.routing.nxt", "ipv6.routing.len",
    "ipv6.routing.type", "ipv6.routing.segleft",
    "ipv6.fragment", "ipv6.reassembled.in", "ipv6.reassembled.length",
    # TCP: header, analysis, reassembly bookkeeping and the options that
    # carry no secrets (never MD5/AO MACs, MPTCP keys, Fast Open cookies).
    "tcp.srcport", "tcp.dstport", "tcp.port", "tcp.stream", "tcp.completeness", "tcp.seq",
    "tcp.seq_raw", "tcp.nxtseq", "tcp.ack", "tcp.ack_raw", "tcp.hdr_len", "tcp.flags",
    "tcp.window_size_value", "tcp.window_size", "tcp.window_size_scalefactor", "tcp.checksum",
    "tcp.checksum_calculated", "tcp.checksum_bad", "tcp.analysis", "tcp.continuation_to", "tcp.len",
    "tcp.urgent_pointer", "tcp.segment", "tcp.segments", "tcp.reassembled_in",
    "tcp.reassembled.length", "tcp.pdu", "tcp.time_relative", "tcp.time_delta",
    "tcp.fin_retransmission", "tcp.connection", "tcp.short_segment", "tcp.bogus_header_length",
    "tcp.option_kind", "tcp.option_len", "tcp.option.len", "tcp.options.mss", "tcp.options.mss_val",
    "tcp.options.wscale", "tcp.options.sack", "tcp.options.sack_le", "tcp.options.sack_re",
    "tcp.options.sack_perm", "tcp.options.timestamp", "tcp.options.tfo.request",
    "tcp.options.mptcp.subtype", "tcp.options.mptcp.version", "tcp.options.mptcp.flags",
    "tcp.options.mptcp.rst_reason", "tcp.options.user_to_granularity", "tcp.options.user_to_val",
    "tcp.options.acc_ecn", "tcp.options.ao.keyid", "tcp.options.ao.rnextkeyid",
    "tcp.suboption_malformed", "tcp.nop", "tcp.non_zero_bytes_after_eol",
    # UDP: header and stream bookkeeping (never the payload or process).
    "udp.srcport", "udp.dstport", "udp.port", "udp.stream", "udp.length", "udp.checksum",
    "udp.checksum_calculated", "udp.checksum_coverage", "udp.pdu", "udp.time_relative",
    "udp.time_delta", "udp.possible_traceroute",
    # DNS: header, names and addresses (the AI already gets query names in the
    # summary), timers, DNSSEC metadata and EDNS codes. Not TXT/SPF/HINFO/CAA/
    # NAPTR/RP and other free-text records, EDNS cookies, client subnet or
    # extended-error text, keys, signatures or raw record data.
    "dns.length", "dns.flags", "dns.id", "dns.count", "dns.qry.type", "dns.qry.class",
    "dns.qry.qu", "dns.qry.name", "dns.resp.type", "dns.resp.class", "dns.resp.cache_flush",
    "dns.resp.ext_rcode", "dns.resp.edns0_version", "dns.resp.z", "dns.resp.name", "dns.resp.ttl",
    "dns.resp.len", "dns.rr.udp_payload_size", "dns.a", "dns.aaaa", "dns.cname", "dns.ns",
    "dns.ptr.domain_name", "dns.dname", "dns.soa", "dns.mx", "dns.srv",
    "dns.svcb.svcpriority", "dns.svcb.targetname", "dns.svcb.svcparam.key",
    "dns.svcb.svcparam.mandatory", "dns.svcb.svcparam.alpn", "dns.svcb.svcparam.port",
    "dns.svcb.svcparam.ipv4hint", "dns.svcb.svcparam.ipv6hint",
    "dns.rrsig.type_covered", "dns.rrsig.algorithm", "dns.rrsig.labels", "dns.rrsig.original_ttl",
    "dns.rrsig.signature_expiration", "dns.rrsig.signature_inception", "dns.rrsig.key_tag",
    "dns.rrsig.signers_name", "dns.dnskey.flags", "dns.dnskey.protocol", "dns.dnskey.algorithm",
    "dns.dnskey.key_id", "dns.ds.key_id", "dns.ds.algorithm", "dns.ds.digest_type",
    "dns.nsec.next_domain_name", "dns.nsec3.algo", "dns.nsec3.flags", "dns.nsec3.iterations",
    "dns.opt.code", "dns.opt.len", "dns.opt.ext_error.info_code", "dns.opt.edns_tcp_keepalive",
    "dns.response_in", "dns.response_to", "dns.time", "dns.retransmission", "dns.unsolicited",
    "dns.retransmit_request", "dns.retransmit_request_in", "dns.retransmit_response",
    "dns.retransmit_response_in",
    # DHCP: header, client identity (MAC, host name and FQDN, which the AI
    # already gets in the lease table) and the network options a lease hands
    # out. Not vendor options (43, 60, 125: serials, passwords, SNMP
    # communities), relay circuit/remote/subscriber ids, the server name and
    # boot file, user classes, captive portal and WPAD URLs or option 56 text.
    "dhcp.type", "dhcp.hw.type", "dhcp.hw.len", "dhcp.hops", "dhcp.id", "dhcp.secs", "dhcp.flags",
    "dhcp.ip.client", "dhcp.ip.your", "dhcp.ip.server", "dhcp.ip.relay", "dhcp.hw.mac_addr",
    "dhcp.cookie", "dhcp.fqdn", "dhcp.client_id.type", "dhcp.client_id.duid_type",
    "dhcp.client_id.duid_ll_hw_type", "dhcp.client_id.duid_llt_hw_type",
    "dhcp.client_id.link_layer_address_ether", "dhcp.client_id.time", "dhcp.client_id.enterprise_num",
    "dhcp.client_id.iaid", "dhcp.option.type", "dhcp.option.length", "dhcp.option.dhcp",
    "dhcp.option.subnet_mask", "dhcp.option.router", "dhcp.option.domain_name_server",
    "dhcp.option.domain_name", "dhcp.option.hostname", "dhcp.option.requested_ip_address",
    "dhcp.option.ip_address_lease_time", "dhcp.option.renewal_time_value",
    "dhcp.option.rebinding_time_value", "dhcp.option.dhcp_server_id", "dhcp.option.request_list_item",
    "dhcp.option.broadcast_address", "dhcp.option.ntp_server", "dhcp.option.time_server",
    "dhcp.option.time_offset", "dhcp.option.interface_mtu", "dhcp.option.dhcp_max_message_size",
    "dhcp.option.static_route", "dhcp.option.classless_static.route",
    "dhcp.option.dhcp_dns_domain_search_list_fqdn", "dhcp.option.netbios_over_tcpip_name_server",
    "dhcp.option.netbios_over_tcpip_node_type", "dhcp.option.tftp_server_name",
    "dhcp.option.tftp_server_address", "dhcp.option.capwap_access_controller",
    "dhcp.option.sip_server.name", "dhcp.option.sip_server_address", "dhcp.option.client_architecture",
    "dhcp.option.client_system_architecture", "dhcp.option.dhcp_auto_configuration",
    "dhcp.option.option_overload", "dhcp.option.subnet_selection_option", "dhcp.option.end",
    "dhcp.option.agent_information_option.suboption",
    "dhcp.option.agent_information_option.link_selection",
    "dhcp.option.agent_information_option.server_id_override",
    "dhcp.option.agent_information_option.flags",
    # TLS handshake: message types, versions, cipher suites, extensions by
    # type, SNI and ALPN (the AI already gets SNI in the TLS table), groups,
    # signature algorithms, lengths and JA3/JA4 fingerprints. Never random
    # values, session ids and tickets, key shares, PSK or SRP identities
    # (user names), certificate URLs or the certificates themselves.
    "tls.handshake.type", "tls.handshake.length", "tls.handshake.version",
    "tls.handshake.session_id_length", "tls.handshake.session_id_hit",
    "tls.handshake.cipher_suites_length", "tls.handshake.ciphersuites", "tls.handshake.ciphersuite",
    "tls.handshake.comp_methods_length", "tls.handshake.comp_methods", "tls.handshake.comp_method",
    "tls.handshake.extensions_length", "tls.handshake.extension.type", "tls.handshake.extension.len",
    "tls.handshake.extension.heartbeat.mode", "tls.handshake.extensions_server_name_list_len",
    "tls.handshake.extensions_server_name_len", "tls.handshake.extensions_server_name_type",
    "tls.handshake.extensions_server_name", "tls.handshake.extensions_alpn_len",
    "tls.handshake.extensions_alpn_list", "tls.handshake.extensions_alpn_str_len",
    "tls.handshake.extensions_alpn_str", "tls.handshake.extensions_supported_groups_length",
    "tls.handshake.extensions_supported_groups", "tls.handshake.extensions_supported_group",
    "tls.handshake.extensions_ec_point_formats_length", "tls.handshake.extensions_ec_point_formats",
    "tls.handshake.extensions_ec_point_format", "tls.handshake.extensions_key_share_client_length",
    "tls.handshake.extensions_key_share_group", "tls.handshake.extensions_key_share_selected_group",
    "tls.handshake.extensions.supported_versions_len", "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions.psk.identity.selected", "tls.handshake.extensions_reneg_info_len",
    "tls.handshake.extensions_status_request_type", "tls.handshake.max_fragment_length",
    "tls.handshake.sig_hash_alg_len", "tls.handshake.sig_hash_algs", "tls.handshake.sig_hash_alg",
    "tls.handshake.sig_hash_hash", "tls.handshake.sig_hash_sig", "tls.handshake.server_curve_type",
    "tls.handshake.server_named_curve", "tls.handshake.certificates_length",
    "tls.handshake.certificate_length", "tls.handshake.cert_types_count", "tls.handshake.cert_types",
    "tls.handshake.cert_type", "tls.handshake.session_ticket_lifetime_hint",
    "tls.handshake.session_ticket_length", "tls.handshake.key_update.request_update",
    "tls.handshake.ja3", "tls.handshake.ja3_full", "tls.handshake.ja3s", "tls.handshake.ja3s_full",
    "tls.handshake.ja4", "tls.handshake.ja4_r", "tls.handshake.fragment",
    "tls.handshake.reassembled_in", "tls.handshake.client_version_error",
    # RADIUS / 802.1X headers only: never radius.User_Name, eap.identity or the
    # other attributes, which name users and devices.
    "radius.code", "radius.id", "radius.time", "radius.reqframe", "radius.rspframe",
    "radius.Error_Cause", "eap.code", "eap.type", "eap.desired_type", "eapol.type",
    # Message types and reason codes of protocols that explain a refusal. Not
    # the SMTP reply text, the SQL error text or any other field of theirs.
    "dhcpv6.msgtype", "dhcpv6.xid", "bgp.type", "bgp.notify.major_error",
    "bgp.notify.minor_error_open", "bgp.notify.minor_error_cease",
    "smtp.response.code", "tds.error.number", "mysql.error_code", "pgsql.code",
    # How a SQL Server login was attempted: packet type, the flag byte whose
    # bit 0x80 asks for Windows authentication, and whether the server offers
    # encryption. Never the account, the client, the database or the SSPI blob.
    "tds.type", "tds.7login.option_flags2", "tds.prelogin.option.encryption",
    # SIP and RTP headers only: method, status, CSeq and the RTP stream
    # counters. Never From/To/Contact/Call-ID, which carry numbers and users.
    "sip.Method", "sip.Status-Code", "sip.Status-Line", "sip.CSeq.method", "sip.resend",
    "rtp.ssrc", "rtp.seq", "rtp.timestamp", "rtp.p_type", "rtp.marker", "rtcp.pt",
    # 802.11 headers and radio data (monitor-mode captures); not the SSID,
    # which the Info column also repeats (see hide_wlan_names). Every other
    # wlan.* field is refused with the switch on too: some hold the Wi-Fi keys
    # (wlan.analysis.*) or allow an offline attack on them (PMKID).
    "wlan.ta", "wlan.ra", "wlan.sa", "wlan.da", "wlan.bssid",
    "wlan.fixed.reason_code", "wlan.fixed.status_code", "wlan.fixed.auth.alg",
    "wlan.fc.version", "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.type_subtype", "wlan.fc.extension",
    "wlan.fc.ds", "wlan.fc.tods", "wlan.fc.fromds", "wlan.fc.frag", "wlan.fc.retry",
    "wlan.fc.pwrmgt", "wlan.fc.moredata", "wlan.fc.protected", "wlan.fc.order",
    "wlan.qbss.version", "wlan.qbss.scount", "wlan.qbss.cu", "wlan.qbss.adc",
    "wlan_radio.phy", "wlan_radio.11a", "wlan_radio.11g", "wlan_radio.11n", "wlan_radio.11ac",
    "wlan_radio.11ax", "wlan_radio.11be", "wlan_radio.data_rate", "wlan_radio.channel",
    "wlan_radio.frequency", "wlan_radio.short_preamble", "wlan_radio.signal_percentage",
    "wlan_radio.signal_db", "wlan_radio.signal_dbm", "wlan_radio.noise_percentage",
    "wlan_radio.noise_db", "wlan_radio.noise_dbm", "wlan_radio.snr", "wlan_radio.timestamp",
    "wlan_radio.last_part_of_an_ampdu", "wlan_radio.a_mpdu_delim_crc_error",
    "wlan_radio.a_mpdu_aggregate_id", "wlan_radio.duration", "wlan_radio.preamble",
    "wlan_radio.aggregate", "wlan_radio.ifs", "wlan_radio.start_tsf", "wlan_radio.end_tsf",
    "wlan_radio.zero_len_psdu.type",
    # 4-way handshake message number and flags only: never the nonces, MIC or
    # key data, which allow an offline attack on the WPA passphrase.
    "wlan_rsna_eapol.keydes.msgnr", "wlan_rsna_eapol.keydes.key_info",
    # Certificate headers (validity, serial, algorithms, extensions, DNS names).
    # The names in the subject and issuer (x509sat) count as content: in a
    # client certificate they name a person or a device. So do the Windows SID,
    # URIs and other alternative names, and the certificate's keys stay out.
    "x509af.version", "x509af.serialNumber", "x509af.algorithm.id", "x509af.algorithmId",
    "x509af.extension.id", "x509af.extnId", "x509af.critical", "x509af.notBefore", "x509af.notAfter",
    "x509af.utcTime", "x509af.generalizedTime", "x509af.thisUpdate", "x509af.nextUpdate",
    "x509af.revocationDate",
    "x509ce.id", "x509ce.dNSName", "x509ce.iPAddress", "x509ce.IPAddress.ipv4", "x509ce.IPAddress.ipv6",
    "x509ce.cA", "x509ce.pathLenConstraint", "x509ce.KeyUsage", "x509ce.KeyPurposeIDs",
    "x509ce.KeyPurposeId", "x509ce.SubjectKeyIdentifier", "x509ce.keyIdentifier",
    "x509ce.authorityCertSerialNumber", "x509ce.policyIdentifier", "x509ce.CRLNumber", "x509ce.CRLReason",
    "x509ce.templateID", "x509ce.templateMajorVersion", "x509ce.templateMinorVersion",
)

# Protocols (or subtrees) whose fields are allowlisted one by one in
# ALLOWED_PREFIXES. A field under one of them that is not listed there counts
# as content: it needs the switch, as a returned value and in a filter.
FIELD_BY_FIELD: Tuple[str, ...] = (
    "eth.", "arp.", "ip.", "ipv6.", "icmp.", "icmpv6.", "tcp.", "udp.", "dns.", "dhcp.",
    "http.request.", "http.response.", "tls.record.", "tls.handshake.",
    "wlan.fc.", "wlan.qbss.", "wlan_radio.", "x509af.", "x509ce.",
)

# Prefix match: "data" also covers "data.data", "imf." covers every imf field.
CONTENT_FIELDS: Tuple[str, ...] = (
    "data", "tcp.payload", "tcp.segment_data", "tcp.reassembled.data", "tls.segment", "udp.payload", "http.file_data", "http.request.line",
    "http.response.line", "http.cookie", "http.authorization", "dns.txt", "smb",
    "smb2", "sip.msg_body", "ftp.request.arg", "imf.", "mime_multipart.",
    # URL query strings often carry tokens or session ids.
    "http.request.uri.query",
    # Free text people type into a capture (packet comments) and, from
    # Wireshark 5.0, the process that sent each packet: user name, executable
    # path and command line, which can carry passwords or tokens.
    "frame.comment", "frame.process", "frame.pcaplog.data",
    # Whole certificates and the names inside them (see ALLOWED_PREFIXES).
    "tls.handshake.certificate", "x509sat.", "x509ce.rfc822Name",
)

# Packet list columns that only repeat header data. Any other ``_ws.col.*``
# (e.g. the "User name" column Wireshark 5.0 fills from process information)
# counts as content.
HEADER_COLUMNS: Tuple[str, ...] = (
    "_ws.col.number", "_ws.col.cls_time", "_ws.col.def_src", "_ws.col.def_dst",
    "_ws.col.protocol", "_ws.col.packet_length", "_ws.col.info",
)
# Expert-info group under which Wireshark repeats packet comments verbatim.
COMMENT_EXPERT_GROUP = "Comment"
HIDDEN_COMMENT = "[hidden: packet comment; enable packet content to see it]"

# Protocols whose Info column shows login commands and their arguments
# (FTP "PASS x", IMAP "LOGIN user pass", SMTP "AUTH PLAIN ...") or, for SIP,
# the phone numbers and user names in the request URI.
SENSITIVE_INFO_PROTOCOLS: Tuple[str, ...] = ("ftp", "pop", "imap", "smtp", "telnet", "sip")
# Without the content switch the Info column is only shown for packets whose
# Info comes from one of these protocols (allowlist): link, network and
# transport layers, name resolution, TLS/QUIC handshakes, routing and
# redundancy, tunnels, RADIUS/EAP codes and RTP. Their Info line carries
# flags, codes, message types and names the AI can already read as fields.
# Any other protocol (SMB, LDAP, SNMP, syslog, databases, a new dissector)
# gets a placeholder: its Info line may quote file names, distinguished names,
# queries or log text. HTTP keeps its line with the URL query hidden, Wi-Fi
# with the network name hidden.
INFO_PROTOCOLS: Tuple[str, ...] = (
    "eth", "ethertype", "vlan", "llc", "sll", "null", "loop", "mpls", "ppp", "pppoed", "pppoes",
    "radiotap", "wlan_radio", "wlan", "wlan.mgt",
    "arp", "ip", "ipv6", "icmp", "icmpv6", "igmp", "tcp", "udp", "sctp",
    "dns", "mdns", "llmnr", "nbns", "dhcp", "dhcpv6", "ntp", "ssdp",
    "tls", "ssl", "dtls", "quic", "gquic", "ssh", "http", "http2", "ocsp",
    "stp", "lldp", "cdp", "lacp", "vrrp", "hsrp", "ospf", "bgp", "pim", "rip", "eigrp",
    "esp", "isakmp", "ike", "udpencap", "gre", "l2tp", "wg", "openvpn", "vxlan", "teredo",
    "radius", "eap", "eapol", "kerberos", "rtp", "rtcp", "stun", "classicstun",
)
# Layers that only hold a payload: the Info line comes from the protocol
# under them (TCP for "tcp:data", HTTP for "http:json"). Wireshark's own
# pseudo-layers (_ws.malformed, _ws.short...) are skipped too.
INFO_PAYLOAD_LAYERS: Tuple[str, ...] = (
    "data", "data-text-lines", "media", "json", "xml", "urlencoded-form", "mime_multipart",
    "png", "image-gif", "image-jfif",
)


def info_protocol(protocols: List[str]) -> str:
    """The protocol that wrote a packet's Info column, from its frame.protocols chain."""
    for name in reversed(protocols):
        if name and name not in INFO_PAYLOAD_LAYERS and not name.startswith("_ws."):
            return name
    return ""


# Fields whose value is a URL: the path is kept, the query is hidden.
URL_FIELDS: Tuple[str, ...] = ("http.request.uri", "http.request.full_uri")
_QUERY = re.compile(r"\?[^\s]*")


def strip_query(text: str) -> str:
    """Hide every URL query string in ``text``, keeping the path."""
    return _QUERY.sub("?[query hidden]", text)


# Wi-Fi network names in the Info column of beacons, probes and
# (re)association requests: ", SSID=..." and, for mesh networks, ", MESHID=...".
# The SSID element itself (wlan.ssid) is content; its Info copy must be too.
# Wireshark appends them last and an SSID may hold commas, quotes or "|", so
# everything from the first name to the end of the line is hidden.
WLAN_NAME_KEYS: Tuple[str, ...] = ("SSID", "MESHID")
_WLAN_NAME = re.compile(r"\b(%s)=" % "|".join(WLAN_NAME_KEYS))
# What Wireshark prints for a probe that asks for any network: no name in it.
_WILDCARD_SSID = "Wildcard (Broadcast)"
HIDDEN_WLAN_NAME = "[hidden: Wi-Fi network name; enable packet content to see it]"


def hide_wlan_names(text: str) -> str:
    """Hide the Wi-Fi network names (SSID, mesh ID) in an Info column value."""
    match = _WLAN_NAME.search(text)
    if not match:
        return text
    head, rest = text[:match.end()], text[match.end():]
    if match.group(1) == "SSID" and rest.startswith(_WILDCARD_SSID):
        tail = rest[len(_WILDCARD_SSID):]
        if not tail:
            return text
        if tail.startswith(", MESHID="):
            return head + _WILDCARD_SSID + ", MESHID=" + HIDDEN_WLAN_NAME
    return head + HIDDEN_WLAN_NAME


# Wireshark field names may contain hyphens (sip.Status-Code).
_FIELD_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")


def _matches(name: str, entries: Tuple[str, ...]) -> bool:
    """Whether ``name`` is one of ``entries`` or a field under one of them.

    An entry ending in "." covers its whole protocol or subtree. Any other is
    a field name, matched whole or with its subfields: "wlan.ta" covers
    "wlan.ta" but not "wlan.tag.data" (raw information elements), "data"
    covers "data.data" but not "dataxyz".
    """
    return any(name.startswith(e) if e.endswith(".") else (name == e or name.startswith(e + "."))
               for e in entries)


def _is_content(name: str) -> bool:
    if (name == "_ws.col" or name.startswith("_ws.col.")) and name not in HEADER_COLUMNS:
        return True
    if _matches(name, CONTENT_FIELDS):
        return True
    return name.startswith(FIELD_BY_FIELD) and not _matches(name, ALLOWED_PREFIXES)


def check_fields(fields: List[str], content_allowed: bool) -> List[str]:
    """Return the field names that must be rejected."""
    rejected = []
    for name in fields:
        if not _FIELD_NAME.match(name):
            rejected.append(name)
        elif _is_content(name):
            if not content_allowed:
                rejected.append(name)
        elif not _matches(name, ALLOWED_PREFIXES):
            rejected.append(name)
    return rejected


# ---- display filters with the content switch off ------------------------------
# A filter is an oracle: "does any packet match?" can reveal content one byte
# at a time (frame contains "P", 50:41 == data, len(data) > 5). Without the
# switch a filter may only use header fields from the allowlist, never raw
# bytes. filter_syntax.py reads the whole filter and refuses what it does not
# understand, so a new spelling is blocked until someone adds it there.

# Header fields useful for tunnel and protocol troubleshooting that may appear
# in filters (not returned as values unless they are also in ALLOWED_PREFIXES).
# Listed one by one, like ALLOWED_PREFIXES: these protocols also carry user
# names, passwords (XAUTH), identities, keys and the tunnelled data.
_IKE_FILTER_FIELDS: Tuple[str, ...] = (
    "ispi", "rspi", "nextpayload", "version", "mjver", "mnver", "exchangetype", "flags", "flag_a",
    "flag_c", "flag_e", "flag_i", "flag_r", "flag_v", "messageid", "length", "typepayload",
    "criticalpayload", "payloadlength", "spi", "spisize", "spinum", "sa.doi",
    "prop.number", "prop.protoid", "prop.transforms", "trans.number", "trans.id", "tf.type", "tf.id",
    "ike.attr.type", "ike.attr.encryption_algorithm", "ike.attr.hash_algorithm",
    "ike.attr.authentication_method", "ike.attr.group_description", "ike.attr.group_type",
    "ike.attr.key_length", "ike.attr.life_type", "ike.attr.life_duration", "ike2.attr.type",
    "ike2.attr.key_length", "ipsec.attr.type", "ipsec.attr.auth_algorithm", "ipsec.attr.encap_mode",
    "ipsec.attr.group_description", "ipsec.attr.key_length", "ipsec.attr.life_type",
    "ipsec.attr.life_duration", "ipsec.attr.ext_seq_nbr", "key_exchange.dh_group",
    "id.type", "id.protoid", "id.port", "id.data.ipv4_addr", "id.data.ipv4_subnet",
    "id.data.ipv4_range_start", "id.data.ipv4_range_end", "id.data.ipv6_addr", "id.data.ipv6_subnet",
    "id.data.ipv6_range_start", "id.data.ipv6_range_end", "auth.method", "cert.encoding", "certreq.type",
    "notify.doi", "notify.protoid", "notify.msgtype", "notify.data.accepted_dh_group",
    "notify.data.dpd", "delete.doi", "delete.protoid", "delete.spi", "cfg.type", "cfg.identifier",
    "cfg.attr.type", "cfg.attr.xauth.type", "cfg.attr.xauth.status", "cfg.attr.internal_ip4_address",
    "cfg.attr.internal_ip4_netmask", "cfg.attr.internal_ip4_dns", "cfg.attr.internal_ip4_subnet_ip",
    "cfg.attr.internal_ip4_subnet_netmask", "cfg.attr.internal_ip6_address",
    "cfg.attr.internal_ip6_dns", "cfg.attr.internal_ip6_subnet_ip", "ts.number", "ts.type",
    "ts.protoid", "ts.start_port", "ts.end_port", "ts.start_ipv4", "ts.end_ipv4", "ts.start_ipv6",
    "ts.end_ipv6", "vid.fortinet", "vid.cisco_unity", "vid.cp", "frag", "fragment", "fragments",
    "reassembled.in", "reassembled.length", "ike.nat_keepalive", "ike.nat_original_address_ipv4",
    "ike.nat_original_address_ipv6",
)
FILTER_EXTRA_PREFIXES: Tuple[str, ...] = (
    # Wireshark 5.0 renamed isakmp to ike.
    *("isakmp." + name for name in _IKE_FILTER_FIELDS),
    *("ike." + name for name in _IKE_FILTER_FIELDS),
    "esp.spi", "esp.sequence", "esp.sequence-analysis", "esp.pad_len", "esp.protocol",
    "esp.icv_good", "esp.icv_bad",
    "wg.type", "wg.sender", "wg.receiver", "wg.counter", "wg.stream", "wg.response_in",
    "wg.response_to", "wg.keepalive", "wg.handshake_ok",
    "openvpn.type", "openvpn.opcode", "openvpn.keyid", "openvpn.peerid", "openvpn.plen",
    "openvpn.sessionid", "openvpn.rsessionid", "openvpn.pid", "openvpn.mpid",
    "openvpn.mpidarraylength", "openvpn.mpidarrayelement", "openvpn.net_time", "openvpn.fragment",
    "openvpn.fragments", "openvpn.reassembled.in", "openvpn.reassembled.length",
    "gre.proto", "gre.flags", "gre.flags_and_version", "gre.key", "gre.sequence_number",
    "gre.ack_number", "gre.checksum", "gre.offset", "gre.wccp",
    "l2tp.type", "l2tp.version", "l2tp.flags", "l2tp.length", "l2tp.length_bit", "l2tp.seq_bit",
    "l2tp.offset_bit", "l2tp.priority", "l2tp.offset", "l2tp.tunnel", "l2tp.session", "l2tp.ccid",
    "l2tp.sid", "l2tp.Ns", "l2tp.Nr", "l2tp.result_code", "l2tp.zero_length_body_message",
    "l2tp.avp.type", "l2tp.avp.length", "l2tp.avp.mandatory", "l2tp.avp.hidden",
    "l2tp.avp.message_type", "l2tp.avp.error_code", "l2tp.avp.disconnect_code", "l2tp.avp.cause_code",
    "l2tp.avp.assigned_tunnel_id", "l2tp.avp.assigned_session_id",
    "l2tp.avp.assigned_control_conn_id", "l2tp.avp.local_session_id", "l2tp.avp.remote_session_id",
    "l2tp.avp.receive_window_size", "l2tp.avp.proxy_authen_type",
    "teredo.orig", "vxlan.",
    "ftp.request.command", "ftp.response.code", "smb2.cmd", "smb.cmd",
)
# _ws.expert.message repeats packet comments, so comparing it is an oracle too.
_FILTER_BLOCKED: Tuple[str, ...] = URL_FIELDS + ("_ws.col.", "_ws.expert.message")


def _check_filter_name(name: str, compared: bool) -> None:
    """Raise FilterRefused unless ``name`` may be used in a filter without the switch."""
    if "." not in name:
        # A bare word: a protocol, whose value is its raw bytes.
        if compared:
            raise FilterRefused(
                "%s without quotes stands for the raw bytes of a protocol; write a text value in quotes" % name)
        return
    if _is_content(name) or name.startswith(_FILTER_BLOCKED):
        raise FilterRefused("field %s needs packet content" % name)
    if not _matches(name, ALLOWED_PREFIXES + FILTER_EXTRA_PREFIXES):
        raise FilterRefused("field %s is not a header field" % name)
    if compared and name == "_ws.expert":  # a protocol despite the dot
        raise FilterRefused("comparing protocol %s compares its raw bytes" % name)


def check_filter(display_filter: str, content_allowed: bool) -> "str | None":
    """Why ``display_filter`` is not allowed without the content switch, or None."""
    if content_allowed:
        return None
    try:
        read_filter(display_filter, _check_filter_name)
    except FilterRefused as exc:
        return str(exc)
    return None


_REDACTED = "[removed: the user turned packet content off]"


# Results that are redacted with the switch off but shown whole with it on:
# turning the switch off must drop them from the history too.
_REDACTED_WHEN_OFF: Tuple[str, ...] = URL_FIELDS + ("_ws.col.info", "_ws.expert.message")


def _shows_content(name: str, tool_input: dict) -> bool:
    if name in ("follow_stream", "capture_overview"):
        return True
    if name == "statistics" and tool_input.get("kind") == "expert":
        return True
    fields = [str(f) for f in tool_input.get("fields") or []]
    if name == "filter_packets" and any(_is_content(f) or f in _REDACTED_WHEN_OFF for f in fields):
        return True
    flt = tool_input.get("display_filter")
    return name in ("filter_packets", "statistics") and bool(flt) and check_filter(str(flt), False) is not None


def redact_content_history(messages: List[dict]) -> List[dict]:
    """Copy of ``messages`` where results that carried packet content are replaced."""
    hidden = {
        block.get("id")
        for message in messages if message.get("role") == "assistant" and isinstance(message.get("content"), list)
        for block in message["content"]
        if isinstance(block, dict) and block.get("type") == "tool_use"
        and _shows_content(str(block.get("name")), block.get("input") or {})
    }
    cleaned = []
    for message in messages:
        content = message.get("content")
        if isinstance(content, list) and any(
                isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in hidden
                for b in content):
            content = [dict(b, content=_REDACTED)
                       if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in hidden
                       else b for b in content]
            message = dict(message, content=content)
        cleaned.append(message)
    return cleaned
