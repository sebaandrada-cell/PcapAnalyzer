"""The "what the AI sees" page is fed by the lists that enforce it."""
from __future__ import annotations

from app.agent import fields, masking


def test_lists_match_the_enforcement(client):
    response = client.get("/ai/visibility")
    assert response.status_code == 200
    body = response.json()
    assert body["header_prefixes"] == list(fields.ALLOWED_PREFIXES)
    assert body["field_by_field_protocols"] == list(fields.FIELD_BY_FIELD)
    assert body["content_fields"] == list(fields.CONTENT_FIELDS)
    assert body["query_hidden_fields"] == list(fields.URL_FIELDS)
    assert body["masked_headers"] == list(masking.HEADERS)
    assert body["info_protocols"] == list(fields.INFO_PROTOCOLS)


def test_what_the_page_promises_is_enforced():
    # Promises made in plain words on the page (frontend i18n aiVisibility.*).
    assert fields.check_fields(["http.cookie"], content_allowed=False) == ["http.cookie"]
    assert fields.check_fields(["http.file_data"], content_allowed=False) == ["http.file_data"]
    assert fields.check_fields(["frame.comment"], content_allowed=False) == ["frame.comment"]
    assert fields.check_fields(["x509sat.uTF8String"], content_allowed=False) == ["x509sat.uTF8String"]
    assert fields.check_fields(["ip.src", "dns.qry.name", "http.host"], content_allowed=False) == []
    assert fields.strip_query("/a/b?token=1") == "/a/b?[query hidden]"
    assert fields.check_filter('frame contains "PASS"', content_allowed=False)
    masked = masking.mask_sensitive("Cookie: sid=1\nGET /?password=x HTTP/1.1\nAuthorization: Bearer abc")
    assert "sid=1" not in masked and "password=x" not in masked and "abc" not in masked


def test_no_auth_needed_and_nothing_capture_specific(client):
    body = client.get("/ai/visibility", headers={"Authorization": ""}).json()
    assert set(body) == {
        "header_prefixes", "filter_prefixes", "content_fields", "field_by_field_protocols", "query_hidden_fields",
        "hidden_info_protocols", "info_protocols", "hidden_info_values", "masked_headers", "masked_parameters", "masked_schemes",
    }


def test_wifi_names_are_listed(client):
    body = client.get("/ai/visibility").json()
    assert body["hidden_info_values"] == list(fields.WLAN_NAME_KEYS)
