"""Decimal comma in the Spanish texts, and only there."""
from __future__ import annotations

import re

import pytest

from app.spanish import decimal_comma


@pytest.mark.parametrize("text, expected", [
    ("Retransmisiones TCP elevadas (22.2%)", "Retransmisiones TCP elevadas (22,2%)"),
    ("8.9%, umbral 5.0%", "8,9%, umbral 5,0%"),
    ("un RST 5.0 ms después", "un RST 5,0 ms después"),
    ("entre 1.5 y 3.0 ms", "entre 1,5 y 3,0 ms"),
    ("a 5.5 Mbit/s y 1.5 GB en 2.5 h", "a 5,5 Mbit/s y 1,5 GB en 2,5 h"),
])
def test_measurements(text, expected):
    assert decimal_comma(text) == expected


@pytest.mark.parametrize("text", [
    "10.0.0.1:80 tarda 3 s",
    "TLS 1.0 y TLS 1.2",
    "tshark 4.2 se cierra",
    "de 192.168.1.5 a 10.0.0.1 s",
    "host-2.5 ms",
    "cada 20 s",
])
def test_everything_else_keeps_its_points(text):
    assert decimal_comma(text) == text


def test_analysis_and_english(client, sample_pcap):
    response = client.post("/analyze", files={"file": ("sample.pcap", sample_pcap.read_bytes())},
                           headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200, response.text
    body = response.json()
    spanish = " ".join(i["title"] + " " + i["detail"] for i in body["issues"])
    english = " ".join(i["title_en"] + " " + i["detail_en"] for i in body["issues"])
    assert "(22,2%)" in spanish and "(22.2%)" in english
    assert not re.search(r"\d\.\d+ ?(?:%|ms\b)", spanish)
    assert "10.0.0.1:34567" in spanish
