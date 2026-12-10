"""Week 3 tests. The network is always mocked, so these run fully offline."""
from unittest.mock import MagicMock, patch

import pytest
import requests

import passguard as pg

# Real SHA-1 of "password"
PW_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
PW_PREFIX = "5BAA6"
PW_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"

FAKE_BODY = (
    "0018A45C4D1DEF81644B54AB7F969B88D65:1\n"
    f"{PW_SUFFIX}:10434004\n"
    "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\n"
)


def fake_response(text=FAKE_BODY, status=200):
    r = MagicMock()
    r.status_code = status
    r.text = text
    return r


@pytest.fixture(autouse=True)
def clear_cache():
    pg._range_cache.clear()
    yield
    pg._range_cache.clear()


# --- hashing ---
def test_sha1_hash_is_uppercase_known_value():
    assert pg.sha1_hash("password") == PW_HASH


def test_split_hash_prefix_is_five_chars():
    prefix, suffix = pg.split_hash(PW_HASH)
    assert (prefix, suffix) == (PW_PREFIX, PW_SUFFIX)
    assert len(prefix) == 5


# --- parsing ---
def test_parse_finds_count():
    assert pg.parse_range_response(FAKE_BODY, PW_SUFFIX) == 10434004


def test_parse_missing_suffix_is_zero():
    assert pg.parse_range_response(FAKE_BODY, "F" * 35) == 0


def test_parse_padding_entry_with_zero_count_is_not_a_breach():
    assert pg.parse_range_response(FAKE_BODY, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC") == 0


# --- check_breach with a mocked network ---
@patch("passguard.requests.get")
def test_password_is_reported_breached(mock_get):
    mock_get.return_value = fake_response()
    assert pg.check_breach("password") > 0


@patch("passguard.requests.get")
def test_only_the_prefix_is_sent(mock_get):
    mock_get.return_value = fake_response()
    pg.check_breach("password")
    url = mock_get.call_args.args[0]
    assert url == pg.HIBP_RANGE_URL + PW_PREFIX
    assert PW_SUFFIX not in url
    assert "password" not in url.lower().replace("pwnedpasswords", "")
    # nothing sensitive in the headers either
    assert PW_SUFFIX not in str(mock_get.call_args.kwargs)


@patch("passguard.requests.get")
def test_request_has_timeout_and_padding_header(mock_get):
    mock_get.return_value = fake_response()
    pg.check_breach("password")
    kwargs = mock_get.call_args.kwargs
    assert kwargs["timeout"] == pg.REQUEST_TIMEOUT
    assert kwargs["headers"]["Add-Padding"] == "true"


@patch("passguard.requests.get")
def test_not_breached_password_returns_zero(mock_get):
    mock_get.return_value = fake_response("0018A45C4D1DEF81644B54AB7F969B88D65:1\n")
    assert pg.check_breach("password") == 0


# --- offline / error handling ---
@pytest.mark.parametrize("error", [
    requests.exceptions.ConnectionError("offline"),
    requests.exceptions.Timeout("slow"),
])
@patch("passguard.requests.get")
def test_network_errors_become_breach_check_error(mock_get, error):
    mock_get.side_effect = error
    with pytest.raises(pg.BreachCheckError):
        pg.check_breach("password")


@patch("passguard.requests.get")
def test_bad_status_code_becomes_breach_check_error(mock_get):
    mock_get.return_value = fake_response(status=503)
    with pytest.raises(pg.BreachCheckError):
        pg.check_breach("password")


@patch("passguard.requests.get")
def test_breach_message_is_friendly_when_offline(mock_get):
    mock_get.side_effect = requests.exceptions.ConnectionError("offline")
    msg = pg.breach_message("password")      # must not raise
    assert "Could not check breaches" in msg


@patch("passguard.requests.get")
def test_breach_message_for_breached_password(mock_get):
    mock_get.return_value = fake_response()
    assert "10,434,004" in pg.breach_message("password")


# --- stretch: cache ---
@patch("passguard.requests.get")
def test_cache_avoids_second_api_call(mock_get):
    mock_get.return_value = fake_response()
    pg.check_breach("password")
    pg.check_breach("password")
    assert mock_get.call_count == 1


@patch("passguard.requests.get")
def test_failed_request_is_not_cached(mock_get):
    mock_get.side_effect = requests.exceptions.Timeout("slow")
    with pytest.raises(pg.BreachCheckError):
        pg.check_breach("password")
    mock_get.side_effect = None
    mock_get.return_value = fake_response()
    assert pg.check_breach("password") > 0
