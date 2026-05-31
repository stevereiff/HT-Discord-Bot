"""
chpp_client.py — Hattrick CHPP OAuth 1.0a client

Handles all OAuth signing and authenticated API requests.
All credentials come from config.py — never hardcoded here.

First-time setup flow:
  1. client = CHPPClient()
  2. url = client.get_authorization_url()   # open in browser
  3. client.fetch_access_token(verifier)    # paste verifier from browser
  4. client.get_match_events(match_id)      # now authenticated

Subsequent runs (token already saved):
  1. client = CHPPClient()                 # loads token from file automatically
  2. client.get_match_events(match_id)     # ready to go
"""

import hashlib
import hmac
import json
import logging
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from secrets import token_hex

import requests

import config

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# CHPP OAuth endpoints (from Hattrick OAuth docs)
# ---------------------------------------------------------------------------
REQUEST_TOKEN_URL  = "https://chpp.hattrick.org/oauth/request_token.ashx"
AUTHORIZE_URL      = "https://chpp.hattrick.org/oauth/authorize.aspx"
ACCESS_TOKEN_URL   = "https://chpp.hattrick.org/oauth/access_token.ashx"
CHECK_TOKEN_URL    = "https://chpp.hattrick.org/oauth/check_token.ashx"
INVALIDATE_URL     = "https://chpp.hattrick.org/oauth/invalidate_token.ashx"
CHPP_API_URL       = "https://chpp.hattrick.org/chppxml.ashx"

TOKEN_FILE = Path("oauth_token.json")


# ---------------------------------------------------------------------------
# OAuth 1.0a signature helpers
# ---------------------------------------------------------------------------

def _percent_encode(s: str) -> str:
    """RFC 3986 percent-encoding (urllib.parse.quote with safe='')."""
    return urllib.parse.quote(str(s), safe="")


def _build_base_string(method: str, url: str, params: dict) -> str:
    """
    Construct the OAuth signature base string.
    All params (OAuth + query) must be combined and sorted.
    """
    sorted_params = "&".join(
        f"{_percent_encode(k)}={_percent_encode(v)}"
        for k, v in sorted(params.items())
    )
    return "&".join([
        method.upper(),
        _percent_encode(url),
        _percent_encode(sorted_params),
    ])


def _build_signing_key(consumer_secret: str, token_secret: str = "") -> str:
    """Signing key = percent_encode(consumer_secret)&percent_encode(token_secret)."""
    return f"{_percent_encode(consumer_secret)}&{_percent_encode(token_secret)}"


def _sign(base_string: str, signing_key: str) -> str:
    """HMAC-SHA1 signature, Base64-encoded."""
    import base64
    hashed = hmac.new(
        signing_key.encode("utf-8"),
        base_string.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    return base64.b64encode(hashed).decode("utf-8")


def _oauth_params(consumer_key: str, token: str = "") -> dict:
    """Build the standard OAuth header parameters (without signature)."""
    params = {
        "oauth_consumer_key":     consumer_key,
        "oauth_nonce":            token_hex(16),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp":        str(int(time.time())),
        "oauth_version":          "1.0",
    }
    if token:
        params["oauth_token"] = token
    return params


def _make_signed_request(
    url: str,
    consumer_key: str,
    consumer_secret: str,
    token: str = "",
    token_secret: str = "",
    extra_params: dict | None = None,
) -> requests.Response:
    """
    Build a signed OAuth GET request and execute it.
    All CHPP endpoints use GET (per Hattrick docs).
    """
    params = _oauth_params(consumer_key, token)
    if extra_params:
        params.update(extra_params)

    base_string = _build_base_string("GET", url, params)
    signing_key  = _build_signing_key(consumer_secret, token_secret)
    params["oauth_signature"] = _sign(base_string, signing_key)

    # Send OAuth params as query string (simpler than Authorization header for CHPP)
    response = requests.get(url, params=params, timeout=15)
    response.raise_for_status()
    return response


# ---------------------------------------------------------------------------
# Main client class
# ---------------------------------------------------------------------------

class CHPPClient:
    """
    Hattrick CHPP OAuth 1.0a client.

    Stores access token to TOKEN_FILE so you only authorise once.
    """

    def __init__(self):
        self.consumer_key    = config.CHPP_CONSUMER_KEY
        self.consumer_secret = config.CHPP_CONSUMER_SECRET

        # Populated after fetch_access_token() or load_token()
        self.access_token        = ""
        self.access_token_secret = ""

        # Temporary — only needed during the auth flow
        self._request_token        = ""
        self._request_token_secret = ""

        self._try_load_token()

    # -----------------------------------------------------------------------
    # Token persistence
    # -----------------------------------------------------------------------

    def _try_load_token(self) -> bool:
        """Load saved access token if it exists. Returns True on success."""
        if TOKEN_FILE.exists():
            try:
                data = json.loads(TOKEN_FILE.read_text())
                self.access_token        = data["access_token"]
                self.access_token_secret = data["access_token_secret"]
                logger.info("Loaded saved OAuth token from %s", TOKEN_FILE)
                return True
            except (KeyError, json.JSONDecodeError) as exc:
                logger.warning("Could not read token file: %s", exc)
        return False

    def _save_token(self):
        """Persist access token to disk."""
        TOKEN_FILE.write_text(json.dumps({
            "access_token":        self.access_token,
            "access_token_secret": self.access_token_secret,
        }, indent=2))
        logger.info("Access token saved to %s", TOKEN_FILE)

    @property
    def is_authenticated(self) -> bool:
        return bool(self.access_token and self.access_token_secret)

    # -----------------------------------------------------------------------
    # OAuth flow — Step 1: get request token + auth URL
    # -----------------------------------------------------------------------

    def get_authorization_url(self) -> str:
        """
        Step 1 of OAuth flow.
        Fetches a request token, returns the URL the user should open in a browser.
        After authorising, Hattrick shows them a verifier code to paste back.
        """
        response = _make_signed_request(
            url=REQUEST_TOKEN_URL,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            extra_params={"oauth_callback": "oob"},  # Out-of-band: no callback URL
        )

        # Response is URL-encoded: oauth_token=X&oauth_token_secret=Y&...
        parsed = dict(urllib.parse.parse_qsl(response.text))
        self._request_token        = parsed["oauth_token"]
        self._request_token_secret = parsed["oauth_token_secret"]

        auth_url = f"{AUTHORIZE_URL}?oauth_token={self._request_token}"
        logger.info("Request token obtained. Auth URL: %s", auth_url)
        return auth_url

    # -----------------------------------------------------------------------
    # OAuth flow — Step 2: exchange verifier for access token
    # -----------------------------------------------------------------------

    def fetch_access_token(self, verifier: str):
        """
        Step 2 of OAuth flow.
        Exchange the verifier (pasted by the user) for a permanent access token.
        """
        if not self._request_token:
            raise RuntimeError("Call get_authorization_url() before fetch_access_token().")

        response = _make_signed_request(
            url=ACCESS_TOKEN_URL,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=self._request_token,
            token_secret=self._request_token_secret,
            extra_params={"oauth_verifier": verifier.strip()},
        )

        parsed = dict(urllib.parse.parse_qsl(response.text))
        self.access_token        = parsed["oauth_token"]
        self.access_token_secret = parsed["oauth_token_secret"]

        self._save_token()
        logger.info("Access token obtained and saved.")

    # -----------------------------------------------------------------------
    # Authenticated CHPP API requests
    # -----------------------------------------------------------------------

    def _chpp_request(self, file: str, **params) -> ET.Element:
        """
        Make an authenticated GET request to the CHPP API.
        `file` is the CHPP resource name (e.g. 'matchdetails').
        Returns the parsed XML root element.
        Raises RuntimeError if not authenticated.
        """
        if not self.is_authenticated:
            raise RuntimeError(
                "Not authenticated. Run the OAuth flow first:\n"
                "  url = client.get_authorization_url()\n"
                "  client.fetch_access_token(verifier)"
            )

        extra = {"file": file, **params}
        response = _make_signed_request(
            url=CHPP_API_URL,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=self.access_token,
            token_secret=self.access_token_secret,
            extra_params=extra,
        )

        try:
            return ET.fromstring(response.text)
        except ET.ParseError as exc:
            logger.error("Failed to parse CHPP XML. Raw response:\n%s", response.text[:500])
            raise

    # -----------------------------------------------------------------------
    # Public API methods
    # -----------------------------------------------------------------------

    def get_match_events(self, match_id: int | str) -> dict:
        """
        Fetch live match events for a given match ID.
        Returns a dict with keys:
          - match_id       (int)
          - status         (str)  e.g. "Ongoing", "Finished"
          - home_team      (str)
          - away_team      (str)
          - events         (list of dicts)

        Each event dict has:
          - event_index    (int)   — use for deduplication
          - minute         (int)
          - event_type_id  (int)
          - event_text     (str)
        """
        root = self._chpp_request("matchdetails", matchID=str(match_id), matchEvents="true")

        match_el   = root.find(".//Match")
        home_team  = match_el.findtext("HomeTeam/HomeTeamName", default="Home")
        away_team  = match_el.findtext("AwayTeam/AwayTeamName", default="Away")
        status     = match_el.findtext("Status", default="Unknown")

        events = []
        for ev in root.findall(".//EventList/Event"):
            events.append({
                "event_index":   int(ev.findtext("Index", default="-1")),
                "minute":        int(ev.findtext("Minute", default="0")),
                "event_type_id": int(ev.findtext("EventTypeID", default="0")),
                "event_text":    ev.findtext("EventText", default=""),
            })

        return {
            "match_id":   int(match_id),
            "status":     status,
            "home_team":  home_team,
            "away_team":  away_team,
            "events":     events,
        }

    def get_team_details(self) -> dict:
        """Fetch basic details for the authenticated user's team. Useful for testing auth."""
        root = self._chpp_request("teamdetails")
        team = root.find(".//Team")
        return {
            "team_id":   team.findtext("TeamID"),
            "team_name": team.findtext("TeamName"),
            "user":      root.findtext(".//User/Loginname"),
        }

    def check_token(self) -> bool:
        """Verify that the stored access token is still valid. Returns True if valid."""
        try:
            response = _make_signed_request(
                url=CHECK_TOKEN_URL,
                consumer_key=self.consumer_key,
                consumer_secret=self.consumer_secret,
                token=self.access_token,
                token_secret=self.access_token_secret,
            )
            return "oauth_token" in response.text
        except requests.HTTPError:
            return False

    def invalidate_token(self):
        """Revoke the current access token (user logout)."""
        _make_signed_request(
            url=INVALIDATE_URL,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=self.access_token,
            token_secret=self.access_token_secret,
        )
        self.access_token = ""
        self.access_token_secret = ""
        if TOKEN_FILE.exists():
            TOKEN_FILE.unlink()
        logger.info("Token invalidated and removed.")
