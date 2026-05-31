"""
auth_setup.py — run this ONCE to authorise the bot with Hattrick.

Usage:
    python auth_setup.py

It will:
  1. Get a request token from Hattrick
  2. Print the URL you need to open in your browser
  3. Ask you to paste the verifier code
  4. Exchange it for a permanent access token (saved to oauth_token.json)

After this, the bot reads from oauth_token.json automatically.
"""

import sys
import webbrowser

from chpp_client import CHPPClient


def main():
    print("\n=== Hattrick CHPP OAuth Setup ===\n")

    client = CHPPClient()

    if client.is_authenticated:
        print("An access token is already saved.")
        choice = input("Re-authorise anyway? [y/N]: ").strip().lower()
        if choice != "y":
            print("Nothing changed. You're good to go.")
            return

    print("Step 1: Getting a request token from Hattrick...", end=" ", flush=True)
    try:
        auth_url = client.get_authorization_url()
    except Exception as exc:
        print(f"\nFailed: {exc}")
        sys.exit(1)
    print("OK\n")

    print("Step 2: Open this URL in your browser and log in to Hattrick:")
    print(f"\n  {auth_url}\n")

    try:
        webbrowser.open(auth_url)
        print("(Tried to open it automatically — check your browser.)\n")
    except Exception:
        pass  # Headless environment; user opens manually

    verifier = input("Step 3: Paste the verifier code shown on Hattrick: ").strip()
    if not verifier:
        print("No verifier entered. Aborting.")
        sys.exit(1)

    print("\nExchanging verifier for access token...", end=" ", flush=True)
    try:
        client.fetch_access_token(verifier)
    except Exception as exc:
        print(f"\nFailed: {exc}")
        sys.exit(1)
    print("OK\n")

    print("Verifying token works...", end=" ", flush=True)
    try:
        details = client.get_team_details()
        print("OK\n")
        print(f"  Logged in as: {details['user']}")
        print(f"  Team:         {details['team_name']} (ID: {details['team_id']})")
    except Exception as exc:
        print(f"\nWarning: could not verify token: {exc}")

    print("\nSetup complete! Token saved to oauth_token.json")
    print("You can now run the bot with:  python bot.py\n")


if __name__ == "__main__":
    main()
