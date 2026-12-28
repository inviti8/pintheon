"""Make a launch token for a local testnet node, without the portal.

Creates a Stellar testnet account, funds it from friendbot, and wraps its
secret in a launch token the setup screen accepts.

    uv run python dev/launch_token.py

Testnet only: friendbot does not exist on mainnet. A node accepts any launch
token whose account can pay to join, so for mainnet the same token can be made
from an account you funded yourself.
"""

import sys

import requests
from stellar_sdk import Keypair
from hvym_stellar import Stellar25519KeyPair, StellarSharedKeyTokenBuilder, TokenType

FRIENDBOT = 'https://friendbot.stellar.org'


def main():
    account, launch_key, issuer = Keypair.random(), Keypair.random(), Keypair.random()

    response = requests.get(FRIENDBOT, params={'addr': account.public_key}, timeout=60)
    if response.status_code != 200:
        sys.exit(f'Friendbot refused to fund the account ({response.status_code}): {response.text[:200]}')

    token = StellarSharedKeyTokenBuilder(
        Stellar25519KeyPair(issuer),
        Stellar25519KeyPair(launch_key).public_key(),
        token_type=TokenType.SECRET,
        caveats={'network': 'testnet'},
        secret=account.secret,
    ).serialize()

    print('Node account (testnet, funded):', account.public_key)
    print()
    print('Launch token:')
    print(token)
    print()
    print('Launch key:')
    print(launch_key.secret)


if __name__ == '__main__':
    main()
