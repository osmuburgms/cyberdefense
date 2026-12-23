#!/bin/sh
set -eu

mint_file=/run/cyberdefense/signer-address
if [ ! -s "$mint_file" ]; then
    echo "Ejecuta cyberdefense_manager.sh setup-audit para preparar la dirección del firmante." >&2
    exit 1
fi

# Agave requiere una dirección concreta para gossip y escucha RPC por separado.
exec solana-test-validator \
    --ledger /var/lib/solana/ledger \
    --rpc-port 8899 \
    --mint "$(cat "$mint_file")" \
    --limit-ledger-size "${SOLANA_LEDGER_SHREDS:-100000000}" \
    --log
