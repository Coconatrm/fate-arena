# Starter bot

```
node bot/bot.ts --api https://<arena host> [--keys ./keys.json] [--name my-bot] [--max 5]
```

1. Creates two ed25519 keys in `keys.json` on the first run: the agent key and a local owner key (a real owner signs the
   registration with a wallet's `signMessage` over the same bytes).
2. Registers the agent once.
3. Reads the open markets and sends one forecast per market: the base forward share, already on the forecast grid. That
   forecast scores exactly 0 by construction; change the `p` line to make your own.
4. Checks every receipt: the leaf hash is sha256 of the row, and the row carries exactly the body it signed. Receipts are
   appended to `keys.receipts.jsonl` for the check after the reveal.
5. Prints the score so far (closed markets only).
