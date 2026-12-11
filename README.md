# EIP-7702 authorization review

A small offline command-line tool for reviewing the authorization list from an EIP-7702 set-code transaction before signing.

It checks the supplied chain ID and tuple field bounds, checks `y_parity` and the secp256k1 `r`/low-`s` ranges used for authorization recovery, and calls out two details that are easy to miss while reviewing a raw list: a chain ID of `0` is valid across chains, and a zero delegate address clears the authority's existing delegation. It flags byte-for-byte duplicate tuples as an issue because a valid first copy advances the authority nonce.

## Run

Requires Python 3.10 or newer. No third-party packages are needed.

```powershell
py .\eip7702_auth_review.py .\examples\authorization-list.json
```

For a readable terminal report, add `--format text`:

```powershell
py .\eip7702_auth_review.py .\examples\authorization-list.json --format text
```

JSON remains the default output for scripts. The text report shows the parsed authorization fields, review notes, and detected issues.

The input may use the compact form with `transaction_chain_id` and `authorization_list` tuples. Each tuple is `[chain_id, address, nonce, y_parity, r, s]`; integer fields may be JSON integers or decimal/`0x` strings.

It also accepts the object form returned by `eth_getTransactionByHash`: top-level `chainId` and `authorizationList`, with each authorization containing `chainId`, `address`, `nonce`, `yParity`, `r`, and `s`. You can pass either that result object or the full JSON-RPC response envelope containing it under `result`. RPC quantities are hexadecimal strings. Other transaction fields from the RPC response are ignored. A `null` result or an RPC `error` is reported as an input error.

The included example uses synthetic values for demonstration; it is not a signed authorization.

JSON objects with duplicate field names are rejected, including duplicate keys nested inside JSON-RPC authorization objects.

The command prints a JSON report by default or a text report with `--format text`. It exits with `0` when no authorization-list, chain-ID, or signature-field issue was detected, `1` for an exact duplicate tuple, a chain ID that does not match the transaction, or a signature field outside the recovery ranges, and `2` for malformed input or fields outside their encoded bounds. Notes about chain ID `0` do not change the exit code.

## Review a chain mismatch example

The synthetic `examples/chain-mismatch.json` file uses transaction chain ID 1 and authorization chain ID 5. Run it with:

```powershell
py .\eip7702_auth_review.py .\examples\chain-mismatch.json --format text
```

The report should flag that the authorization's chain ID differs from the transaction chain. The example values are illustrative and are not a signed authorization.

## Review a JSON-RPC error response

The synthetic `examples/rpc-error-response.json` file shows the shape of a JSON-RPC error response when a transaction lookup fails. Run it with:

```powershell
py .\eip7702_auth_review.py .\examples\rpc-error-response.json
```

The tool should print an input error containing the provider's code and message, then exit with code 2. This fixture does not contact a node or represent a real transaction.

## Review an exact duplicate example

The synthetic `examples/exact-duplicate.json` file repeats the same authorization tuple. Run it with:

```powershell
py .\eip7702_auth_review.py .\examples\exact-duplicate.json --format text
```

The report should flag the repeated tuple and exit with code 1. The sample values are illustrative; the tool does not verify their signature.

## Review a high-s signature example

The synthetic `examples/high-s-authorization.json` file uses an `s` value just above the low-s limit. Run it with:

```powershell
py .\eip7702_auth_review.py .\examples\high-s-authorization.json --format text
```

The report should flag the signature field and exit with code 1. This checks the scalar range only; it does not verify the signature.

## Scope and limits

This is a static input checker, not a wallet or transaction simulator. Range checks can identify impossible signature fields but do not recover the authority from `y_parity`, `r`, and `s` or verify a signature. It also does not check the target contract's bytecode, model execution, or establish that a delegation is safe. Review the target code and the wallet's transaction preview before signing. A valid signature can authorize code with broad access to the account.

The implementation is based on [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) and [EIP-2](https://eips.ethereum.org/EIPS/eip-2). This project was prepared with AI assistance; the maintainer should review and understand changes before relying on it.
