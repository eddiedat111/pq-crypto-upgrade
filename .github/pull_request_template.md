## What this changes

Describe the change and link the issue it closes, if there is one.

## Security effect

Say whether this touches a format, validation, the keystore, a default, or a claim in the documentation. If it touches none of those, say so.

## Checklist

- [ ] `npm run typecheck` and `npm test` pass, and I have pasted the test count below
- [ ] New or changed behaviour has tests, including negative cases for validation and verification code
- [ ] No real key, keystore, password, seed phrase, or EVM private key appears in the diff, the tests, or this description
- [ ] No cryptography written in this repo. Primitives still come from the noble libraries or Node's built-in `crypto`
- [ ] Nothing here asks a user for an EVM private key or seed phrase
- [ ] The documentation still says v0.1 is unaudited and dev/testnet-oriented, and claims nothing the code does not do
- [ ] Any new dependency is named above with a reason
- [ ] `README.vi.md` is updated too, or I have said below that it still needs a follow-up

## Test output

Paste the test count and anything you checked by hand.
