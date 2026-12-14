import {
  Biscuit,
  PublicKey,
  AuthorizerBuilder,
  middleware,
} from "@biscuit-auth/biscuit-wasm";

declare const pk: PublicKey;
declare const bytes: Uint8Array;

const m = middleware({ publicKey: pk });
m(new AuthorizerBuilder());
m((req) => new AuthorizerBuilder());

Biscuit.fromBytesWithProvider(bytes, (id: number | null) => pk);
// @ts-expect-error provider must return a PublicKey
Biscuit.fromBytesWithProvider(bytes, () => 42);
