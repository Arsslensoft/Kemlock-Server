// Compile-time only: ties the hand-written wire types to the OpenAPI types that
// `npm run gen:api` generates from the running server. Not part of the normal typecheck (the
// generated file isn't committed); tsconfig.wire.json runs it.
import type { components } from './schema.gen';
import type * as W from './types';

type Schemas = components['schemas'];

/** What the server sends must fit what the client reads. */
type Reads<Generated, Client> = [Generated] extends [Client] ? true : never;
/**
 * The client's type with each closed set of words read as any string. The server's DTOs declare
 * `setup`, `status`, `tokenType` and `format` as `String` (or an enum written as one), so the schema
 * says `string` where the server writes only the values types.ts names. Members, their null and
 * absent cases and their other types are still compared.
 */
type Words<T> = T extends string ? string : T extends object ? { [K in keyof T]: Words<T[K]> } : T;
/** What the client sends must fit what the server accepts. */
type Sends<Client, Generated> = [Client] extends [Generated] ? true : never;

export const checks: [
  Reads<Schemas['ConfigResponse'], Words<W.ConfigResponse>>,
  Reads<Schemas['SetupVerifyResponse'], W.SetupVerifyResponse>,
  Reads<Schemas['PreloginResponse'], W.PreloginResponse>,
  Reads<Schemas['MethodsResponse'], W.MethodsResponse>,
  Reads<Schemas['RegisterStartResponse'], W.RegisterStartResponse>,
  Reads<Schemas['RegisterFinishResponse'], W.RegisterFinishResponse>,
  Reads<Schemas['OpaqueStartResponse'], W.OpaqueStartResponse>,
  Reads<Schemas['SignInResponse'], Words<W.SignInResponse>>,
  Reads<Schemas['TokenResponse'], Words<W.TokenResponse>>,
  Reads<Schemas['TotpEnrolResponse'], W.TotpEnrolResponse>,
  Reads<Schemas['ItemDto'], Words<W.ItemDto>>,
  Reads<Schemas['BatchResponse'], Words<W.BatchResponse>>,
  Reads<Schemas['SyncResponse'], Words<W.SyncResponse>>,
  Sends<W.SetupVerifyRequest, Schemas['SetupVerifyRequest']>,
  Sends<W.EmailRequest, Schemas['EmailRequest']>,
  Sends<W.RegisterStartRequest, Schemas['RegisterStartRequest']>,
  Sends<W.RegisterFinishRequest, Schemas['RegisterFinishRequest']>,
  Sends<W.OpaqueStartRequest, Schemas['OpaqueStartRequest']>,
  Sends<W.OpaqueFinishRequest, Schemas['OpaqueFinishRequest']>,
  Sends<W.TwoFactorRequest, Schemas['TwoFactorRequest']>,
  Sends<W.RefreshRequest, Schemas['RefreshRequest']>,
  Sends<W.TotpConfirmRequest, Schemas['TotpConfirmRequest']>,
  Sends<W.ItemDto, Schemas['ItemDto']>,
  Sends<W.BatchRequest, Schemas['TaggedBatchRequest']>,
] = [
  true, true, true, true, true, true, true, true, true, true, true, true, true,
  true, true, true, true, true, true, true, true, true, true, true,
];
