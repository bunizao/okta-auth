import { OktaSignInError, signIn, type Fetch, type Progress } from "../index.js";
import { readConfig } from "./config.js";
import { isOpRef } from "./onepassword.js";
import {
  deleteOktaSessionAccount,
  readAllDeviceTokens,
  readDefaultOktaAccount,
  readLegacyAppDeviceToken,
  readOktaSessionInfo,
  saveDeviceToken,
  saveOktaSession,
  saveSession,
  sessionUrl,
  type OktaSessionInfo,
  type ReadOktaSessionOptions,
} from "./store.js";

export interface LoginCredentials {
  username: string;
  password: string;
  totpSecret?: string;
  totpCode?: () => Promise<string>;
}

export type LoginCredentialsInput = LoginCredentials | (() => Promise<LoginCredentials>);

// Determines which account (if any) is explicitly requested so persisted Okta
// sessions from another user are never reused. Avoids touching Keychain or 1Password.
export async function oktaSessionReadOptions(
  credentials: LoginCredentialsInput,
  env: NodeJS.ProcessEnv = process.env,
): Promise<ReadOktaSessionOptions> {
  if (typeof credentials !== "function") {
    return { username: credentials.username, explicitCredentials: true };
  }
  if (env.OKTA_USERNAME) {
    return isOpRef(env.OKTA_USERNAME)
      ? { explicitCredentials: true }
      : { username: env.OKTA_USERNAME, explicitCredentials: true };
  }
  if (env.OKTA_PASSWORD) {
    return { explicitCredentials: true };
  }
  const config = await readConfig();
  const configUser = config.opRefs.OKTA_USERNAME;
  if (configUser && !isOpRef(configUser)) {
    return { username: configUser };
  }
  return {};
}

// Signs in to <url> and saves its cookies, Okta session, and device token.
// Shared by `login` and the setup page's test sign-in.
export async function signInAndSave(
  url: string,
  credentials: LoginCredentialsInput,
  onProgress: Progress,
  fetch?: Fetch,
  options?: { isDefaultAccount?: boolean; useOktaSession?: boolean },
): Promise<{ host: string; cookies: number; file: string }> {
  const sessionOpts = await oktaSessionReadOptions(credentials);
  const isDefaultAccount = options?.isDefaultAccount ?? (!sessionOpts.explicitCredentials && typeof credentials === "function");
  const useOktaSession = options?.useOktaSession ?? true;
  const [oktaInfo, legacyDeviceToken, deviceTokens]: [OktaSessionInfo, string | undefined, Record<string, string>] =
    await Promise.all([
      useOktaSession
        ? readOktaSessionInfo(url, sessionOpts)
        : Promise.resolve({ cookies: [], usernames: new Map<string, string>(), revisions: new Map<string, string>() }),
      readLegacyAppDeviceToken(url),
      readAllDeviceTokens(),
    ]);

  let resolvedUsername: string | undefined = typeof credentials !== "function" ? credentials.username : undefined;
  const wrappedCreds =
    typeof credentials === "function"
      ? async () => {
          const loaded = await credentials();
          resolvedUsername = loaded.username;
          return loaded;
        }
      : undefined;

  let result;
  try {
    result = await signIn({
      url,
      ...(wrappedCreds ? { credentials: wrappedCreds } : (credentials as LoginCredentials)),
      deviceToken: legacyDeviceToken,
      deviceTokens,
      oktaSession: oktaInfo.cookies.length ? oktaInfo.cookies : undefined,
      onProgress,
      fetch,
    });
  } catch (error) {
    if (error instanceof OktaSignInError) {
      const sideEffects: Array<Promise<void>> = [];
      if (error.deviceToken) {
        // Best-effort: an unwritable store must never mask credentials_rejected (exit 77).
        sideEffects.push(saveDeviceToken(url, error.deviceToken, error.idpHost).catch(() => {}));
      }
      if (error.oktaSessionRejected && oktaInfo.cookies.length) {
        const evictHost = error.idpHost ?? oktaInfo.cookies[0]!.domain;
        const evictKey = evictHost.toLowerCase();
        sideEffects.push(
          deleteOktaSessionAccount(
            evictHost,
            sessionOpts.username ?? oktaInfo.usernames.get(evictKey),
            oktaInfo.revisions.get(evictKey),
          ).catch(() => {}),
        );
      }
      if (sideEffects.length) await Promise.all(sideEffects);
    }
    throw error;
  }

  const idpHost = result.idpHost ?? result.oktaSession[0]?.domain;
  const idpKey = idpHost?.toLowerCase();
  const sourceIdpKey = result.sourceIdpHost?.toLowerCase();
  let sessionUser =
    resolvedUsername ??
    sessionOpts.username ??
    (idpKey ? oktaInfo.usernames.get(idpKey) : undefined) ??
    (sourceIdpKey ? oktaInfo.usernames.get(sourceIdpKey) : undefined) ??
    oktaInfo.usernames.values().next().value;
  if (!sessionUser && idpHost && isDefaultAccount) {
    sessionUser = await readDefaultOktaAccount(idpHost);
  }
  const saveUrl = result.cookies.length ? sessionUrl(url, result.cookies, result.landingUrl) : undefined;
  const appUrls = saveUrl && saveUrl !== url ? [url, saveUrl] : [url];
  const writes: Array<Promise<void>> = [
    saveDeviceToken(url, result.deviceToken, idpHost),
    saveOktaSession(result.oktaSession, appUrls, sessionUser, idpHost, { isDefaultAccount }),
  ];
  if (!result.oktaSession.length && idpHost && idpKey && oktaInfo.usernames.has(idpKey) && sessionUser) {
    writes.push(deleteOktaSessionAccount(idpHost, sessionUser, oktaInfo.revisions.get(idpKey)));
  }
  await Promise.all(writes);
  // Some apps (OnTrack) hand over a one-time token in the landing URL and set no
  // cookies. Saving that would file an empty session under Okta's host.
  if (!result.cookies.length || !saveUrl) {
    throw new OktaSignInError(
      "handoff_failed",
      `signed in, but ${new URL(result.landingUrl).hostname} set no cookies, so there is no session to save ` +
        "(an app that hands over a token in the landing URL needs the library's landingUrl)",
    );
  }
  const file = await saveSession(saveUrl, result.cookies);
  return { host: new URL(saveUrl).host, cookies: result.cookies.length, file };
}
