import { readFile } from "node:fs/promises";

import config from "@/config";
import logger from "@/logging";

// =============================================================================
// Public API
// =============================================================================

export function isAnthropicWifEnabled(): boolean {
  return config.llm.anthropic.wif.enabled;
}

/**
 * Resolve a short-lived Anthropic access token via Workload Identity Federation.
 *
 * Exchanges an OIDC identity token (RFC 7523 jwt-bearer grant) at the Anthropic
 * OAuth endpoint and caches the result until ~60s before its self-declared
 * expiry. Concurrent callers share an in-flight exchange so a single cold start
 * triggers exactly one token request.
 *
 * Throws if WIF is misconfigured or the exchange call fails.
 */
export async function getAnthropicWifAccessToken(): Promise<string> {
  const now = Date.now();
  if (cachedToken && cachedToken.expiresAtMs - now > REFRESH_BUFFER_MS) {
    return cachedToken.accessToken;
  }
  if (inflightExchange) {
    return inflightExchange;
  }

  inflightExchange = exchangeIdentityForAccessToken()
    .then((token) => {
      cachedToken = token;
      return token.accessToken;
    })
    .finally(() => {
      inflightExchange = null;
    });
  return inflightExchange;
}

/**
 * Build a `fetch` that injects the WIF Bearer token on every Anthropic call.
 *
 * Strips the SDK-supplied `x-api-key` header (Anthropic rejects requests that
 * carry both) and delegates to `wrappedFetch` if one was supplied for trace
 * propagation, otherwise to the global `fetch`.
 */
export function createAnthropicWifFetch(
  wrappedFetch?: typeof globalThis.fetch,
): typeof globalThis.fetch {
  const baseFetch = wrappedFetch ?? globalThis.fetch;
  return async (input, init) => {
    const accessToken = await getAnthropicWifAccessToken();
    const headers = new Headers(init?.headers);
    headers.delete("x-api-key");
    headers.set("authorization", `Bearer ${accessToken}`);
    return baseFetch(input, { ...init, headers });
  };
}

/**
 * Reset the in-process token cache. Exposed for tests only.
 */
export function resetAnthropicWifCacheForTests(): void {
  cachedToken = null;
  inflightExchange = null;
}

// =============================================================================
// Internal
// =============================================================================

interface CachedToken {
  accessToken: string;
  expiresAtMs: number;
}

// Module-scoped singleton state. Justified: OAuth access-token lifetime is
// intrinsic to the token response and must be cached in-process against the
// returned `expires_in`. A distributed cache would either re-issue tokens
// unnecessarily on every pod or risk surfacing expired tokens across pods.
let cachedToken: CachedToken | null = null;
let inflightExchange: Promise<string> | null = null;

const REFRESH_BUFFER_MS = 60_000;
const DEFAULT_EXPIRES_IN_SEC = 3600;

const ANTHROPIC_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ANTHROPIC_CLIENT_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

async function exchangeIdentityForAccessToken(): Promise<CachedToken> {
  const wif = config.llm.anthropic.wif;

  if (!wif.federationRuleId || !wif.organizationId) {
    throw new Error(
      "Anthropic WIF is enabled but ARCHESTRA_ANTHROPIC_WIF_FEDERATION_RULE_ID and ARCHESTRA_ANTHROPIC_WIF_ORGANIZATION_ID must be set.",
    );
  }

  const identityToken = await resolveIdentityToken();
  if (!identityToken) {
    throw new Error(
      "Anthropic WIF is enabled but no identity token is available. Set ARCHESTRA_ANTHROPIC_WIF_IDENTITY_TOKEN or ARCHESTRA_ANTHROPIC_WIF_IDENTITY_TOKEN_FILE.",
    );
  }

  const body = new URLSearchParams({
    grant_type: ANTHROPIC_GRANT_TYPE,
    client_assertion_type: ANTHROPIC_CLIENT_ASSERTION_TYPE,
    client_assertion: identityToken,
    federation_rule_id: wif.federationRuleId,
    organization_id: wif.organizationId,
  });
  if (wif.serviceAccountId) {
    body.set("service_account_id", wif.serviceAccountId);
  }
  if (wif.workspaceId) {
    body.set("workspace_id", wif.workspaceId);
  }

  const url = `${trimTrailingSlash(config.llm.anthropic.baseUrl)}/v1/oauth/token`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
    });
  } catch (err) {
    throw new Error(
      `Anthropic WIF token exchange to ${url} failed: ${(err as Error).message}`,
    );
  }

  if (!response.ok) {
    const errorBody = await response.text().catch(() => "");
    throw new Error(
      `Anthropic WIF token exchange failed with HTTP ${response.status}: ${errorBody}`,
    );
  }

  const payload = (await response.json()) as {
    access_token?: string;
    expires_in?: number;
    token_type?: string;
  };
  if (!payload.access_token) {
    throw new Error("Anthropic WIF token exchange returned no access_token.");
  }

  const expiresInSec = payload.expires_in ?? DEFAULT_EXPIRES_IN_SEC;
  const expiresAtMs = Date.now() + expiresInSec * 1000;
  logger.info(
    { provider: "anthropic", expiresInSec },
    "Acquired Anthropic WIF access token",
  );

  return { accessToken: payload.access_token, expiresAtMs };
}

async function resolveIdentityToken(): Promise<string | null> {
  const wif = config.llm.anthropic.wif;
  if (wif.identityToken) {
    return wif.identityToken;
  }
  if (wif.identityTokenFile) {
    try {
      const contents = await readFile(wif.identityTokenFile, "utf8");
      const trimmed = contents.trim();
      return trimmed.length > 0 ? trimmed : null;
    } catch (err) {
      logger.error(
        { err, file: wif.identityTokenFile },
        "Failed to read ARCHESTRA_ANTHROPIC_WIF_IDENTITY_TOKEN_FILE",
      );
      return null;
    }
  }
  return null;
}

function trimTrailingSlash(value: string): string {
  return value.endsWith("/") ? value.slice(0, -1) : value;
}
