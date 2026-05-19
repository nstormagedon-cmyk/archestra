import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@/logging", () => ({
  default: { info: vi.fn(), error: vi.fn(), warn: vi.fn(), debug: vi.fn() },
}));

vi.mock("@/config", () => ({
  default: {
    llm: {
      anthropic: {
        baseUrl: "https://api.anthropic.com",
        wif: {
          enabled: false,
          federationRuleId: "",
          organizationId: "",
          serviceAccountId: "",
          workspaceId: "",
          identityToken: "",
          identityTokenFile: "",
        },
      },
    },
  },
}));

import config from "@/config";

import {
  createAnthropicWifFetch,
  getAnthropicWifAccessToken,
  isAnthropicWifEnabled,
  resetAnthropicWifCacheForTests,
} from "./anthropic-wif-credentials";

const wif = config.llm.anthropic.wif;

function setWifConfig(overrides: Partial<typeof wif>): void {
  Object.assign(wif, overrides);
}

function resetWifConfig(): void {
  setWifConfig({
    enabled: false,
    federationRuleId: "",
    organizationId: "",
    serviceAccountId: "",
    workspaceId: "",
    identityToken: "",
    identityTokenFile: "",
  });
}

describe("anthropic-wif-credentials", () => {
  beforeEach(() => {
    resetAnthropicWifCacheForTests();
    resetWifConfig();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test("isAnthropicWifEnabled mirrors the config flag", () => {
    expect(isAnthropicWifEnabled()).toBe(false);
    setWifConfig({ enabled: true });
    expect(isAnthropicWifEnabled()).toBe(true);
  });

  test("exchanges identity token for access token and caches it", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      identityToken: "oidc-jwt",
    });
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "sk-ant-oat01-xxx", expires_in: 3600 }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );

    const token1 = await getAnthropicWifAccessToken();
    const token2 = await getAnthropicWifAccessToken();

    expect(token1).toBe("sk-ant-oat01-xxx");
    expect(token2).toBe("sk-ant-oat01-xxx");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("https://api.anthropic.com/v1/oauth/token");
    expect(init?.method).toBe("POST");
    const sentBody = (init?.body as URLSearchParams).toString();
    expect(sentBody).toContain(
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
    );
    expect(sentBody).toContain("client_assertion=oidc-jwt");
    expect(sentBody).toContain("federation_rule_id=rule-123");
    expect(sentBody).toContain("organization_id=org-abc");
  });

  test("forwards optional service account and workspace scopes when configured", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      serviceAccountId: "svc-7",
      workspaceId: "ws-42",
      identityToken: "oidc-jwt",
    });
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "sk-ant-oat01-xxx", expires_in: 60 }),
          { status: 200 },
        ),
      );

    await getAnthropicWifAccessToken();
    const sentBody = (
      fetchMock.mock.calls[0]?.[1]?.body as URLSearchParams
    ).toString();
    expect(sentBody).toContain("service_account_id=svc-7");
    expect(sentBody).toContain("workspace_id=ws-42");
  });

  test("re-exchanges when the cached token is within the refresh buffer", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      identityToken: "oidc-jwt",
    });
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "first", expires_in: 30 }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "second", expires_in: 3600 }),
          { status: 200 },
        ),
      );

    expect(await getAnthropicWifAccessToken()).toBe("first");
    expect(await getAnthropicWifAccessToken()).toBe("second");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  test("deduplicates concurrent token exchanges", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      identityToken: "oidc-jwt",
    });
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "shared", expires_in: 3600 }),
          { status: 200 },
        ),
      );

    const [a, b, c] = await Promise.all([
      getAnthropicWifAccessToken(),
      getAnthropicWifAccessToken(),
      getAnthropicWifAccessToken(),
    ]);
    expect([a, b, c]).toEqual(["shared", "shared", "shared"]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test("throws when federation_rule_id or organization_id is missing", async () => {
    setWifConfig({ enabled: true, identityToken: "oidc-jwt" });
    await expect(getAnthropicWifAccessToken()).rejects.toThrow(
      /FEDERATION_RULE_ID and ARCHESTRA_ANTHROPIC_WIF_ORGANIZATION_ID/,
    );
  });

  test("throws when no identity token is configured", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
    });
    await expect(getAnthropicWifAccessToken()).rejects.toThrow(
      /no identity token is available/,
    );
  });

  test("throws with the HTTP status on non-2xx token responses", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      identityToken: "oidc-jwt",
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("federation_rule not found", { status: 404 }),
    );
    await expect(getAnthropicWifAccessToken()).rejects.toThrow(
      /HTTP 404.*federation_rule not found/,
    );
  });

  test("reads the identity token from a file when only the file path is set", async () => {
    const dir = await mkdtemp(join(tmpdir(), "anthropic-wif-test-"));
    const tokenPath = join(dir, "id-token");
    await writeFile(tokenPath, "file-supplied-jwt\n", "utf8");
    try {
      setWifConfig({
        enabled: true,
        federationRuleId: "rule-123",
        organizationId: "org-abc",
        identityTokenFile: tokenPath,
      });
      const fetchMock = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify({ access_token: "from-file", expires_in: 3600 }),
            { status: 200 },
          ),
        );

      const token = await getAnthropicWifAccessToken();
      expect(token).toBe("from-file");
      const sentBody = (
        fetchMock.mock.calls[0]?.[1]?.body as URLSearchParams
      ).toString();
      expect(sentBody).toContain("client_assertion=file-supplied-jwt");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("createAnthropicWifFetch injects Bearer auth and strips x-api-key", async () => {
    setWifConfig({
      enabled: true,
      federationRuleId: "rule-123",
      organizationId: "org-abc",
      identityToken: "oidc-jwt",
    });
    const tokenFetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: "wif-token", expires_in: 3600 }),
          { status: 200 },
        ),
      );
    vi.spyOn(globalThis, "fetch").mockImplementation(
      tokenFetch as unknown as typeof globalThis.fetch,
    );

    const innerFetch = vi.fn(async () => new Response("ok", { status: 200 }));
    const wrapped = createAnthropicWifFetch(innerFetch as unknown as typeof globalThis.fetch);

    const response = await wrapped("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "x-api-key": "sk-ant-static", "content-type": "application/json" },
      body: "{}",
    });
    expect(response.status).toBe(200);
    expect(innerFetch).toHaveBeenCalledTimes(1);
    const init = innerFetch.mock.calls[0]?.[1] as RequestInit;
    const sentHeaders = new Headers(init.headers);
    expect(sentHeaders.get("authorization")).toBe("Bearer wif-token");
    expect(sentHeaders.get("x-api-key")).toBeNull();
    expect(sentHeaders.get("content-type")).toBe("application/json");
  });
});
