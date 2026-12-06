import { Hono } from "hono";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { expect, it, vi } from "vite-plus/test";
import { cloudflareAccess } from "./cloudflare-access";

it("requires a fresh token signed for this Cloudflare Access application", async () => {
  const issuer = "https://team.cloudflareaccess.com";
  const audience = "kaneo-audience";
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const key = { ...(await exportJWK(publicKey)), kid: "access-key" };
  vi.stubGlobal("fetch", async () => Response.json({ keys: [key] }));

  try {
    const app = new Hono();
    const access = cloudflareAccess(issuer, audience);
    if (!access) throw new Error("Missing test middleware.");
    app.use("*", access);
    app.get("/", (c) => c.text("OK"));

    const sign = (aud: string, expiration: string | number) =>
      new SignJWT({})
        .setProtectedHeader({ alg: "RS256", kid: "access-key" })
        .setIssuer(issuer)
        .setAudience(aud)
        .setExpirationTime(expiration)
        .sign(privateKey);

    const request = (token: string) =>
      app.request("/", { headers: { "Cf-Access-Jwt-Assertion": token } });

    expect((await app.request("/")).status).toBe(403);
    expect((await request("forged")).status).toBe(403);
    expect((await request(await sign("another-app", "5m"))).status).toBe(403);
    expect((await request(await sign(audience, 1))).status).toBe(403);
    expect((await request(await sign(audience, "5m"))).status).toBe(200);
  } finally {
    vi.unstubAllGlobals();
  }
});
