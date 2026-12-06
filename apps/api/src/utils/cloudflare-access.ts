import type { MiddlewareHandler } from "hono";
import { createRemoteJWKSet, jwtVerify } from "jose";

export function cloudflareAccess(
  teamOrigin = process.env.CF_ACCESS_TEAM_ORIGIN,
  audience = process.env.CF_ACCESS_AUDIENCE,
): MiddlewareHandler | undefined {
  if (!teamOrigin && !audience) return undefined;
  if (!teamOrigin || !audience) {
    throw new Error(
      "Cloudflare Access requires a team origin and an audience.",
    );
  }

  const teamUrl = new URL(teamOrigin);
  if (
    teamUrl.origin !== teamOrigin ||
    teamUrl.protocol !== "https:" ||
    !teamUrl.hostname.endsWith(".cloudflareaccess.com")
  ) {
    throw new Error("Cloudflare Access requires a valid HTTPS team origin.");
  }
  const keys = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", teamUrl));

  return async (c, next) => {
    const token = c.req.header("Cf-Access-Jwt-Assertion");
    if (!token) return c.text("Cloudflare Access authentication required", 403);

    try {
      await jwtVerify(token, keys, {
        issuer: teamOrigin,
        audience,
        algorithms: ["RS256"],
        requiredClaims: ["exp"],
      });
    } catch {
      return c.text("Cloudflare Access authentication required", 403);
    }
    await next();
  };
}
