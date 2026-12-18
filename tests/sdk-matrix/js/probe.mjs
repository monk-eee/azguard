import { createHash } from "node:crypto";
import { DefaultAzureCredential } from "@azure/identity";

const DEFAULT_SCOPE = "https://storage.azure.com/.default";

function decodeJwtPart(segment) {
  const decoded = Buffer.from(segment, "base64url").toString("utf8");
  const parsed = JSON.parse(decoded);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JWT segment did not decode to a JSON object");
  }
  return parsed;
}

function sanitize(text) {
  const secret = process.env.IDENTITY_HEADER || "";
  return secret ? text.replaceAll(secret, "<redacted>") : text;
}

const scope = process.env.AZUNIVERSE_SCOPE || DEFAULT_SCOPE;

try {
  const credential = new DefaultAzureCredential();
  const accessToken = await credential.getToken(scope);
  if (!accessToken || !accessToken.token) {
    throw new Error("DefaultAzureCredential returned an empty token");
  }
  const parts = accessToken.token.split(".");
  if (parts.length !== 3) {
    throw new Error(`Expected 3-segment JWT, got ${parts.length} segment(s)`);
  }
  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);
  const tokenSha256 = createHash("sha256").update(accessToken.token, "utf8").digest("hex");
  const expiresOn = Math.floor(accessToken.expiresOnTimestamp / 1000);
  console.log(
    JSON.stringify({
      ok: true,
      sdk: "js",
      scope,
      token_sha256: tokenSha256,
      header,
      claims,
      expires_on: expiresOn,
    }),
  );
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  const errorType = error instanceof Error ? error.name : typeof error;
  console.log(
    JSON.stringify({
      ok: false,
      sdk: "js",
      scope,
      error_type: errorType,
      error: sanitize(message),
    }),
  );
  process.exitCode = 1;
}
