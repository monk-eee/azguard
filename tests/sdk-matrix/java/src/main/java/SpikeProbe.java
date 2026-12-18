import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenRequestContext;
import com.azure.identity.DefaultAzureCredential;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

public final class SpikeProbe {
    private static final String DEFAULT_SCOPE = "https://storage.azure.com/.default";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private SpikeProbe() {
    }

    private static JsonNode decodeJwtPart(String segment) throws Exception {
        byte[] bytes = Base64.getUrlDecoder().decode(segment);
        JsonNode node = MAPPER.readTree(bytes);
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("JWT segment did not decode to a JSON object");
        }
        return node;
    }

    private static String sha256Hex(String value) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String sanitize(String text) {
        if (text == null) {
            return "";
        }
        String secret = System.getenv("IDENTITY_HEADER");
        if (secret != null && !secret.isEmpty()) {
            return text.replace(secret, "<redacted>");
        }
        return text;
    }

    public static void main(String[] args) throws Exception {
        String scope = System.getenv("AZUNIVERSE_SCOPE");
        if (scope == null || scope.isBlank()) {
            scope = DEFAULT_SCOPE;
        }

        try {
            DefaultAzureCredential credential = new DefaultAzureCredentialBuilder().build();
            AccessToken accessToken = credential.getTokenSync(new TokenRequestContext().addScopes(scope));
            String token = accessToken.getToken();
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                throw new IllegalArgumentException("Expected 3-segment JWT, got " + parts.length + " segment(s)");
            }

            JsonNode header = decodeJwtPart(parts[0]);
            JsonNode claims = decodeJwtPart(parts[1]);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("sdk", "java");
            out.put("scope", scope);
            out.put("token_sha256", sha256Hex(token));
            out.put("header", header);
            out.put("claims", claims);
            out.put("expires_on", accessToken.getExpiresAt().toEpochSecond());
            System.out.println(MAPPER.writeValueAsString(out));
        } catch (Throwable ex) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", false);
            out.put("sdk", "java");
            out.put("scope", scope);
            out.put("error_type", ex.getClass().getName());
            out.put("error", sanitize(ex.getMessage()));
            System.out.println(MAPPER.writeValueAsString(out));
            System.exit(1);
        }
    }
}
