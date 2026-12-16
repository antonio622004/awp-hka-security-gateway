package hka.zugang;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.util.JsonSerialization;

/**
 * Verschlüsselt das Passwort mit OpenBao Transit (Schlüssel {@code p-<sha256(sub)[:32]>}) und schickt nur den
 * Chiffretext mit sub und sid weiter.
 *
 * <p>Anmeldung an OpenBao (Weg 3): je Übergabe mit einem eigenen kurzen JWT ({@link BaoAusweis}) an der JWT-Rolle
 * {@code keycloak}; das Token daraus darf genau einmal {@code transit/encrypt/p-*}. Kein langes Token, keine Datei.
 *
 * <p>Fehler brechen die Anmeldung nicht ab; die Person ist angemeldet, nur ohne Zugang. Logs nennen nie Passwort,
 * Token, Chiffretext oder Person, nur Status und Fehlerart.
 */
final class ZugangVersand {

    private static final Logger LOG = Logger.getLogger(ZugangVersand.class);
    private static final Duration ZEIT = Duration.ofSeconds(3);

    private final URI bao;
    private final URI empfaenger;
    private final String rolle;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(ZEIT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    ZugangVersand(String baoUrl, String empfaengerUrl, String rolle) {
        this.bao = URI.create(baoUrl.endsWith("/") ? baoUrl : baoUrl + "/");
        this.empfaenger = URI.create(empfaengerUrl);
        this.rolle = rolle;
    }

    /** {@code ausweis}: frisches JWT aus {@link BaoAusweis#bauen}. */
    void senden(String sub, String sid, String passwort, String ausweis) {
        try {
            String token = anmelden(ausweis);
            if (token == null) {
                return;
            }
            String chiffretext = verschluesseln(token, BaoKeyMapper.baoKey(sub), passwort);
            if (chiffretext == null) {
                return;
            }
            String body = JsonSerialization.writeValueAsString(Map.of("sub", sub, "sid", sid,
                    "ciphertext", chiffretext));
            HttpResponse<Void> antwort = client.send(HttpRequest.newBuilder(empfaenger).timeout(ZEIT)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.discarding());
            if (antwort.statusCode() / 100 != 2) {
                LOG.warnf("Zugang: Empfänger antwortet %d", antwort.statusCode());
            }
        } catch (IOException | RuntimeException e) {
            LOG.warnf("Zugang: nicht übergeben (%s)", e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** OpenBao-Token aus der JWT-Anmeldung (einmal nutzbar) oder {@code null}. */
    private String anmelden(String ausweis) throws IOException, InterruptedException {
        String body = JsonSerialization.writeValueAsString(Map.of("role", rolle, "jwt", ausweis));
        HttpResponse<String> antwort = client.send(HttpRequest.newBuilder(bao.resolve("v1/auth/jwt/login"))
                .timeout(ZEIT).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        if (antwort.statusCode() != 200) {
            LOG.warnf("Zugang: OpenBao-Anmeldung antwortet %d", antwort.statusCode());
            return null;
        }
        Object auth = JsonSerialization.readValue(antwort.body(), Map.class).get("auth");
        Object token = auth instanceof Map<?, ?> map ? map.get("client_token") : null;
        if (!(token instanceof String text) || text.isEmpty()) {
            LOG.warn("Zugang: OpenBao-Anmeldung ohne Token");
            return null;
        }
        return text;
    }

    /** Chiffretext {@code vault:v…} oder {@code null}; das Klartext-Passwort verlässt die Methode nicht. */
    private String verschluesseln(String token, String schluessel, String passwort)
            throws IOException, InterruptedException {
        String klartext = Base64.getEncoder().encodeToString(passwort.getBytes(StandardCharsets.UTF_8));
        HttpRequest anfrage = HttpRequest.newBuilder(bao.resolve("v1/transit/encrypt/" + schluessel)).timeout(ZEIT)
                .header("X-Vault-Token", token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"plaintext\":\"" + klartext + "\"}"))
                .build();
        HttpResponse<String> antwort = client.send(anfrage, HttpResponse.BodyHandlers.ofString());
        if (antwort.statusCode() != 200) {
            LOG.warnf("Zugang: OpenBao antwortet %d", antwort.statusCode());
            return null;
        }
        Object data = JsonSerialization.readValue(antwort.body(), Map.class).get("data");
        Object chiffretext = data instanceof Map<?, ?> map ? map.get("ciphertext") : null;
        if (!(chiffretext instanceof String text) || !text.startsWith("vault:v")) {
            LOG.warn("Zugang: OpenBao-Antwort ohne Chiffretext");
            return null;
        }
        return text;
    }
}
