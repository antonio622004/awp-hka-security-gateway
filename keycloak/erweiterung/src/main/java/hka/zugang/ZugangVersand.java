package hka.zugang;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.util.JsonSerialization;

/**
 * Verschlüsselt das Passwort mit OpenBao Transit (Schlüssel {@code p-<sha256(sub)[:32]>}) und schickt nur den
 * Chiffretext mit sub und sid weiter.
 *
 * <p>Vorerst: Anmeldung an OpenBao mit dem Keycloak-Token aus Schritt 1 (Datei, darf nur verschlüsseln), Empfänger
 * ein Test-Stub. Später: eigenes JWT von Keycloak (Weg 3) und der Zugangsdienst (Schritt 5).
 *
 * <p>Fehler brechen die Anmeldung nicht ab; die Person ist angemeldet, nur ohne Zugang. Logs nennen nie Passwort,
 * Token, Chiffretext oder Person, nur Status und Fehlerart.
 */
final class ZugangVersand {

    private static final Logger LOG = Logger.getLogger(ZugangVersand.class);
    private static final Duration ZEIT = Duration.ofSeconds(3);

    private final URI bao;
    private final URI empfaenger;
    private final Path tokenDatei;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(ZEIT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    ZugangVersand(String baoUrl, String empfaengerUrl, String tokenDatei) {
        this.bao = URI.create(baoUrl.endsWith("/") ? baoUrl : baoUrl + "/");
        this.empfaenger = URI.create(empfaengerUrl);
        this.tokenDatei = Path.of(tokenDatei);
    }

    void senden(String sub, String sid, String passwort) {
        try {
            String chiffretext = verschluesseln(BaoKeyMapper.baoKey(sub), passwort);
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

    /** Chiffretext {@code vault:v…} oder {@code null}; das Klartext-Passwort verlässt die Methode nicht. */
    private String verschluesseln(String schluessel, String passwort) throws IOException, InterruptedException {
        String token = Files.readString(tokenDatei, StandardCharsets.UTF_8).strip();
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
