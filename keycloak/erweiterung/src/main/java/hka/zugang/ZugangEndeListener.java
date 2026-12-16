package hka.zugang;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;
import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.util.JsonSerialization;

/**
 * Meldet das Abmelden einer Person an den Zugangsdienst ({@code POST /loeschen} mit {@code sub} und {@code sid}, nur
 * im Netz {@code hka-tresor}). Der Dienst löscht dann den Chiffretext dieser Sitzung.
 *
 * <p>Nur für das Ereignis {@link EventType#LOGOUT}. Der Aufruf läuft im Hintergrund: Das Abmelden wartet nicht und
 * scheitert nie daran. Logs nennen nie Person oder Sitzung, nur Status und Fehlerart.
 */
final class ZugangEndeListener implements EventListenerProvider {

    private static final Logger LOG = Logger.getLogger(ZugangEndeListener.class);
    private static final Duration ZEIT = Duration.ofSeconds(3);
    private static final Pattern SID = Pattern.compile("[A-Za-z0-9._-]{1,128}");

    private final HttpClient client;
    private final URI ziel;

    ZugangEndeListener(HttpClient client, URI ziel) {
        this.client = client;
        this.ziel = ziel;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() != EventType.LOGOUT) {
            return;
        }
        String sub = event.getUserId();
        String sid = event.getSessionId();
        if (sub == null || sid == null || !SID.matcher(sid).matches()) {
            return;
        }
        try {
            String body = JsonSerialization.writeValueAsString(Map.of("sub", sub, "sid", sid));
            client.sendAsync(HttpRequest.newBuilder(ziel).timeout(ZEIT)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.discarding())
                    .whenComplete((antwort, fehler) -> {
                        if (fehler != null) {
                            LOG.warnf("Zugang: Abmelden nicht gemeldet (%s)", fehler.getClass().getSimpleName());
                        } else if (antwort.statusCode() != 204) {
                            LOG.warnf("Zugang: loeschen antwortet %d", antwort.statusCode());
                        }
                    });
        } catch (java.io.IOException | RuntimeException e) {
            LOG.warnf("Zugang: Abmelden nicht gemeldet (%s)", e.getClass().getSimpleName());
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // Admin-Ereignisse nicht: Sitzungen, die ein Admin beendet, räumt das Gateway bei invalid_grant auf.
    }

    @Override
    public void close() {
    }
}
