package hka.zugang;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Factory für {@link ZugangEndeListener} ({@code hka-zugang-ende}). Im Realm unter „Event listeners“ eintragen.
 * Einstellung über {@code spi-events-listener-hka-zugang-ende-loeschen-url} (Standard
 * {@code http://zugang:8080/loeschen}).
 */
public final class ZugangEndeListenerFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "hka-zugang-ende";

    private HttpClient client;
    private URI ziel;

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new ZugangEndeListener(client, ziel);
    }

    @Override
    public void init(Config.Scope config) {
        ziel = URI.create(config.get("loeschen-url", "http://zugang:8080/loeschen"));
        client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
