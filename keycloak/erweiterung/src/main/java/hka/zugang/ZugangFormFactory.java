package hka.zugang;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;

/**
 * Factory für {@link ZugangForm} ({@code hka-zugang-form}). Einstellungen (alle mit lokalem Standard) über die
 * SPI-Konfiguration {@code spi-authenticator-hka-zugang-form-…}: {@code bao-url}, {@code empfaenger-url},
 * {@code token-datei}.
 */
public final class ZugangFormFactory extends UsernamePasswordFormFactory {

    public static final String PROVIDER_ID = "hka-zugang-form";

    private ZugangVersand versand;

    @Override
    public void init(Config.Scope config) {
        versand = new ZugangVersand(
                config.get("bao-url", "http://openbao:8200"),
                config.get("empfaenger-url", "http://zugang-stub:8080/zugang"),
                config.get("token-datei", "/opt/keycloak/data/zugang/bao-token"));
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new ZugangForm(session, versand);
    }

    @Override
    public String getDisplayType() {
        return "Benutzername und Passwort, mit Zugang (HKA)";
    }

    @Override
    public String getHelpText() {
        return "Wie Username Password Form, dazu das Häkchen: Passwort verschlüsselt für Exchange und ILIAS.";
    }
}
